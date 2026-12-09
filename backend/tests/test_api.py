"""End-to-end local API tests. Network tests connect only to a loopback listener."""
import base64
import hashlib
import ipaddress
import json
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from arkon.api import create_app
from arkon.analysis import check_metrics, compare_runs, risk_for, compliance_for, validate_compliance
from arkon.network import check, evidence
from arkon.storage import canonical
from arkon.windows_neighbors import NeighborTableError


class Listener(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Peer(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(.2)
        try:
            self.request.recv(1024)
        except (TimeoutError, OSError):
            pass


class DashboardWindowTests(unittest.TestCase):
    def test_dashboard_marks_only_the_native_window_frame(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'index.html').write_text(
                '<!doctype html>\n<html lang="uz">\n<head></head><body></body>\n</html>', encoding='utf-8'
            )
            for native, frame_tag in (
                (False, '<html lang="uz">'),
                (True, '<html lang="uz" data-window-frame="native">'),
            ):
                with self.subTest(native=native):
                    data_dir = root / ('native-data' if native else 'browser-data')
                    with TestClient(create_app(data_dir, root, native=native, allow_test_host=True)) as client:
                        response = client.get('/dashboard')
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.text.splitlines()[1], frame_tag)


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = create_app(self.tmp.name, allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        boot = self.client.get('/api/bootstrap').json()
        self.csrf = boot['csrf']
        response = self.post('/api/setup', {'username': 'admin', 'password': 'Test-password-42!'})
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = response.json()['csrf']

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.tmp.cleanup()

    def post(self, path, value):
        return self.client.post(path, json=value, headers={'X-CSRF-Token': self.csrf})

    def import_fixture(self):
        payload = {'devices': [{'ip': '192.0.2.10', 'name': '<script>bad</script>', 'services': [{'port': 80, 'name': 'HTTP'}]}],
                   'findings': [{'id': 'f1', 'ip': '192.0.2.10', 'title': '=HYPERLINK("x")', 'severity': 'Yuqori'}]}
        r = self.post('/api/import', {'filename': 'lab.json', 'contentBase64': base64.b64encode(json.dumps(payload).encode()).decode()})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def test_transport_and_csrf_boundaries(self):
        self.assertEqual(self.client.get('/api/settings', headers={'Host': 'evil.example'}).status_code, 403)
        self.assertEqual(self.client.get('/api/bootstrap', headers={'Origin': 'https://evil.example'}).status_code, 403)
        self.assertEqual(self.client.get('/api/bootstrap', headers={'Sec-Fetch-Site': 'cross-site'}).status_code, 403)
        self.assertEqual(self.client.post('/api/vault', json={}).status_code, 403)
        self.assertEqual(self.client.get('/api/settings').headers['x-content-type-options'], 'nosniff')

    def test_no_default_login_or_repeat_setup(self):
        self.assertEqual(self.post('/api/setup', {'username': 'other', 'password': 'Other-password-9!'}).status_code, 409)
        self.post('/api/logout', {})
        self.assertEqual(self.client.get('/api/audits').status_code, 401)

    def test_roles_are_enforced_server_side(self):
        self.assertEqual(self.post('/api/users', {'username': 'observer', 'password': 'Viewer-password-42!', 'role': 'viewer'}).status_code, 200)
        self.post('/api/logout', {})
        self.csrf = self.client.get('/api/bootstrap').json()['csrf']
        result = self.post('/api/login', {'username': 'observer', 'password': 'Viewer-password-42!'})
        self.csrf = result.json()['csrf']
        self.assertEqual(self.client.get('/api/audits').status_code, 200)
        self.assertEqual(self.client.get('/api/inventory').status_code, 200)
        self.assertEqual(self.post('/api/audits', {}).status_code, 403)
        self.assertEqual(self.post('/api/import', {}).status_code, 403)
        self.assertEqual(self.post('/api/inventory/discover', {'scope': '192.0.2.0/24'}).status_code, 403)
        self.assertEqual(self.client.put('/api/policy', json={'platformThresholds': {'linuxSshAuthTriesMax': 4}},
                                         headers={'X-CSRF-Token': self.csrf}).status_code, 403)
        self.assertEqual(self.post('/api/vault', {}).status_code, 403)
        self.assertEqual(self.client.get('/api/users').status_code, 403)
        self.assertEqual(self.client.get('/api/logs').status_code, 403)

    def test_platform_policy_thresholds_are_validated_before_saving(self):
        headers = {'X-CSRF-Token': self.csrf}
        policy = self.client.get('/api/policy').json()
        self.assertEqual(policy['platformThresholds'], {})
        thresholds = {'linuxSshAuthTriesMax': 4, 'adLockoutThresholdMax': 6}
        saved = self.client.put('/api/policy', json={**policy, 'platformThresholds': thresholds}, headers=headers)
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertGreater(saved.json()['version'], policy['version'])
        invalid = self.client.put('/api/policy', json={'platformThresholds': {'adLockoutThresholdMax': False}}, headers=headers)
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(self.client.get('/api/policy').json()['platformThresholds'], thresholds)

    def test_network_policy_is_validated_normalized_and_saved(self):
        headers = {'X-CSRF-Token': self.csrf}
        policy = self.client.get('/api/policy').json()
        self.assertEqual((policy['approvedInventory'], policy['serviceAllowlist']), ([], {}))
        document = {**policy, 'approvedInventory': [{'ip': '10.1.0.5', 'mac': 'AA-BB-CC-00-11-22'}],
                    'serviceAllowlist': {'default': [22, 443]},
                    'segmentation': {'zones': [{'name': 'ofis', 'cidrs': ['10.1.0.0/24']}, {'name': 'server', 'cidrs': ['10.2.0.0/24']}],
                                     'forbidden': [{'from': 'ofis', 'to': 'server', 'ports': [3389]}]}}
        saved = self.client.put('/api/policy', json=document, headers=headers)
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(saved.json()['approvedInventory'], [{'ip': '10.1.0.5', 'mac': 'aa:bb:cc:00:11:22'}])
        for broken in ({'approvedInventory': [{'ip': 'not-an-ip'}]}, {'serviceAllowlist': {'default': [70000]}},
                       {'segmentation': {'zones': [{'name': 'a', 'cidrs': ['10.1.0.0/24']}, {'name': 'b', 'cidrs': ['10.1.0.0/25']}]}}):
            rejected = self.client.put('/api/policy', json={**document, **broken}, headers=headers)
            self.assertEqual(rejected.status_code, 400, broken)
        self.assertEqual(self.client.get('/api/policy').json()['serviceAllowlist'], {'default': [22, 443]})

    def test_approved_inventory_accepts_several_address_only_and_mac_only_entries(self):
        headers = {'X-CSRF-Token': self.csrf}
        policy = self.client.get('/api/policy').json()
        entries = [{'ip': '10.1.0.5'}, {'ip': '10.1.0.6'}, {'mac': 'AA-BB-CC-00-11-22'}, {'mac': 'aa:bb:cc:00:11:23'},
                   {'ip': '10.1.0.7', 'mac': 'aa:bb:cc:00:11:24', 'name': 'Switch'}]
        saved = self.client.put('/api/policy', json={**policy, 'approvedInventory': entries}, headers=headers)
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(len(saved.json()['approvedInventory']), 5)
        self.assertEqual(len(self.client.get('/api/policy').json()['approvedInventory']), 5)
        duplicate = self.client.put('/api/policy', json={**policy, 'approvedInventory': entries + [{'ip': '10.1.0.6'}]}, headers=headers)
        self.assertEqual(duplicate.status_code, 400)
        self.assertIn('takrorlangan', duplicate.text)
        duplicate = self.client.put('/api/policy', json={**policy, 'approvedInventory': entries + [{'mac': 'aa:bb:cc:00:11:22'}]}, headers=headers)
        self.assertEqual(duplicate.status_code, 400)
        self.assertEqual(len(self.client.get('/api/policy').json()['approvedInventory']), 5)

    def test_policy_versions_advance_across_both_settings_routes(self):
        headers = {'X-CSRF-Token': self.csrf}
        dedicated = self.client.put('/api/policy', headers=headers, json={'platformThresholds': {'adPasswordLengthMin': 12}})
        self.assertEqual(dedicated.status_code, 200, dedicated.text)
        embedded = self.client.put('/api/settings', headers=headers, json={'policy': {'version': 1,
                                   'platformThresholds': {'adPasswordLengthMin': 14}}})
        self.assertEqual(embedded.status_code, 200, embedded.text)
        self.assertEqual(embedded.json()['policy']['version'], dedicated.json()['version'] + 1)
        self.assertEqual(self.client.get('/api/policy').json()['platformThresholds'], {'adPasswordLengthMin': 14})

    def test_scoped_credentials_are_redacted_and_encrypted(self):
        secret = 'Never-print-vault-secret-42!'
        r = self.post('/api/vault', {'kind': 'ssh', 'scope': '192.0.2.10', 'username': 'auditor', 'password': secret})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertNotIn(secret, r.text)
        self.assertNotIn(secret, self.client.get('/api/vault').text)
        for path in Path(self.tmp.name).rglob('*'):
            if path.is_file():
                self.assertNotIn(secret.encode(), path.read_bytes())
        denied = self.post('/api/vault', {'kind': 'ssh', 'scope': '192.0.2.10', 'username': 'admin', 'domainAdmin': True})
        self.assertEqual(denied.status_code, 400)

    def test_live_loopback_scan_is_saved_not_simulated(self):
        with Listener(('127.0.0.1', 0), Peer) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            port = server.server_address[1]
            expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
            r = self.post('/api/audits', {'scope': '127.0.0.1', 'ports': [port], 'timeoutMs': 200, 'concurrency': 1,
                                         'authorization': {'confirmed': True, 'expiresAt': expires}})
            self.assertEqual(r.status_code, 200, r.text)
            ident = r.json()['auditId']
            end = time.monotonic() + 8
            while time.monotonic() < end:
                run = self.client.get('/api/audits/' + ident).json()
                if run.get('complete'):
                    break
                time.sleep(.05)
            server.shutdown()
        self.assertTrue(run['complete'], run)
        self.assertFalse(run['demo'])
        self.assertEqual(run['source'], 'network')
        self.assertEqual([d['ip'] for d in run['devices']], ['127.0.0.1'])
        self.assertEqual(run['devices'][0]['services'][0]['port'], port)
        self.assertEqual(run['coverage']['checked'], 0)
        self.assertEqual(run['coverage']['limited'], 1)
        self.assertIsNone(run['checkMetrics']['compliancePercent'])
        self.assertNotIn('persistenceWarning', run)
        self.assertTrue(run['snapshotIntegrity']['sha256'])

    def test_authorization_rejection_sends_no_scan(self):
        r = self.post('/api/audits', {'scope': '127.0.0.1', 'authorization': {'confirmed': False}})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(self.client.get('/api/audits').json()['items'], [])

    def test_direct_equipment_checks_reach_audit_history_and_technical_report(self):
        target = "127.0.0.1"
        snmp_saved = self.post("/api/vault", {
            "kind": "snmp", "scope": target, "username": "fixture",
            "authKey": "audit-fixture-auth", "privKey": "audit-fixture-priv",
            "equipmentProfile": "bridge-lldp-cdp", "expectedSysObjectId": "1.3.6.1.4.1.32473.2",
        })
        acl_saved = self.post("/api/vault", {
            "kind": "restconf", "scope": target, "username": "fixture", "password": "audit-fixture-acl",
            "expectedModel": "Fixture-M2",
        })
        self.assertEqual(snmp_saved.status_code, 200, snmp_saved.text)
        self.assertEqual(acl_saved.status_code, 200, acl_saved.text)
        self.assertTrue(self.client.get("/api/bootstrap").json()["capabilities"]["restconf"])
        vlan = check("SNMP-VLANS", "Statik VLAN", "observed",
                     evidence("snmpv3_authpriv_getnext", target, {"rows": [{"vlanId": 101, "name": "Test-VLAN"}]}))
        acl = check("RESTCONF-ACLS", "RESTCONF ACL", "observed",
                    evidence("restconf_https_get", target, {"acls": [{"name": "Test-ACL"}]}))
        snmp_result = {"checks": [vlan], "findings": [], "inventory": {"snmpVlans": [{"vlanId": 101}]}, "limitations": []}
        acl_result = {"checks": [acl], "findings": [], "inventory": {"restconfHardware": {"model": "Fixture-M2"}}, "limitations": []}
        with (Listener((target, 0), Peer) as server,
              patch("arkon.snmp.collect_snmp", return_value=snmp_result) as snmp,
              patch("arkon.restconf_acl.collect_restconf", return_value=acl_result) as restconf):
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
                response = self.post("/api/audits", {
                    "scope": target, "ports": [server.server_address[1]], "concurrency": 1, "timeoutMs": 200,
                    "credentialIds": [snmp_saved.json()["id"], acl_saved.json()["id"]],
                    "authorization": {"confirmed": True, "expiresAt": expires},
                })
                self.assertEqual(response.status_code, 200, response.text)
                audit_id = response.json()["auditId"]
                ready = time.monotonic() + 8
                while True:
                    snapshot = self.client.get("/api/audits/" + audit_id).json()
                    if snapshot["complete"] or time.monotonic() >= ready:
                        break
                    time.sleep(.05)
            finally:
                server.shutdown()
        self.assertTrue(snapshot["complete"])
        self.assertEqual(snmp.call_count, 1)
        self.assertEqual(restconf.call_count, 1)
        self.assertEqual(snmp.call_args.args[0], target)
        self.assertEqual(restconf.call_args.args[0], target)
        self.assertTrue(snapshot["snapshotIntegrity"]["sha256"])
        self.assertIsNone(snapshot["checkMetrics"]["compliancePercent"])
        self.assertEqual(snapshot["findings"], [])
        self.assertEqual(snapshot["devices"][0]["inventory"]["snmpVlans"], [{"vlanId": 101}])
        report = self.client.get(f"/api/audits/{audit_id}/report?format=html")
        self.assertEqual(report.status_code, 200)
        for evidence_text in ("SNMP-VLANS", "RESTCONF-ACLS", "Test-VLAN", "Test-ACL"):
            self.assertIn(evidence_text, report.text)
        self.assertNotIn("audit-fixture-", report.text)
        self.assertNotIn("audit-fixture-", repr(snapshot))

    def test_imported_windows_neighbor_evidence_reaches_inventory_without_network(self):
        raw = (b'IPAddress,LinkLayerAddress,State,InterfaceIndex\r\n'
               b'192.0.2.7,02-10-20-30-40-50,Stale,8\r\n'
               b'192.0.2.7,02-10-20-30-40-51,Reachable,8\r\n'
               b'198.51.100.7,02-10-20-30-40-52,Reachable,8\r\n')
        payload = {'filename': 'neighbors.csv', 'contentBase64': base64.b64encode(raw).decode('ascii'),
                   'scope': '192.0.2.0/24'}
        with (patch('socket.getaddrinfo', side_effect=AssertionError('DNS during file import')),
              patch('socket.create_connection', side_effect=AssertionError('Network during file import')),
              patch.object(self.app.state.arkon.engine, 'start', side_effect=AssertionError('Audit started by file import'))):
            response = self.post('/api/import', payload)
            self.assertEqual(response.status_code, 200, response.text)
            run = response.json()
            inventory = self.client.get('/api/inventory').json()['items']
        self.assertFalse(run['networkRequests'])
        self.assertEqual(run['coverage']['checked'], 0)
        self.assertIsNone(run['checkMetrics']['compliancePercent'])
        self.assertEqual(run['importSummary']['outOfScope'], 1)
        self.assertEqual({item['mac'] for item in inventory}, {'02:10:20:30:40:50', '02:10:20:30:40:51'})
        self.assertEqual(len({item['id'] for item in inventory}), 2)
        self.assertEqual({item['status'] for item in inventory}, {'limited'})
        self.assertEqual({item['identityBasis'] for item in inventory}, {'ip_mac'})
        self.assertEqual({item['provenance']['format'] for item in inventory}, {'windows_neighbor_csv'})
        self.assertEqual({item['provenance']['interfaceIndex'] for item in inventory}, {8})
        self.assertTrue(all(item['lastAuditId'] == run['auditId'] for item in inventory))

    def test_automatic_inventory_persists_scoped_windows_evidence_without_an_audit(self):
        rows = [
            {'IPAddress': '192.0.2.7', 'LinkLayerAddress': '02-10-20-30-40-50', 'State': 'Stale', 'InterfaceIndex': '8'},
            {'IPAddress': '192.0.2.7', 'LinkLayerAddress': '02-10-20-30-40-51', 'State': 'Reachable', 'InterfaceIndex': '8'},
            {'IPAddress': '192.0.2.7', 'LinkLayerAddress': '02-10-20-30-40-51', 'State': 'Stale', 'InterfaceIndex': '9'},
            {'IPAddress': '198.51.100.7', 'LinkLayerAddress': '02-10-20-30-40-52', 'InterfaceIndex': '8'},
            {'IPAddress': '192.0.2.9', 'LinkLayerAddress': '00-00-00-00-00-00', 'State': 'Incomplete'},
        ]
        with (patch('arkon.api.read_windows_neighbors', create=True, return_value=rows),
              patch('socket.getaddrinfo', side_effect=AssertionError('DNS during cache read')),
              patch.object(self.app.state.arkon.engine, 'start', side_effect=AssertionError('Audit started by cache read'))):
            response = self.post('/api/inventory/discover', {'scope': '192.0.2.0/24'})
        self.assertEqual(response.status_code, 200, response.text)
        result = response.json()
        self.assertEqual({k: result[k] for k in ('observed', 'ignored', 'duplicates', 'saved')},
                         {'observed': 2, 'ignored': 2, 'duplicates': 1, 'saved': True})
        scope_start = int(ipaddress.ip_address('192.0.2.0'))
        plain_scope_hash = hashlib.sha256(canonical([(4, scope_start, scope_start + 255)])).hexdigest()[:20]
        self.assertNotIn(plain_scope_hash, result['auditId'])
        run = self.client.get('/api/audits/' + result['auditId']).json()
        self.assertEqual(run['source'], 'neighbor_cache')
        self.assertFalse(run['networkRequests'])
        self.assertFalse(run['coverageComplete'])
        self.assertEqual(run['coverage']['checked'], 0)
        self.assertEqual(run['coverage']['planned'], 1)
        self.assertIsNone(run['checkMetrics']['compliancePercent'])
        inventory = self.client.get('/api/inventory').json()['items']
        self.assertEqual({item['mac'] for item in inventory}, {'02:10:20:30:40:50', '02:10:20:30:40:51'})
        self.assertEqual({item['provenance']['format'] for item in inventory}, {'windows_neighbor_cache'})
        self.assertTrue(all('filename' not in item['provenance'] for item in inventory))
        second = next(item for item in inventory if item['mac'].endswith(':51'))
        self.assertEqual({obs['interfaceIndex'] for obs in second['provenance']['observations']}, {8, 9})
        report = self.client.get('/api/audits/' + result['auditId'] + '/report?format=html&type=inventory')
        self.assertEqual(report.status_code, 200)
        self.assertIn('<dt>Manba</dt><dd>Windows qo‘shnilar jadvali</dd>', report.text)

    def test_automatic_inventory_requires_numeric_scope_and_csrf_before_reading(self):
        with patch('arkon.api.read_windows_neighbors', create=True, side_effect=AssertionError('Local table read before validation')):
            for invalid in (None, [], '', 'server.example', '192.0.2.7,server.example'):
                with self.subTest(invalid=invalid):
                    self.assertEqual(self.post('/api/inventory/discover', {'scope': invalid}).status_code, 400)
            denied = self.client.post('/api/inventory/discover', json={'scope': '192.0.2.0/24'})
            self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.client.get('/api/inventory').json()['items'], [])

    def test_automatic_inventory_deduplicates_polls_and_keeps_entries_on_empty_reads(self):
        ordinary_audit = self.import_fixture()['auditId']
        first = {'IPAddress': '192.0.2.7', 'LinkLayerAddress': '02-10-20-30-40-50', 'State': 'Stale', 'InterfaceIndex': '8'}
        other = {'IPAddress': '192.0.2.8', 'LinkLayerAddress': '02-10-20-30-40-51', 'State': 'Reachable', 'InterfaceIndex': '9'}
        readings = [[first, other], [other, dict(first, State='Reachable')], [], [first, other,
                    dict(other, IPAddress='192.0.2.9')]]
        with patch('arkon.api.read_windows_neighbors', create=True, side_effect=readings):
            results = [self.post('/api/inventory/discover', {'scope': scope}) for scope in
                       ('192.0.2.0/24', '192.0.2.7/24', '192.0.2.0/24', '192.0.2.0/24')]
        self.assertEqual([r.status_code for r in results], [200] * 4)
        initial, repeated, empty, updated = [r.json() for r in results]
        self.assertEqual(repeated['auditId'], initial['auditId'])
        self.assertEqual([r['saved'] for r in (initial, repeated, empty, updated)], [True, False, False, True])
        self.assertEqual(empty, {'auditId': None, 'observed': 0, 'ignored': 0, 'duplicates': 0, 'saved': False})
        self.assertNotEqual(initial['auditId'], updated['auditId'])
        self.assertEqual([run['auditId'] for run in self.client.get('/api/audits').json()['items']], [ordinary_audit])
        self.assertEqual({d['ip'] for d in self.client.get('/api/inventory').json()['items']},
                         {'192.0.2.7', '192.0.2.8', '192.0.2.9', '192.0.2.10'})

    def test_automatic_inventory_keeps_known_labels_and_prior_evidence(self):
        evidence = {'devices': [{'ip': '192.0.2.7', 'mac': '02:10:20:30:40:50', 'name': 'Saqlash serveri',
                                 'type': 'Server', 'vendor': 'Ishlab chiqaruvchi', 'services': [{'port': 443}]}]}
        imported = self.post('/api/import', {'filename': 'inventory.json', 'contentBase64': base64.b64encode(canonical(evidence)).decode()}).json()
        rows = [{'IPAddress': '192.0.2.7', 'LinkLayerAddress': '02-10-20-30-40-50', 'State': 'Stale'}]
        with patch('arkon.api.read_windows_neighbors', return_value=rows):
            result = self.post('/api/inventory/discover', {'scope': '192.0.2.7'}).json()
        record, = self.client.get('/api/inventory').json()['items']
        self.assertEqual((record['name'], record['type'], record['vendor']), ('Saqlash serveri', 'Server', 'Ishlab chiqaruvchi'))
        self.assertEqual(record['source'], 'neighbor_cache')
        self.assertEqual(record['services'], [])
        previous = record['earlierEvidence']
        self.assertEqual(previous, {'auditId': imported['auditId'], 'deviceId': imported['devices'][0]['id']})
        capture = self.client.get('/api/audits/' + result['auditId']).json()
        self.assertEqual(capture['devices'][0]['name'], '192.0.2.7')

    def test_automatic_inventory_rejects_an_expired_session_after_reading(self):
        def expire_during_read():
            self.app.state.arkon.sessions.revoke_all()
            return []

        with patch('arkon.api.read_windows_neighbors', side_effect=expire_during_read):
            response = self.post('/api/inventory/discover', {'scope': '192.0.2.0/24'})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.app.state.arkon.store.list_runs(), [])

    def test_automatic_inventory_reports_provider_failure_without_overwriting_history(self):
        existing = self.import_fixture()['auditId']
        with patch('arkon.api.read_windows_neighbors', side_effect=NeighborTableError('Windows qo‘shnilar jadvalini o‘qib bo‘lmadi.')):
            response = self.post('/api/inventory/discover', {'scope': '192.0.2.0/24'})
        self.assertEqual(response.status_code, 503, response.text)
        self.assertIn('Windows qo‘shnilar jadvalini', response.json()['detail'])
        self.assertEqual([r['auditId'] for r in self.client.get('/api/audits').json()['items']], [existing])

    def test_import_exports_and_preserves_coverage(self):
        run = self.import_fixture()
        self.assertEqual(run['source'], 'import')
        self.assertFalse(run['networkRequests'])
        self.assertEqual(run['coverage']['checked'], 0)
        for fmt, magic in [('json', b'{'), ('html', b'<!'), ('pdf', b'%PDF'), ('xlsx', b'PK'), ('docx', b'PK'), ('png', b'\x89PNG'), ('svg', b'<')]:
            r = self.client.get('/api/audits/' + run['auditId'] + '/report?format=' + fmt)
            self.assertEqual(r.status_code, 200, (fmt, r.text[:200]))
            self.assertTrue(r.content.lstrip().startswith(magic), (fmt, r.content[:50]))
            self.assertIn('x-content-sha256', r.headers)
        html = self.client.get('/api/audits/' + run['auditId'] + '/report?format=html').text
        self.assertNotIn('<script>bad</script>', html)

    def test_platform_configuration_import_persists_audit_without_inventing_inventory_presence(self):
        existing = self.import_fixture()
        before = self.client.get('/api/inventory').json()['items']
        data = canonical({'format': 'arkon-platform-evidence-v1', 'devices': [
            {'ip': '192.0.2.10', 'windows': {'enableLua': True, 'secureBoot': 'enabled'}},
        ]})
        payload = {'filename': 'configuration.json', 'contentBase64': base64.b64encode(data).decode()}
        with patch.object(self.app.state.arkon.engine, 'start', side_effect=AssertionError('Audit started by configuration import')):
            response = self.post('/api/import', payload)
        self.assertEqual(response.status_code, 200, response.text)
        evidence_run = response.json()
        audit_id = evidence_run['auditId']
        stored = self.client.get('/api/audits/' + audit_id).json()
        assessments = {check['id']: check['assessment'] for check in stored['devices'][0]['checks']}
        self.assertEqual(assessments['WIN-SECURE-BOOT'], 'pass')
        self.assertEqual(stored['snapshotIntegrity']['sha256'], evidence_run['snapshotIntegrity']['sha256'])
        audits = self.client.get('/api/audits').json()['items']
        formatted = {run['auditId']: run.get('evidenceFormat') for run in audits}
        self.assertEqual(formatted[audit_id], 'arkon-platform-evidence-v1')
        self.assertIsNone(formatted[existing['auditId']])
        self.assertEqual(self.client.get('/api/inventory').json()['items'], before)
        report = self.client.get('/api/audits/' + audit_id + '/report?format=html')
        self.assertIn('Platforma konfiguratsiyasi', report.text)
        self.assertEqual(self.client.get('/api/logs').json()['integrity']['valid'], True)

    def test_device_configuration_import_persists_evidence_without_live_inventory_or_findings(self):
        existing = self.import_fixture()
        inventory_before = self.client.get('/api/inventory').json()['items']
        findings_before = self.client.get('/api/findings').json()['items']
        evidence_format = 'arkon-device-evidence-v1'
        filename = 'device-configuration.json'
        data = canonical({'format': evidence_format, 'devices': [
            {'ip': '192.0.2.12', 'network': {'managementVlanId': 237, 'managementAclBound': False}},
        ]})
        payload = {'filename': filename, 'scope': '192.0.2.0/24',
                   'contentBase64': base64.b64encode(data).decode()}
        with patch.object(self.app.state.arkon.engine, 'start',
                          side_effect=AssertionError('Audit started by device configuration import')):
            response = self.post('/api/import', payload)
        self.assertEqual(response.status_code, 200, response.text)
        evidence_run = response.json()
        audit_id = evidence_run['auditId']
        detail = self.client.get('/api/audits/' + audit_id)
        self.assertEqual(detail.status_code, 200, detail.text)
        stored = detail.json()
        self.assertEqual(stored['provenance'].get('format'), evidence_format)
        source_hash = hashlib.sha256(data).hexdigest()
        self.assertEqual(stored['provenance']['filename'], filename)
        self.assertEqual(stored['provenance']['sha256'], source_hash)
        self.assertFalse(stored['provenance']['verifiedByScanner'])
        self.assertEqual(stored['snapshotIntegrity']['sha256'], evidence_run['snapshotIntegrity']['sha256'])
        self.assertEqual(stored['scope'], '192.0.2.0/24')
        self.assertEqual(stored['source'], 'import')
        self.assertFalse(stored['networkRequests'])
        self.assertEqual(stored['coverage']['checked'], 0)
        self.assertEqual(stored['checkMetrics']['executed'], 0)
        self.assertIsNone(stored['checkMetrics']['compliancePercent'])
        self.assertEqual(stored['findings'], [])
        self.assertEqual([device['ip'] for device in stored['devices']], ['192.0.2.12'])
        stored_device = stored['devices'][0]
        self.assertEqual(stored_device['provenance']['sha256'], source_hash)
        checks = {check['id']: check for check in stored_device['checks']}
        self.assertEqual(checks['NET-MGMT-VLAN']['outcome'], 'observed')
        self.assertEqual(checks['NET-MGMT-ACL']['outcome'], 'observed')
        self.assertEqual(checks['NET-MGMT-VLAN']['evidence']['details']['managementVlanId'], 237)
        self.assertIs(checks['NET-MGMT-ACL']['evidence']['details']['managementAclBound'], False)

        audits = self.client.get('/api/audits').json()
        self.assertIsNone(audits['activeId'])
        evidence_formats = {run['auditId']: run.get('evidenceFormat') for run in audits['items']}
        self.assertEqual(evidence_formats, {existing['auditId']: None, audit_id: evidence_format})
        self.assertEqual(self.client.get('/api/inventory').json()['items'], inventory_before)
        self.assertEqual(self.client.get('/api/findings').json()['items'], findings_before)

        report = self.client.get('/api/audits/' + audit_id + '/report?format=html&type=technical')
        self.assertEqual(report.status_code, 200, report.text)
        self.assertIn('Qurilma konfiguratsiyasi', report.text)
        self.assertIn('NET-MGMT-VLAN', report.text)
        self.assertIn('managementVlanId&quot;: 237', report.text)

    def test_backup_restore_revokes_sessions(self):
        self.import_fixture()
        saved = self.post('/api/backup', {'password': 'Backup-test-password-42!'})
        self.assertEqual(saved.status_code, 200, saved.text[:200])
        r = self.post('/api/restore', {'password': 'Backup-test-password-42!', 'contentBase64': base64.b64encode(saved.content).decode()})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()['reauthenticate'])
        self.assertEqual(self.client.get('/api/audits').status_code, 401)

    def test_no_unsigned_license_or_update(self):
        payload = {'filename': 'bad.arkupd', 'contentBase64': base64.b64encode(b'unsigned').decode()}
        self.assertEqual(self.post('/api/knowledge', payload).status_code, 400)
        payload['filename'] = 'bad.arklic'
        self.assertEqual(self.post('/api/license', payload).status_code, 400)
        info = self.client.get('/api/license').json()
        self.assertFalse(info['valid'])
        self.assertEqual(info['mode'], 'development')


class AnalysisTest(unittest.TestCase):
    def test_unknown_is_never_pass(self):
        result = check_metrics({'devices': [{'checks': [{'outcome': 'observed'}, {'outcome': 'not_checked'}, {'outcome': 'no_access'}]}]})
        self.assertIsNone(result['compliancePercent'])
        self.assertEqual(result['compliant'], 0)

    def test_missing_finding_does_not_mean_fixed(self):
        finding = {'id': 'f', 'deviceId': 'd', 'checkId': 'X', 'title': 'issue'}
        compared = compare_runs({'findings': [finding]}, {'devices': [], 'findings': []})
        self.assertEqual(compared['resolved'], [])
        self.assertEqual(len(compared['insufficientEvidence']), 1)

    def test_context_risk_preserves_cvss_and_discloses_unknown(self):
        value = risk_for({'severity': 'Yuqori', 'cvss': 8.1})
        self.assertEqual(value['cvss'], 8.1)
        self.assertTrue(value['provisional'])
        self.assertTrue(value['reasons'])

    def test_missing_mapped_check_or_device_never_passes_compliance(self):
        spec={'requirements':[{'id':'R1','title':'Both controls','checkIds':['A','B']}]}
        run={'devices':[{'id':'d','checks':[{'id':'A','outcome':'pass'}]}]}
        value=compliance_for(run,spec)
        self.assertIsNone(value['percentage'])
        self.assertEqual(value['requirements'][0]['status'],'not_checked')
        self.assertEqual(value['requirements'][0]['missingChecks'],[{'deviceId':'d','checkId':'B'}])
        run={'coverage':{'planned':2},'devices':[{'id':'d','checks':[{'id':'A','outcome':'pass'},{'id':'B','outcome':'pass'}]}]}
        self.assertIsNone(compliance_for(run,spec)['percentage'])

    def test_nested_check_id_rejected_and_unrelated_service_not_resolved(self):
        with self.assertRaises(ValueError):
            validate_compliance({'requirements':[{'id':'R','title':'X','checkIds':[{}]}]})
        old={'findings':[{'id':'f','deviceId':'d','checkId':'TLS','port':443}]}
        new={'devices':[{'id':'d','checks':[{'id':'TLS','outcome':'pass','port':8443,'evidence':{'actual':True}}]}]}
        self.assertEqual(compare_runs(old,new)['resolved'],[])


if __name__ == '__main__':
    unittest.main()
