"""End-to-end local API tests. Network tests connect only to a loopback listener."""
import base64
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
        self.assertEqual(self.post('/api/vault', {}).status_code, 403)
        self.assertEqual(self.client.get('/api/users').status_code, 403)
        self.assertEqual(self.client.get('/api/logs').status_code, 403)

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
        self.assertEqual(self.client.get('/api/logs').json()['integrity']['valid'], True)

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
