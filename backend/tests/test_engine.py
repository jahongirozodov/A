"""Real loopback network checks plus lifecycle and credential boundary tests.

Run: python -m unittest discover -s backend/tests -p test_engine.py -v
No test scans an external or LAN address.
"""
from __future__ import annotations

import copy
import ipaddress
import json
import socket
import ssl
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

from backend.arkon import collectors, network
from backend.arkon.engine import AuditEngine
from backend.arkon.scope import address_in_scope, parse_scope


def authorized(**options):
    return {"scope": "127.0.0.1", "ports": [65534], "timeoutMs": 200, "concurrency": 2,
            "authorization": {"confirmed": True,
                "expiresAt": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat()}, **options}


def until(engine: AuditEngine, states=("complete", "stopped"), timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        snapshot = engine.snapshot()
        if snapshot["resultStatus"] in states:
            return snapshot
        time.sleep(0.01)
    raise AssertionError(f"Audit did not reach {states}: {engine.snapshot()}")


@contextmanager
def http_server(tls_context=None, delayed=False, redirect=False, redirect_to=None):
    received = []
    entered, release = threading.Event(), threading.Event()
    if not delayed:
        release.set()

    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            received.append({"method": "HEAD", "path": self.path, "headers": dict(self.headers)})
            entered.set()
            release.wait(timeout=2)
            self.send_response(302 if redirect else 200)
            self.send_header("Server", "LoopbackFixture/1")
            self.send_header("Set-Cookie", "session=do-not-collect")
            if redirect:
                self.send_header("Location", redirect_to or "http://example.invalid/escape?token=do-not-collect")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    if tls_context:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
    thread.start()
    try:
        yield server.server_port, received, entered, release
    finally:
        release.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@contextmanager
def certificate_contexts(expired=False, include_paths=False):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "loopback.test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=3))
            .not_valid_after(now - timedelta(days=1) if expired else now + timedelta(days=3))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                                                       x509.DNSName("loopback.test")]), critical=False)
            .sign(key, hashes.SHA256()))
    with tempfile.TemporaryDirectory() as temp:
        cert_path, key_path = Path(temp) / "cert.pem", Path(temp) / "key.pem"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert_path, key_path)
        client = ssl.create_default_context(cafile=str(cert_path))
        yield (server, client, str(cert_path)) if include_paths else (server, client)


class ScopeTests(unittest.TestCase):
    def test_explicit_mixed_scope_exclusions_and_duplicates(self):
        plan = parse_scope("127.0.0.0/30,127.0.0.2-127.0.0.4;::1", ["127.0.0.2", "127.0.0.4/32"])
        self.assertEqual(plan.addresses, ("127.0.0.1", "127.0.0.3", "::1"))
        self.assertEqual(plan.excluded_count, 2)

    def test_huge_cidr_is_rejected_before_expansion(self):
        before = time.monotonic()
        for scope in ("0.0.0.0/0", "::/0", "10.0.0.0-10.255.255.255"):
            with self.assertRaises(ValueError):
                parse_scope(scope, max_hosts=4096)
        self.assertLess(time.monotonic() - before, .5)

    def test_scope_limits_and_special_addresses(self):
        for scope in ("0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255",
                      "999.0.0.1", "http://127.0.0.1", "127.0.0.2-127.0.0.1", "fe80::1%eth0"):
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                parse_scope(scope)
        with self.assertRaises(ValueError):
            parse_scope("127.0.0.1-127.0.0.5", max_hosts=4)
        with self.assertRaises(ValueError):
            parse_scope("127.0.0.1", ["127.0.0.0/8"])

    def test_31_and_32_ranges(self):
        self.assertEqual(parse_scope("127.0.0.0/31").addresses, ("127.0.0.0", "127.0.0.1"))
        self.assertEqual(parse_scope("127.0.0.1/32").addresses, ("127.0.0.1",))

    def test_hostname_is_pinned_once_and_resolution_is_bounded(self):
        resolver = MagicMock(return_value=["127.0.0.1", "::1"])
        plan = parse_scope("host.example", resolver=resolver)
        self.assertEqual(plan.addresses, ("127.0.0.1", "::1"))
        self.assertEqual(plan.hostnames["127.0.0.1"], "host.example")
        resolver.assert_called_once()
        def sleepy(*_args, **_kwargs):
            time.sleep(.2)
            return ["127.0.0.1"]
        before = time.monotonic()
        with self.assertRaises(ValueError):
            parse_scope("host.example", resolver=sleepy, resolve_timeout=.02)
        self.assertLess(time.monotonic() - before, .15)

    def test_credentials_never_resolve_scope_dns(self):
        self.assertTrue(address_in_scope("127.0.0.1", "127.0.0.0/30"))
        self.assertFalse(address_in_scope("127.0.0.4", "127.0.0.0/30"))
        self.assertFalse(address_in_scope("127.0.0.1", "example.invalid"))


class NetworkTests(unittest.TestCase):
    def test_real_http_headers_are_bounded_no_redirect_no_cookies(self):
        with http_server(redirect=True) as (port, received, _entered, _release):
            with patch.object(network, "HTTP_PORTS", {port}):
                device = network.inspect_host("127.0.0.1", [port], timeout=.5)
        self.assertEqual(device["status"], "checked")
        self.assertEqual(device["category"], "other")
        self.assertIsNone(device["os"])
        self.assertIsNone(device["mac"])
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["path"], "/")
        self.assertNotIn("Authorization", received[0]["headers"])
        service = device["services"][0]
        self.assertTrue(service["protocolConfirmed"])
        self.assertEqual(service["evidence"]["details"]["statusCode"], 302)
        self.assertNotIn("do-not-collect", json.dumps(device))
        self.assertEqual(device["findings"][0]["checkId"], "NET-HTTP-CLEARTEXT")
        self.assertTrue(service["evidence"]["sha256"])

    def test_verified_tls_on_real_loopback(self):
        with certificate_contexts() as (server_tls, client_tls):
            with http_server(tls_context=server_tls) as (port, received, _entered, _release):
                with patch.object(network, "TLS_PORTS", {port}), patch.object(network, "HTTPS_PORTS", {port}):
                    device = network.inspect_host("127.0.0.1", [port], timeout=.8, tls_context=client_tls)
        service = device["services"][0]
        self.assertEqual(service["name"], "HTTPS")
        self.assertTrue(service["tls"]["verified"])
        self.assertEqual(len(received), 1)
        self.assertFalse(device["findings"])

    def test_http_redirect_to_https_is_observation_not_vulnerability(self):
        with http_server(redirect=True, redirect_to="https://example.invalid/") as (port, received, _entered, _release):
            with patch.object(network, "HTTP_PORTS", {port}):
                device = network.inspect_host("127.0.0.1", [port], timeout=.5)
        self.assertEqual(len(received), 1)
        self.assertFalse(device["findings"])
        self.assertTrue(device["services"][0]["protocolConfirmed"])

    def test_untrusted_tls_extracts_certificate_without_http(self):
        with certificate_contexts() as (server_tls, _client_tls):
            with http_server(tls_context=server_tls) as (port, received, _entered, _release):
                with patch.object(network, "TLS_PORTS", {port}), patch.object(network, "HTTPS_PORTS", {port}):
                    device = network.inspect_host("127.0.0.1", [port], timeout=.8)
        details = device["services"][0]["tls"]
        self.assertFalse(details["verified"])
        self.assertEqual(details["validationError"], "untrusted_chain")
        self.assertTrue(details["certificateObservationOnly"])
        self.assertFalse(details["applicationDataSent"])
        self.assertEqual(received, [])
        self.assertTrue(details["certificate"]["sha256Fingerprint"])

    def test_refused_port_is_responsive_not_offline(self):
        # Closed loopback ports can be silently filtered by the host firewall.
        # Inject the measured transport result, not the machine's firewall policy.
        port = 49152
        with patch.object(network.socket, "create_connection", side_effect=ConnectionRefusedError(10061, "refused")):
            device = network.inspect_host("127.0.0.1", [port], .2)
        self.assertTrue(device["responsive"])
        self.assertEqual(device["status"], "limited")
        self.assertEqual(device["services"], [])
        self.assertFalse(device["findings"])
        self.assertEqual(device["checks"][0]["evidence"]["details"]["refusedPorts"], [port])

    def test_port_timeout_never_proves_a_host_responded(self):
        port = 49152
        with patch.object(network.socket, "create_connection", side_effect=TimeoutError("timed out")):
            device = network.inspect_host("127.0.0.1", [port], .2)
        self.assertFalse(device["responsive"])
        self.assertEqual(device["status"], "unreachable")
        self.assertEqual(device["services"], [])
        self.assertFalse(device["findings"])
        self.assertEqual(device["checks"][0]["outcome"], "unreachable")
        self.assertEqual(device["checks"][0]["evidence"]["details"]["timedOutPorts"], [port])


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.engines = []

    def tearDown(self):
        for engine in self.engines:
            engine.shutdown()

    def engine(self, **kwargs):
        engine = AuditEngine(**kwargs)
        self.engines.append(engine)
        return engine

    def test_real_audit_snapshot_and_persistence(self):
        persisted = []
        with http_server() as (port, _received, _entered, _release):
            with patch.object(network, "HTTP_PORTS", {port}):
                engine = self.engine(on_snapshot=lambda value: persisted.append(copy.deepcopy(value)))
                initial = engine.start(authorized(ports=[port]))
                final = until(engine)
        self.assertEqual(final["resultStatus"], "complete")
        self.assertEqual(final["progress"], 100)
        self.assertFalse(final["demo"])
        self.assertEqual(final["schemaVersion"], "2.0")
        self.assertEqual(initial["auditId"], final["auditId"])
        self.assertEqual(final["coverage"], {"planned": 1, "discovered": 1, "checked": 0, "limited": 1, "unreachable": 0, "pending": 0})
        self.assertEqual(persisted[-1]["resultStatus"], "complete")
        self.assertGreaterEqual(len(persisted), 4)
        self.assertTrue(any(item["outcome"] == "not_checked" for item in final["devices"][0]["checks"]))
        final["devices"].clear()
        self.assertEqual(len(engine.snapshot()["devices"]), 1)

    def test_pause_freezes_entire_snapshot_then_resume(self):
        with http_server(delayed=True) as (port, _received, entered, release):
            with patch.object(network, "HTTP_PORTS", {port}):
                engine = self.engine()
                initial = engine.start(authorized(ports=[port], timeoutMs=1500))
                self.assertTrue(entered.wait(1))
                paused = engine.control(initial["auditId"], "pause")
                release.set()
                time.sleep(.12)
                self.assertEqual(paused, engine.snapshot())
                resumed = engine.control(initial["auditId"], "resume")
                self.assertIn(resumed["resultStatus"], ("running", "complete"))
                final = until(engine)
                self.assertEqual(final["coverage"]["limited"], 1)

    def test_stop_is_partial_and_frozen_with_inflight_work(self):
        with http_server(delayed=True) as (port, _received, entered, release):
            with patch.object(network, "HTTP_PORTS", {port}):
                engine = self.engine()
                initial = engine.start(authorized(ports=[port], timeoutMs=1500))
                self.assertTrue(entered.wait(1))
                stopped = engine.control(initial["auditId"], "stop")
                release.set()
                time.sleep(.12)
                self.assertEqual(stopped, engine.snapshot())
                self.assertTrue(stopped["partial"])
                self.assertFalse(stopped["complete"])
                self.assertEqual(stopped["coverage"]["pending"], 1)
                self.assertEqual(engine.control(initial["auditId"], "resume")["resultStatus"], "stopped")

    def test_authorization_expiry_stops_inflight_and_new_work(self):
        with http_server(delayed=True) as (port, _received, entered, release):
            with patch.object(network, "HTTP_PORTS", {port}):
                engine = self.engine()
                expiry = (datetime.now(timezone.utc) + timedelta(milliseconds=150)).isoformat()
                engine.start(authorized(ports=[port], timeoutMs=1500,
                    authorization={"confirmed": True, "expiresAt": expiry}))
                self.assertTrue(entered.wait(1))
                final = until(engine)
                release.set()
                self.assertEqual(final["resultStatus"], "stopped")
                self.assertTrue(any("muddati tugadi" in item["message"] for item in final["events"]))

    def test_scope_exclusion_prevents_any_excluded_probe(self):
        with patch("backend.arkon.engine.inspect_host", wraps=network.inspect_host) as inspect:
            engine = self.engine()
            engine.start(authorized(scope="127.0.0.1-127.0.0.3", exclusions=["127.0.0.2", "127.0.0.3"]))
            result = until(engine)
            self.assertEqual(result["coverage"]["planned"], 1)
            self.assertEqual([call.args[0] for call in inspect.call_args_list], ["127.0.0.1"])

    def test_invalid_authorization_and_settings_never_start_network(self):
        engine = self.engine()
        cases = [authorized(authorization={"confirmed": False}),
                 authorized(authorization={"confirmed": True, "expiresAt": "2020-01-01T00:00:00Z"}),
                 authorized(authorization={"confirmed": True, "expiresAt": "2030-01-01T00:00:00"}),
                 authorized(ports=[]), authorized(ports=[True]), authorized(concurrency=0),
                 authorized(timeoutMs=0), authorized(maxHosts=0), authorized(credentialIds="abc")]
        with patch("backend.arkon.engine.inspect_host") as inspect:
            for request in cases:
                with self.subTest(request=request), self.assertRaises(ValueError):
                    engine.start(request)
            inspect.assert_not_called()

    def test_persistence_error_stops_before_probes(self):
        engine = self.engine(on_snapshot=MagicMock(side_effect=OSError("disk failure")))
        with patch("backend.arkon.engine.inspect_host") as inspect:
            result = engine.start(authorized())
            self.assertEqual(result["resultStatus"], "stopped")
            self.assertIn("persistenceError", result)
            inspect.assert_not_called()

    def test_busy_includes_final_checkpoint(self):
        checkpoint, release = threading.Event(), threading.Event()
        def persist(snapshot):
            if snapshot["resultStatus"] == "complete":
                checkpoint.set()
                release.wait(timeout=2)
        engine = self.engine(on_snapshot=persist)
        engine.start(authorized())
        self.assertTrue(checkpoint.wait(1))
        self.assertEqual(engine.snapshot()["resultStatus"], "complete")
        self.assertTrue(engine.is_busy())
        with self.assertRaises(RuntimeError):
            engine.start(authorized())
        release.set()
        deadline = time.monotonic() + 1
        while engine.is_busy() and time.monotonic() < deadline:
            time.sleep(.01)
        self.assertFalse(engine.is_busy())

    def test_credentials_are_scoped_and_never_in_snapshot(self):
        secret = "SUPER-SECRET-DO-NOT-EXPORT"
        records = {"one": {"kind": "ssh", "scope": "127.0.0.1/32", "username": "test", "password": secret},
                   "two": {"kind": "ssh", "scope": "127.0.0.2/32", "password": "OTHER-SECRET"}}
        auth_result = {"checks": [network.check("LIN-OS", "OS", "observed", network.evidence("test", "127.0.0.1", {"os": "Linux"}))],
                       "findings": [], "inventory": {"osName": "Linux"}, "limitations": []}
        with patch("backend.arkon.engine.collect_for_host", return_value=auth_result) as collector:
            engine = self.engine(credential_lookup=records.get)
            engine.start(authorized(credentialIds=["one", "two"]))
            result = until(engine)
            self.assertEqual(len(collector.call_args.args[1]), 1)
            self.assertEqual(collector.call_args.args[1][0]["password"], secret)
            self.assertNotIn(secret, json.dumps(result))
            self.assertEqual(result["devices"][0]["os"], "Linux")

    def test_individual_collector_failure_does_not_abort_other_hosts(self):
        def inspect(ip, *args, **kwargs):
            if ip == "127.0.0.1":
                raise RuntimeError("host error")
            return network.inspect_host(ip, *args, **kwargs)
        with patch("backend.arkon.engine.inspect_host", side_effect=inspect):
            engine = self.engine()
            engine.start(authorized(scope="127.0.0.1,127.0.0.2"))
            result = until(engine)
            self.assertEqual(result["resultStatus"], "complete")
            self.assertEqual(result["coverage"]["pending"], 0)
            self.assertEqual(len(result["devices"]), 2)

    def test_exact_knowledge_matches_remain_tentative_not_findings(self):
        auth_result = {"checks": [network.check("LIN-PACKAGES", "Packages", "observed")],
                       "findings": [], "inventory": {"LIN-PACKAGES": "sample-product\t1.2.3\nother-product\t9.9"}, "limitations": []}
        def lookup(product, version):
            return [{"id": "TEST-ADVISORY", "product": "sample-product", "versions": ["1.2.3"], "cvss": 9.8}] if (product, version) == ("sample-product", "1.2.3") else []
        credential = {"kind": "ssh", "scope": "127.0.0.1", "password": "secret"}
        with patch("backend.arkon.engine.collect_for_host", return_value=auth_result):
            engine = self.engine(credential_lookup=lambda _id: credential, knowledge_lookup=lookup)
            engine.start(authorized(credentialIds=["credential-one"]))
            result = until(engine)
        self.assertEqual(len(result["advisories"]), 1)
        self.assertEqual(result["advisories"][0]["matchStatus"], "candidate")
        self.assertTrue(result["advisories"][0]["manualValidationRequired"])
        self.assertEqual(result["findings"], [])
        knowledge = [item for item in result["devices"][0]["checks"] if item["id"] == "KNOWLEDGE-MATCH"]
        self.assertEqual(knowledge[0]["outcome"], "tentative")


class CollectorTests(unittest.TestCase):
    def test_domain_admin_never_used_for_endpoint(self):
        credentials = [{"kind": "windows", "scope": "127.0.0.1", "domainAdmin": True, "password": "secret"}]
        with patch.object(collectors, "collect_windows") as windows:
            result = collectors.collect_for_host("127.0.0.1", credentials)
            windows.assert_not_called()
            self.assertEqual(result["checks"][0]["outcome"], "not_applicable")

    def test_out_of_scope_credentials_never_used(self):
        with patch.object(collectors, "collect_ssh") as ssh:
            result = collectors.collect_for_host("127.0.0.1", [{"kind": "ssh", "scope": "127.0.0.2"}])
            ssh.assert_not_called()
            self.assertEqual(result["checks"], [])

    def test_ssh_requires_known_host_file(self):
        result = collectors.collect_ssh("127.0.0.1", {"username": "x", "password": "secret"})
        self.assertEqual(result["checks"][0]["outcome"], "not_checked")
        self.assertNotIn("secret", json.dumps(result))

    def test_windows_credentials_are_stdin_only_and_no_mutation(self):
        payload = {"kind": "windows", "username": "x; Invoke-Expression BAD", "password": "secret-$(BAD)", "scope": "127.0.0.1"}
        process = MagicMock()
        process.communicate.return_value = (json.dumps({"connected": True, "records": [
            {"key": "os", "status": "observed", "data": [{"Caption": "Windows Test", "Version": "1"}]}]}).encode(), b"")
        with patch.object(collectors.sys, "platform", "win32"), patch.object(collectors.subprocess, "Popen", return_value=process) as popen:
            result = collectors.collect_windows("127.0.0.1", payload)
        arguments = " ".join(popen.call_args.args[0])
        self.assertNotIn(payload["username"], arguments)
        self.assertNotIn(payload["password"], arguments)
        stdin = json.loads(process.communicate.call_args.args[0])
        self.assertEqual(stdin["password"], payload["password"])
        self.assertEqual(stdin["ip"], "127.0.0.1")
        self.assertNotIn("Invoke-CimMethod", collectors.WINDOWS_CIM_SCRIPT)
        self.assertNotIn("Win32_Product", collectors.WINDOWS_CIM_SCRIPT)
        self.assertEqual(result["inventory"]["osName"], "Windows Test")
        self.assertNotIn(payload["password"], json.dumps(result))

    def test_unsupported_connector_is_not_a_pass(self):
        result = collectors.collect_for_host("127.0.0.1", [{"kind": "snmp", "scope": "127.0.0.1", "authKey": "secret"}])
        self.assertEqual(result["checks"][0]["outcome"], "not_checked")
        self.assertFalse(result["findings"])

    def _ldap_fixture(self, large=False):
        class Fixture:
            def __init__(self):
                self.calls = []
                self.response = []
                self.result = {"result": 0}
                self.pages = {}
            def bind(self):
                return True
            def unbind(self):
                return True
            def search(self, base, query, **kwargs):
                self.calls.append((base, query, kwargs))
                if base == "":
                    attrs = {"defaultNamingContext": ["DC=test,DC=local"], "dnsHostName": "dc.test.local", "domainFunctionality": 7}
                elif query == "(objectClass=domainDNS)":
                    attrs = {"minPwdLength": 14, "pwdProperties": 1, "objectSid": "S-1-5-21-100-200-300"}
                elif "objectClass=group" in query:
                    attrs = {"cn": "Domain Admins", "objectSid": "S-1-5-21-100-200-300-512", "adminCount": 1,
                             "member;range=0-*": ["CN=Administrator,DC=test,DC=local"]}
                elif "objectCategory=computer" in query:
                    attrs = {"cn": "DC01", "dNSHostName": "dc.test.local", "operatingSystem": "Windows Server"}
                elif "objectClass=trustedDomain" in query:
                    attrs = {"cn": "partner.test", "trustPartner": "partner.test", "trustDirection": 3}
                else:
                    old = datetime.now(timezone.utc) - timedelta(days=180)
                    filetime = int((old - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)
                    attrs = {"sAMAccountName": "review-candidate", "userAccountControl": "4194816", "lastLogonTimestamp": str(filetime)}
                attrs["unicodePwd"] = "LDAP-SECRET-MUST-NOT-EXPORT"
                attrs["msLAPS-Password"] = "LAPS-SECRET-MUST-NOT-EXPORT"
                self.response = [{"type": "searchResEntry", "dn": "CN=Fixture," + base,
                                  "attributes": copy.deepcopy(attrs)}]
                self.result = {"result": 0}
                if large and kwargs.get("paged_size"):
                    self.pages[query] = self.pages.get(query, 0) + 1
                    self.response *= kwargs["paged_size"]
                    self.result["controls"] = {"1.2.840.113556.1.4.319": {"value": {"cookie": f"page-{self.pages[query]}".encode()}}}
                return True
        return Fixture()

    def test_ad_advanced_readonly_scoped_and_no_secret_attributes(self):
        import ldap3
        fixture = self._ldap_fixture()
        credential = {"kind": "ad", "scope": "127.0.0.1", "username": "audit@test.local", "password": "vault-secret",
                      "domainAdmin": True, "expectedHostname": "dc.test.local"}
        with patch.object(ldap3, "Server") as server, patch.object(ldap3, "Tls") as tls, patch.object(ldap3, "Connection", return_value=fixture) as connection:
            result = collectors.collect_ad("127.0.0.1", credential)
        self.assertEqual(server.call_args.args[0], "127.0.0.1")
        self.assertTrue(server.call_args.kwargs["use_ssl"])
        self.assertEqual(tls.call_args.kwargs["validate"], ssl.CERT_REQUIRED)
        self.assertEqual(tls.call_args.kwargs["sni"], "dc.test.local")
        self.assertFalse(connection.call_args.kwargs["auto_referrals"])
        self.assertFalse(connection.call_args.kwargs["auto_range"])
        self.assertTrue(connection.call_args.kwargs["read_only"])
        self.assertEqual(len(fixture.calls), 6)
        self.assertTrue(all(call[2]["dereference_aliases"] == ldap3.DEREF_NEVER for call in fixture.calls))
        requested = [attribute.lower() for _base, _query, options in fixture.calls for attribute in options["attributes"]]
        self.assertNotIn("unicodepwd", requested)
        self.assertNotIn("mslaps-password", requested)
        serialized = json.dumps(result)
        self.assertNotIn("LDAP-SECRET", serialized)
        self.assertNotIn("LAPS-SECRET", serialized)
        self.assertNotIn("vault-secret", serialized)
        self.assertEqual(result["inventory"]["AD-PRIVILEGED-GROUPS"][0]["classification"], "known_privileged_sid")
        self.assertTrue(result["inventory"]["AD-ACCOUNT-METADATA"][0]["inactiveCandidate"])
        self.assertFalse(result["findings"])

    def test_ad_advanced_paging_is_bounded_and_reports_truncation(self):
        import ldap3
        fixture = self._ldap_fixture(large=True)
        credential = {"kind": "ad", "scope": "127.0.0.1", "username": "delegated", "password": "secret", "advanced": True}
        with patch.object(ldap3, "Server"), patch.object(ldap3, "Tls"), patch.object(ldap3, "Connection", return_value=fixture):
            result = collectors.collect_ad("127.0.0.1", credential)
        advanced_rows = sum(len(rows) for key, rows in result["inventory"].items() if key in collectors.AD_ADVANCED_ATTRIBUTES)
        self.assertEqual(advanced_rows, 1000)
        self.assertLessEqual(len(fixture.calls), 14)
        self.assertTrue(any(item["id"].endswith("-COVERAGE") and item["outcome"] == "not_checked" for item in result["checks"]))
        self.assertFalse(result["findings"])

    def test_ad_without_advanced_flag_runs_basic_and_out_of_scope_never_connects(self):
        import ldap3
        fixture = self._ldap_fixture()
        credential = {"kind": "ad", "scope": "127.0.0.1", "username": "delegated", "password": "secret"}
        with patch.object(ldap3, "Server") as server, patch.object(ldap3, "Tls"), patch.object(ldap3, "Connection", return_value=fixture):
            result = collectors.collect_ad("127.0.0.1", credential)
            self.assertEqual(len(fixture.calls), 2)
            self.assertTrue(any(item["id"] == "AD-ADVANCED" for item in result["checks"]))
            server.reset_mock()
            result = collectors.collect_ad("127.0.0.2", credential)
            server.assert_not_called()
            self.assertEqual(result["checks"][0]["outcome"], "not_applicable")


if __name__ == "__main__":
    unittest.main()
