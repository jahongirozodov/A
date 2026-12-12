"""QA-02 ... QA-25: the laboratory evidence behind the acceptance checks that a computer alone can give.

Every test here talks to this computer only (127.0.0.1 and its loopback aliases, controlled fake services, a temporary data folder). They are
evidence that the behaviour exists and holds in the controlled lab; they are not the acceptance itself. Real acceptance still needs the things
``docs/REMAINING_GAPS.md`` names per item (a clean Windows machine, a signing certificate, real devices, a domain, a load lab, an independent review).
Nothing here sets an item to validated.

What is covered, by requirement:

* QA-02 the whole local flow works with the outbound guard armed and nothing was refused; the built page loads no outside resource.
* QA-03 / QA-04 an audit with an unreachable domain controller, or with no Domain Admin at all, still finishes and judges no domain control as passed.
* QA-10 no connection reaches an excluded or unlisted address, not even through a redirect that points there.
* QA-11 secrets of every kind of account reach neither the disk (database, write-ahead log, key file, backup) nor any response or report.
* QA-12 a stop cancels the work that was not started, the partial result is stored and stays frozen.
* QA-13 a restart marks the running audit as interrupted, keeps what was saved and never re-launches it.
* QA-14 duplicate rows are merged and counted, and an ambiguous finding is never guessed onto one of several devices.
* QA-15 a retest closes a finding only with fresh, whole, non-duplicated proof of the same device.
* QA-16 the topology tells confirmed, logical, estimated and unknown links apart on one picture.
* QA-23 a live audit shows only what was probed; an import never poses as a live result.
* QA-24 a failing module is one error row of that module and no other module or host is lost.
* QA-25 the scripts the Windows reads run are limited to read-only cmdlets and getters, and the limits that protect fragile devices are enforced.
"""
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import importlib
import io
import json
import re
import shutil
import socket
import socketserver
import sys
import tempfile
import threading
import time
import unittest
import zipfile
import zlib
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient

from arkon import egress, network
from arkon.analysis import check_metrics
from arkon.api import create_app
from arkon.engine import MODULE_TITLES, AuditEngine
from arkon.network import check, evidence
from arkon.retest import evaluate
from arkon.topology import build_topology
from arkon.vuln_records import build_records

ROOT = Path(__file__).resolve().parents[2]
PASSWORD = "Test-password-42!"


def future(minutes=5):
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()


def authorized(**options):
    return {"scope": "127.0.0.1", "ports": [65534], "timeoutMs": 200, "concurrency": 2,
            "authorization": {"confirmed": True, "expiresAt": future(2)}, **options}


def until(engine, states=("complete", "stopped"), timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        snapshot = engine.snapshot()
        if snapshot["resultStatus"] in states:
            return snapshot
        time.sleep(0.01)
    raise AssertionError(f"Audit did not reach {states}: {engine.snapshot()}")


class EngineCase(unittest.TestCase):
    def setUp(self):
        self.engines = []

    def tearDown(self):
        for engine in self.engines:
            engine.shutdown()

    def engine(self, **kwargs):
        engine = AuditEngine(**kwargs)
        self.engines.append(engine)
        return engine


class ApiCase(unittest.TestCase):
    """One local application on a temporary data folder, with an administrator signed in."""

    def open_app(self, directory=None, setup=True):
        self.data_dir = Path(directory or tempfile.mkdtemp(prefix="arkon-lab-"))
        self.addCleanup(shutil.rmtree, self.data_dir, ignore_errors=True)
        client = TestClient(create_app(self.data_dir, allow_test_host=True), raise_server_exceptions=False)
        client.__enter__()
        self.addCleanup(client.__exit__, None, None, None)
        csrf = client.get("/api/bootstrap").json()["csrf"]
        if setup:
            response = client.post("/api/setup", json={"username": "admin", "password": PASSWORD}, headers={"X-CSRF-Token": csrf})
            self.assertEqual(response.status_code, 200, response.text)
            csrf = response.json()["csrf"]
        return client, csrf

    def setUp(self):
        self.client, self.csrf = self.open_app()

    def post(self, path, value, client=None, csrf=None):
        return (client or self.client).post(path, json=value, headers={"X-CSRF-Token": csrf or self.csrf})

    def start(self, **fields):
        body = {"scope": "127.0.0.1", "ports": [65534], "timeoutMs": 200, "concurrency": 1, "authorization": {"confirmed": True, "expiresAt": future()}, **fields}
        response = self.post("/api/audits", body)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["auditId"]

    def wait(self, ident, timeout=40, client=None):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            run = (client or self.client).get("/api/audits/" + ident).json()
            engine = (client or self.client).app.state.arkon.engine
            if run.get("resultStatus") in {"complete", "stopped", "failed", "interrupted"} and not engine.is_busy():  # the thread ends a moment after the result shows
                return run
            time.sleep(0.05)
        self.fail("The audit did not finish in time.")

    def import_file(self, value, name="lab.json"):
        response = self.post("/api/import", {"filename": name, "contentBase64": base64.b64encode(json.dumps(value).encode()).decode()})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()


class Tally(socketserver.ThreadingTCPServer):
    """A listener that only counts how many connections reached it."""
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address):
        super().__init__(address, socketserver.BaseRequestHandler)
        self.accepted = 0

    def verify_request(self, request, client_address):
        self.accepted += 1
        return False


def serve(server):
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    return server


class OutOfScopeTests(EngineCase):
    """QA-10: the number of active requests that go outside the scope is zero."""

    def redirecting(self, address, port, target):
        class Handler(BaseHTTPRequestHandler):
            def answer(self):
                self.send_response(302)
                self.send_header("Location", f"http://{target}:{port}/escape")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_HEAD = do_GET = answer

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer((address, port), Handler)
        server.daemon_threads = True
        return serve(server)

    def test_no_connection_reaches_an_excluded_or_unlisted_address_even_when_a_service_redirects_there(self):
        first = self.redirecting("127.0.0.1", 0, "127.0.0.2")
        port = first.server_port
        try:
            third = self.redirecting("127.0.0.3", port, "127.0.0.4")
            excluded, unlisted = Tally(("127.0.0.2", port)), Tally(("127.0.0.4", port))
        except OSError:
            first.shutdown()
            self.skipTest("The loopback aliases 127.0.0.2-4 are not available on this computer.")
        serve(excluded), serve(unlisted)
        seen, real_connect, real_connect_ex = [], socket.socket.connect, socket.socket.connect_ex

        def recording(original):
            def wrapper(sock, address, *args, **kwargs):
                if isinstance(address, tuple):
                    seen.append(str(address[0]))
                return original(sock, address, *args, **kwargs)
            return wrapper

        try:
            with (patch.object(network, "HTTP_PORTS", {port}), patch.object(socket.socket, "connect", recording(real_connect)),
                  patch.object(socket.socket, "connect_ex", recording(real_connect_ex))):
                engine = self.engine()
                engine.start(authorized(scope="127.0.0.1-127.0.0.3", exclusions=["127.0.0.2"], ports=[port], timeoutMs=1000))
                result = until(engine)
            time.sleep(0.2)
            self.assertEqual(result["resultStatus"], "complete")
            self.assertEqual({"127.0.0.1", "127.0.0.3"} - set(seen), set(), "the in-scope hosts were never probed: the test would prove nothing")
            self.assertEqual(set(seen) - {"127.0.0.1", "127.0.0.3"}, set())
            self.assertEqual((excluded.accepted, unlisted.accepted), (0, 0))
            self.assertEqual(sorted(device["ip"] for device in result["devices"]), ["127.0.0.1", "127.0.0.3"], "devices are kept in the order they finish")
            self.assertEqual(result["coverage"]["planned"], 2)
            for device in result["devices"]:
                for item in device["checks"]:
                    proof = item.get("evidence") or {}
                    self.assertNotIn(proof.get("target"), {"127.0.0.2", "127.0.0.4"}, item["id"])
        finally:
            for server in (first, third, excluded, unlisted):
                server.shutdown()
                server.server_close()


class OfflineFlowTests(ApiCase):
    """QA-02: every main function works without the Internet, with the outbound guard armed."""

    def test_the_whole_local_flow_works_with_the_guard_armed_and_nothing_is_refused(self):
        self.assertTrue(egress.installed(), "the application arms the guard while it serves")
        self.assertTrue(egress.is_allowed("127.0.0.1"))
        for outside in ("192.0.2.1", "198.51.100.7", "203.0.113.9", "8.8.8.8", "example.com"):
            self.assertFalse(egress.is_allowed(outside), outside)
        egress.reset_counters()
        with Tally(("127.0.0.1", 0)) as listener:
            listener.accepted = 0
            serve(listener)
            port = listener.server_address[1]
            ident = self.start(ports=[port])
            run = self.wait(ident)
        self.assertEqual(run["resultStatus"], "complete")
        imported = self.import_file({"devices": [{"ip": "192.0.2.10", "name": "dev", "services": [{"port": 80, "name": "HTTP"}]}]})
        for path in ("/api/audits/%s/topology" % ident, "/api/audits/%s/directions" % ident, "/api/inventory", "/api/findings", "/api/settings", "/api/policy",
                     "/api/compliance", "/api/vulnerabilities", "/api/knowledge", "/api/license", "/api/logs", "/api/diagnostics", "/api/catalog"):
            self.assertEqual(self.client.get(path).status_code, 200, path)
        for kind in ("technical", "management", "inventory"):
            for fmt in ("json", "html", "csv", "xlsx", "docx", "pdf"):
                response = self.client.get(f"/api/audits/{ident}/report?type={kind}&format={fmt}")
                self.assertEqual(response.status_code, 200, (kind, fmt, response.text[:200]))
        self.assertEqual(self.client.get("/api/audits/" + imported["auditId"]).status_code, 200)
        backup = self.post("/api/backup", {"password": "Zaxira-uchun-uzun-parol-55"})
        self.assertEqual(backup.status_code, 200)
        self.assertEqual(egress.status()["denied"], 0, "something tried to leave the computer during an ordinary session")

    def test_the_built_page_loads_nothing_from_outside(self):
        page = (ROOT / "index.html").read_text(encoding="utf-8")
        outside = re.findall(r"""(?:src|href|action|poster|data)\s*=\s*["']\s*(?:https?:)?//[^"']+""", page, re.I)
        outside += re.findall(r"""url\(\s*["']?\s*(?:https?:)?//[^)]+""", page, re.I)
        outside += re.findall(r"""@import\s+(?:url\()?["']?\s*(?:https?:)?//[^;]+""", page, re.I)
        self.assertEqual(outside, [])
        self.assertEqual(re.findall(r"<(?:script|link|iframe|img|source|video|audio)\b[^>]*\b(?:src|href)\s*=\s*[\"']https?:", page, re.I), [])


class DomainFreeTests(ApiCase):
    """QA-03 / QA-04: no domain, or no Domain Admin, never stops the audit and never turns into a pass."""

    def judged_directory_controls(self, run):
        passes = []
        for device in run["devices"]:
            for item in device["checks"]:
                if str(item.get("id", "")).startswith(("AD-", "AD-DIR")) and str(item.get("outcome")).lower() in {"pass", "passed", "compliant"}:
                    passes.append(item["id"])
        return passes

    def test_an_unreachable_domain_controller_does_not_stop_the_audit_and_nothing_directory_related_passes(self):
        saved = self.post("/api/vault", {"kind": "ad", "scope": "127.0.0.1", "username": "audit@corp.example.test", "password": "Lab-only-secret-ad-9",
                                         "expectedHostname": "dc01.corp.example.test"})
        self.assertEqual(saved.status_code, 200, saved.text)
        ident = self.start(credentialIds=[saved.json()["id"]], collectorTimeoutMs=1000)
        run = self.wait(ident)
        self.assertEqual(run["resultStatus"], "complete")
        self.assertEqual(run["coverage"]["pending"], 0)
        self.assertEqual(self.judged_directory_controls(run), [])
        self.assertEqual(len(run["devices"]), 1)
        self.assertNotIn("Lab-only-secret-ad-9", json.dumps(run))

    def test_an_audit_without_any_account_or_domain_admin_finishes_and_says_what_was_not_checked(self):
        ident = self.start()
        run = self.wait(ident)
        self.assertEqual(run["resultStatus"], "complete")
        ids = {item["id"]: item["outcome"] for item in run["devices"][0]["checks"]}
        self.assertEqual(ids["AUTH-NOT-CONFIGURED"], "not_checked")
        self.assertEqual(self.judged_directory_controls(run), [])
        self.assertIsNone(run["checkMetrics"]["compliancePercent"])

    def test_a_domain_admin_profile_without_its_session_password_is_reported_and_the_audit_still_ends(self):
        credential = {"id": "cred-da", "kind": "ad", "scope": "127.0.0.1", "domainAdmin": True, "username": "da@example.local"}
        engine = AuditEngine(credential_lookup=lambda ident: dict(credential) if ident == "cred-da" else None)
        try:
            engine.start(authorized(credentialIds=["cred-da"], collectorTimeoutMs=1000))
            result = until(engine, timeout=30)
        finally:
            engine.shutdown()
        self.assertEqual(result["resultStatus"], "complete")
        self.assertTrue(any("Domain Admin hisobi uchun parol sessiyada yo‘q" in item["message"] for item in result["events"]))
        for device in result["devices"]:
            self.assertFalse([item["id"] for item in device["checks"] if str(item["id"]).startswith("AD-") and item["outcome"] in {"pass", "compliant"}])


class NoPlaintextSecretTests(ApiCase):
    """QA-11: no secret is kept in readable form, whatever the account kind and wherever it could leak."""

    def forms(self, secret):
        raw = secret.encode("utf-8")
        return {"raw": raw, "base64": base64.b64encode(raw), "base64url": base64.urlsafe_b64encode(raw), "hex": binascii.hexlify(raw), "utf16": secret.encode("utf-16-le"),
                "json": json.dumps(secret, ensure_ascii=True)[1:-1].encode(), "json-utf8": json.dumps(secret, ensure_ascii=False)[1:-1].encode(),
                "url": quote(secret, safe="").encode()}

    def blobs(self, data):
        """The bytes as they are, plus every member of a zip container and every Flate stream inside."""
        yield data
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for name in archive.namelist():
                    yield archive.read(name)
        for match in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
            try:
                yield zlib.decompress(match.group(1).strip())
            except Exception:
                continue

    def test_secrets_of_every_account_kind_reach_neither_the_disk_nor_any_response_or_report(self):
        secrets = {"windows": 'Win"Secret\\QA11-ž-4417', "ssh": "Ssh-Secret-QA11-7301?&=", "ad": "Ad-Secret-QA11-2290/+", "snmpAuth": "SnmpAuthKey-QA11-8812",
                   "snmpPriv": "SnmpPrivKey-QA11-6643", "restconf": "Restconf-Secret-QA11-5527", "onvif": "Onvif-Secret-QA11-3398"}
        payloads = [{"kind": "windows", "scope": "127.0.0.1", "username": "winaudit", "password": secrets["windows"]},
                    {"kind": "ssh", "scope": "127.0.0.1", "username": "auditor", "password": secrets["ssh"]},
                    {"kind": "ad", "scope": "127.0.0.1", "username": "audit@corp.example.test", "password": secrets["ad"], "expectedHostname": "dc01.corp.example.test"},
                    {"kind": "snmp", "scope": "127.0.0.1", "username": "snmpuser", "authKey": secrets["snmpAuth"], "privKey": secrets["snmpPriv"]},
                    {"kind": "restconf", "scope": "127.0.0.1", "username": "fixture", "password": secrets["restconf"], "expectedModel": "Fixture-M2"},
                    {"kind": "onvif", "scope": "127.0.0.1", "username": "cam", "password": secrets["onvif"]}]
        ids = []
        for payload in payloads:
            response = self.post("/api/vault", payload)
            self.assertEqual(response.status_code, 200, (payload["kind"], response.text))
            ids.append(response.json()["id"])
        for ident in ids:
            self.assertIn(self.post(f"/api/vault/{ident}/test", {}).status_code, {200, 400, 409, 422, 502, 503})
        audit = self.start(credentialIds=ids, collectorTimeoutMs=1000)
        run = self.wait(audit, timeout=90)
        self.assertEqual(run["resultStatus"], "complete")
        responses = {"vault-list": self.client.get("/api/vault").content}
        for path in ("/api/bootstrap", "/api/settings", "/api/audits", "/api/audits/" + audit, f"/api/audits/{audit}/topology", f"/api/audits/{audit}/directions",
                     "/api/inventory", "/api/inventory/changes", "/api/findings", "/api/vulnerabilities", "/api/logs", "/api/diagnostics", "/api/users", "/api/policy",
                     "/api/compliance", "/api/connection-methods", f"/api/audits/{audit}/risk", f"/api/audits/{audit}/remediation-plan", f"/api/audits/{audit}/report-history"):
            response = self.client.get(path)
            self.assertLess(response.status_code, 500, path)
            responses[path] = response.content
        for kind in ("technical", "management", "inventory", "compliance", "action_plan", "risk_register"):
            for fmt in ("json", "html", "csv", "xlsx", "docx", "pdf"):
                response = self.client.get(f"/api/audits/{audit}/report?type={kind}&format={fmt}")
                self.assertLess(response.status_code, 500, (kind, fmt))
                if response.status_code == 200:
                    responses[f"report-{kind}-{fmt}"] = response.content
        responses["backup"] = self.post("/api/backup", {"password": "Zaxira-uchun-uzun-parol-55"}).content
        searched = 0
        for name, secret in secrets.items():
            for form, needle in self.forms(secret).items():
                for where, content in responses.items():
                    for blob in self.blobs(content):
                        searched += 1
                        self.assertNotIn(needle, blob, f"{name}/{form} appeared in {where}")
        self.assertGreater(searched, 400)
        # the disk: the database, its write-ahead log and shared memory, the key file, every other file of the data folder
        files = [path for path in self.data_dir.rglob("*") if path.is_file()]
        self.assertTrue(any(path.suffix == ".db" or "arkon" in path.name for path in files))
        for path in files:
            content = path.read_bytes()
            for name, secret in secrets.items():
                for form, needle in self.forms(secret).items():
                    for blob in self.blobs(content):
                        self.assertNotIn(needle, blob, f"{name}/{form} found in {path.name}")


class CancelTests(ApiCase):
    """QA-12: a stop cancels the new work, keeps the partial result and freezes it."""

    def test_stop_cancels_the_hosts_that_were_not_started_and_the_stored_partial_result_stays_frozen(self):
        inspected, entered, release = [], threading.Event(), threading.Event()
        real = network.inspect_host

        def inspect(ip, *args, **kwargs):
            inspected.append(ip)
            if ip == "127.0.0.2":
                entered.set()
                release.wait(8)
            return real(ip, *args, **kwargs)

        with patch("arkon.engine.inspect_host", side_effect=inspect):
            ident = self.start(scope="127.0.0.1-127.0.0.6", concurrency=1)
            self.assertTrue(entered.wait(8))
            stopped = self.post(f"/api/audits/{ident}/control", {"action": "stop"})
            self.assertEqual(stopped.status_code, 200, stopped.text)
            frozen = self.client.get("/api/audits/" + ident).json()
            release.set()
            time.sleep(0.4)
            later = self.client.get("/api/audits/" + ident).json()
        self.assertEqual(frozen["resultStatus"], "stopped")
        self.assertTrue(frozen["partial"])
        self.assertFalse(frozen["complete"])
        self.assertEqual([device["ip"] for device in frozen["devices"]], ["127.0.0.1"], "the finished host is kept and the interrupted one is not half-recorded")
        self.assertEqual(frozen["coverage"]["pending"], 5)
        self.assertEqual(inspected, ["127.0.0.1", "127.0.0.2"], "no host was started after the stop")
        for key in ("devices", "findings", "coverage", "resultStatus", "partial", "complete", "snapshotIntegrity"):
            self.assertEqual(later.get(key), frozen.get(key), key)
        self.assertEqual(self.post(f"/api/audits/{ident}/control", {"action": "resume"}).json()["resultStatus"], "stopped", "a stopped audit does not resume")
        self.assertEqual(self.client.get("/api/audits/" + ident).json()["resultStatus"], "stopped")
        self.assertEqual(next(item for item in self.client.get("/api/audits").json()["items"] if item["auditId"] == ident)["resultStatus"], "stopped")


class RestartTests(ApiCase):
    """QA-13: after an interruption the saved result and the audit record come back; an interrupted audit is never re-launched."""

    def test_a_restart_marks_the_running_audit_interrupted_keeps_what_was_saved_and_never_relaunches_it(self):
        entered, release = threading.Event(), threading.Event()
        real = network.inspect_host

        def inspect(ip, *args, **kwargs):
            if ip == "127.0.0.2":
                entered.set()
                release.wait(20)
            return real(ip, *args, **kwargs)

        crashed = Path(tempfile.mkdtemp(prefix="arkon-crash-"))
        self.addCleanup(shutil.rmtree, crashed, ignore_errors=True)
        with patch("arkon.engine.inspect_host", side_effect=inspect):
            ident = self.start(scope="127.0.0.1-127.0.0.4", concurrency=1)
            self.assertTrue(entered.wait(8))
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline and not self.client.get("/api/audits/" + ident).json()["devices"]:
                time.sleep(0.05)
            before = self.client.get("/api/audits/" + ident).json()
            self.assertEqual(before["resultStatus"], "running")
            shutil.rmtree(crashed)
            shutil.copytree(self.data_dir, crashed)  # the folder as a power cut would have left it: the audit is still marked running
            old_cookies = copy.copy(self.client.cookies)
            self.post(f"/api/audits/{ident}/control", {"action": "stop"})
            release.set()
        saved = before["devices"]
        self.assertEqual([device["ip"] for device in saved], ["127.0.0.1"])
        with patch("arkon.engine.inspect_host", side_effect=AssertionError("a restart must not scan")) as inspect_again:
            client, _csrf = self.open_app(crashed, setup=False)
            client.cookies.update(old_cookies)
            self.assertEqual(client.get("/api/audits").status_code, 401, "a sign-in session lives in memory and does not survive a restart")
            csrf = client.get("/api/bootstrap").json()["csrf"]
            login = client.post("/api/login", json={"username": "admin", "password": PASSWORD}, headers={"X-CSRF-Token": csrf})
            self.assertEqual(login.status_code, 200, login.text)
            csrf = login.json()["csrf"]
            time.sleep(0.3)
            restored = client.get("/api/audits/" + ident).json()
            inspect_again.assert_not_called()
        self.assertEqual(restored["resultStatus"], "interrupted")
        self.assertTrue(restored["partial"])
        self.assertFalse(restored["complete"])
        self.assertEqual([device["ip"] for device in restored["devices"]], ["127.0.0.1"])
        self.assertEqual(restored["devices"][0]["checks"], saved[0]["checks"])
        self.assertGreaterEqual(restored["coverage"]["pending"], 1, "the checks that were not done are shown separately")
        self.assertTrue(any("Dastur uzilgan" in item["message"] for item in restored["events"]))
        self.assertEqual(next(item for item in client.get("/api/audits").json()["items"] if item["auditId"] == ident)["resultStatus"], "interrupted")
        resumed = client.post(f"/api/audits/{ident}/control", json={"action": "resume"}, headers={"X-CSRF-Token": csrf})
        self.assertIn(resumed.status_code, {404, 409}, "there is no running audit to resume after a restart")
        self.assertEqual(client.get("/api/audits/" + ident).json()["resultStatus"], "interrupted")
        fresh = client.post("/api/audits", json={"scope": "127.0.0.1", "ports": [65534], "timeoutMs": 200, "concurrency": 1,
                                                  "authorization": {"confirmed": True, "expiresAt": future()}}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(fresh.status_code, 200, "only the operator starts a new audit")
        self.assertNotEqual(fresh.json()["auditId"], ident)
        self.wait(fresh.json()["auditId"], client=client)


class DuplicateTests(ApiCase):
    """QA-14: no baseless duplicates; evidence is merged; what cannot be placed is counted, not guessed."""

    def test_duplicate_rows_are_merged_and_counted_and_a_different_mac_is_a_different_device(self):
        service = {"port": 80, "name": "HTTP"}
        rows = [{"ip": "192.0.2.10", "mac": "aa:bb:cc:00:00:01", "services": [service, service]}, {"ip": "192.0.2.10", "mac": "AA-BB-CC-00-00-01", "services": [{"port": 443, "name": "HTTPS"}]},
                {"ip": "192.0.2.10", "mac": "aa:bb:cc:00:00:02"}, {"ip": "192.0.2.11"}, {"ip": "192.0.2.11"}]
        run = self.import_file({"devices": rows})
        devices = {(device["ip"], device["mac"]): device for device in run["devices"]}
        self.assertEqual(sorted(devices, key=str), [("192.0.2.10", "aa:bb:cc:00:00:01"), ("192.0.2.10", "aa:bb:cc:00:00:02"), ("192.0.2.11", None)])
        self.assertEqual(sorted(item["port"] for item in devices[("192.0.2.10", "aa:bb:cc:00:00:01")]["services"]), [80, 443])
        self.assertEqual(run["importSummary"]["duplicates"], 2)
        self.assertEqual(len({device["id"] for device in run["devices"]}), 3)

    def test_a_repeated_finding_is_one_finding_and_one_that_cannot_be_placed_is_counted_not_guessed(self):
        finding = {"id": "f1", "ip": "192.0.2.10", "title": "TLS zaif", "severity": "Yuqori"}
        run = self.import_file({"devices": [{"ip": "192.0.2.10", "name": "a"}], "findings": [finding, dict(finding), {**finding, "id": "f2", "title": "boshqa"}]})
        self.assertEqual(sorted(item["title"] for item in run["findings"]), ["TLS zaif", "boshqa"])
        self.assertEqual(run["importSummary"]["unassignedFindings"], 0)
        shared = self.import_file({"devices": [{"ip": "192.0.2.10", "mac": "aa:bb:cc:00:00:01"}, {"ip": "192.0.2.10", "mac": "aa:bb:cc:00:00:02"}],
                                   "findings": [finding, {**finding, "ip": "192.0.2.99", "id": "f9"}]})
        self.assertEqual(shared["findings"], [], "an address shared by two devices is not guessed onto one of them")
        self.assertEqual(shared["importSummary"]["unassignedFindings"], 2)
        self.assertTrue(any("2 ta topilma bitta qurilmaga aniq bog‘lanmagani" in text for text in shared["limitations"]))

    def test_the_same_file_imported_twice_is_two_labelled_records_with_one_identity_per_device(self):
        value = {"devices": [{"ip": "192.0.2.10", "mac": "aa:bb:cc:00:00:01", "name": "a"}]}
        first, second = self.import_file(value), self.import_file(value)
        self.assertNotEqual(first["auditId"], second["auditId"])
        self.assertEqual(first["devices"][0]["id"], second["devices"][0]["id"], "one device keeps one identity across records")
        self.assertEqual(first["provenance"]["sha256"], second["provenance"]["sha256"])
        inventory = self.client.get("/api/inventory").json()
        assets = inventory.get("items") or inventory.get("assets") or inventory
        self.assertEqual(len([item for item in assets if isinstance(item, dict) and item.get("ip") == "192.0.2.10"]), 1)


IP = "192.0.2.10"


def sha(label):
    return hashlib.sha256(label.encode()).hexdigest()


def proof(label, **details):
    return {"method": "tcp_probe", "source": "network", "target": IP, "observedAt": "2026-12-09T08:00:00.000Z", "details": details, "sha256": sha(label)}


def row(identifier, outcome, port=80, label=None, reason=None, **details):
    value = {"id": identifier, "outcome": outcome, "port": port, "evidence": proof(label or f"{identifier}-{outcome}", **details)}
    if reason:
        value["reason"] = reason
    return value


def stored(rows, findings=(), mac=None):
    device = {"id": "dev-1", "ip": IP, "mac": mac, "name": "server", "findings": list(findings), "advisories": [], "checks": list(rows), "inventory": {}}
    return {"auditId": "a", "source": "live", "demo": False, "devices": [device], "findings": list(findings), "advisories": []}


FINDING = {"id": "f1", "checkId": "WEB-HEADERS", "title": "t", "severity": "O‘rta", "confidence": "confirmed", "lifecycle": "open", "port": 80, "ip": IP,
           "deviceId": "dev-1", "evidence": proof("before"), "source": "network", "demo": False}


class RetestEvidenceTests(unittest.TestCase):
    """QA-15: closed only with fresh, whole, single, same-device proof; unknown never closes."""

    def setUp(self):
        self.before = stored([row("WEB-HEADERS", "fail", label="before")], [FINDING], mac="aa:bb:cc:00:00:01")
        self.record = build_records(self.before)[0]

    def outcome(self, rows, findings=(), mac="aa:bb:cc:00:00:01"):
        return evaluate(self.record, self.before, stored(rows, findings, mac=mac))

    def test_a_fresh_passing_row_of_the_same_device_is_the_only_way_to_close(self):
        result = self.outcome([row("WEB-HEADERS", "pass")])
        self.assertEqual(result["outcome"], "closed")
        self.assertTrue(result["identity"]["verified"])
        self.assertEqual(len(result["evidence"]), 1)

    def test_the_same_check_answering_twice_is_duplicated_evidence_and_closes_nothing(self):
        self.assertEqual(self.outcome([row("WEB-HEADERS", "pass"), row("WEB-HEADERS", "pass", label="second")])["outcome"], "insufficient")
        self.assertEqual(self.outcome([row("WEB-HEADERS", "pass"), row("WEB-HEADERS", "fail", label="second")])["outcome"], "insufficient")
        result = self.outcome([row("WEB-HEADERS", "pass"), row("WEB-HEADERS", "pass", label="second")])
        self.assertIn("takror", result["reason"])

    def test_a_different_or_unknown_device_never_closes_it(self):
        self.assertEqual(self.outcome([row("WEB-HEADERS", "pass")], mac="aa:bb:cc:00:00:99")["outcome"], "insufficient")
        self.assertEqual(self.outcome([row("WEB-HEADERS", "pass")], mac=None)["outcome"], "insufficient")

    def test_unknown_unread_cut_or_unproven_results_keep_it_open(self):
        for outcome in ("not_checked", "unknown", "permission_denied", "unreachable", "error", "timeout", "not_applicable", "observed", ""):
            with self.subTest(outcome=outcome):
                self.assertEqual(self.outcome([row("WEB-HEADERS", outcome)])["outcome"], "insufficient")
        cut = row("WEB-HEADERS", "pass", truncated=True)
        bad_hash, no_hash = row("WEB-HEADERS", "pass"), row("WEB-HEADERS", "pass")
        bad_hash["evidence"]["sha256"] = "zz"
        no_hash["evidence"].pop("sha256")
        for case in (cut, bad_hash, no_hash):
            self.assertEqual(self.outcome([case])["outcome"], "insufficient")
        self.assertEqual(self.outcome([])["outcome"], "insufficient", "the check did not run again")
        self.assertEqual(self.outcome([row("WEB-HEADERS", "pass", port=8080)])["outcome"], "insufficient", "another port is not this finding")
        for fresh in ({"devices": []}, {}, {"devices": ["x"]}):
            self.assertEqual(evaluate(self.record, self.before, fresh)["outcome"], "insufficient")

    def test_the_same_finding_again_is_present_even_when_a_pass_row_sits_beside_it(self):
        again = {**FINDING, "evidence": proof("again")}
        self.assertEqual(self.outcome([row("WEB-HEADERS", "pass")], [again])["outcome"], "present")
        cut = {**FINDING, "evidence": proof("again", truncated=True)}
        self.assertEqual(self.outcome([row("WEB-HEADERS", "fail")], [cut])["outcome"], "insufficient")


class TopologyKindsTests(unittest.TestCase):
    """QA-16: confirmed (physical), logical, estimated and unknown links are different things on one picture."""

    def test_four_kinds_side_by_side_each_with_its_own_basis_and_evidence(self):
        def table(identifier, rows):
            return check(identifier, identifier, "observed", evidence("snmpv3_authpriv_getnext", "10.1.0.2:161", {"rows": rows, "complete": True, "truncated": False}))

        def lldp(*names):
            return table("SNMP-LLDP", [{"timeMark": 0, "localPortNumber": index + 1, "remoteIndex": 1, "systemName": name, "portDescription": f"Gi0/{index + 1}"}
                                       for index, name in enumerate(names)])

        def node(ident, ip, name, *checks):
            return {"id": ident, "ip": ip, "name": name, "status": "limited", "responsive": True, "checks": list(checks), "services": [], "findings": [], "inventory": {}}

        devices = [node("a", "10.1.0.2", "sw-a", lldp("sw-b", "sw-c", "ghost-switch")), node("b", "10.1.0.3", "sw-b", lldp("sw-a")), node("c", "10.1.0.4", "sw-c"),
                   node("gw", "10.1.0.1", "gateway"), node("h", "10.1.0.20", "host")]
        view = build_topology({"auditId": "T", "source": "network", "scope": "10.1.0.0/24", "devices": devices,
                               "preflight": {"adapters": [], "defaultRoute": "present", "defaultGateway": "10.1.0.1"}, "startedAt": "2026-01-01T00:00:00Z"})
        by_kind = {}
        for link in view["links"]:
            by_kind.setdefault(link["kind"], []).append(link)
        self.assertEqual(sorted(by_kind), ["estimated", "logical", "physical", "unknown"])
        self.assertEqual([item["basis"] for item in by_kind["physical"]], ["lldp_cdp_reciprocal"])
        self.assertEqual([item["basis"] for item in by_kind["logical"]], ["default_route"])
        self.assertEqual([item["basis"] for item in by_kind["estimated"]], ["lldp_cdp_one_sided"])
        self.assertEqual([item["basis"] for item in by_kind["unknown"]], ["neighbor_unresolved"])
        for link in view["links"]:
            self.assertTrue(link["evidence"], "every link carries the evidence it stands on: " + link["kind"])
            for ref in link["evidence"]:
                self.assertTrue(ref.get("source"), link["kind"])
                if ref["source"] == "network":
                    self.assertEqual(len(ref.get("sha256") or ""), 64, "network evidence is referenced by its SHA-256")
        self.assertEqual(sum(view["counts"]["links"].values()), 4)
        self.assertEqual([link["kind"] for link in build_topology({"auditId": "T", "source": "network", "devices": devices[3:]})["links"]], [])

    def test_an_imported_snapshot_can_confirm_nothing(self):
        devices = [{"id": "a", "ip": "10.1.0.2", "name": "a", "status": "limited", "responsive": True, "checks": [], "services": [], "findings": [], "inventory": {}},
                   {"id": "b", "ip": "10.1.0.3", "name": "b", "status": "limited", "responsive": True, "checks": [], "services": [], "findings": [], "inventory": {}}]
        view = build_topology({"auditId": "I", "source": "import", "devices": devices, "links": [{"a": "a", "b": "b", "sha256": "f" * 64}]})
        self.assertEqual({link["kind"] for link in view["links"]}, {"estimated"})


class LiveModeTests(ApiCase):
    """QA-23: results of a real audit are never imitated, and an import never poses as one."""

    def test_a_live_audit_of_a_silent_address_has_no_invented_service_finding_or_pass(self):
        run = self.wait(self.start(scope="127.0.0.1-127.0.0.2"))
        self.assertEqual((run["source"], run["demo"]), ("network", False))
        self.assertEqual(sorted(device["ip"] for device in run["devices"]), ["127.0.0.1", "127.0.0.2"])
        self.assertEqual(run["findings"], [])
        for device in run["devices"]:
            self.assertEqual(device["services"], [])
            self.assertFalse([item for item in device["checks"] if str(item["outcome"]).lower() in {"pass", "passed", "compliant", "finding"}], device["ip"])
            self.assertTrue(all(item.get("source", "network") == "network" for item in device["checks"]))
        self.assertIsNone(run["checkMetrics"]["compliancePercent"])
        self.assertEqual(run["coverage"]["checked"], 0)

    def test_an_import_that_claims_to_be_a_live_scan_is_still_an_import_with_no_checks_and_no_confirmation(self):
        claim = {"source": "network", "method": "tcp_probe", "sha256": "a" * 64}
        file = {"source": "network", "demo": False, "devices": [{"ip": IP, "name": "x", "source": "network", "status": "checked", "services": [{"port": 80, "name": "HTTP", "source": "network", "evidence": claim}],
                                                                  "checks": [{"id": "WEB-HEADERS", "outcome": "pass", "source": "network", "evidence": claim}]}],
                "findings": [{"id": "f1", "ip": IP, "title": "t", "severity": "Yuqori", "source": "network", "evidence": claim}]}
        run = self.import_file(file)
        self.assertEqual((run["source"], run["demo"], run["networkRequests"]), ("import", False, False))
        device = run["devices"][0]
        self.assertEqual((device["source"], device["status"]), ("import", "limited"))
        self.assertEqual(device["checks"], [])
        self.assertEqual(run["coverage"]["checked"], 0)
        finding = run["findings"][0]
        self.assertEqual((finding["source"], finding["verified"]), ("import", False))
        records = build_records(run)
        self.assertTrue(records)
        for record in records:
            self.assertEqual(record["confidence"]["level"], "tentative")
            self.assertNotIn("network", {item.get("source") for item in record["sources"] if item.get("source")})
        listed = {item["auditId"]: item for item in self.client.get("/api/audits").json()["items"]}
        self.assertEqual(listed[run["auditId"]]["source"], "import")
        self.assertIsNone(check_metrics(run)["compliancePercent"])


def fixture_device(ip, status="checked"):
    return {"id": f"fixture-{ip}", "name": ip, "ip": ip, "services": [], "status": status, "responsive": True, "limitations": [], "findings": [],
            "checks": [check("NET-REACHABILITY", "Tarmoq javobi", "observed", evidence("tcp_probe", ip, {"openPorts": [80]}))]}


class ModuleIsolationTests(EngineCase):
    """QA-24: one module's error is one error row of that module; no other module and no other host is lost."""

    SECRET = "SECRET-IN-EXCEPTION-QA24"
    TARGETS = {"AUTHENTICATED": "arkon.engine.collect_for_host", "LIFECYCLE": "arkon.engine.lifecycle_checks", "CAMERA": "arkon.engine.camera_checks",
               "DEVICE": "arkon.engine.printer_checks", "WINDOWS": "arkon.engine.windows_checks", "AD": "arkon.engine.ad_checks", "LINUX": "arkon.engine.linux_checks",
               "CLASSIFICATION": "arkon.engine.apply_classification", "POLICY": "arkon.engine.add_policy_facts"}
    METHODS = {"KNOWLEDGE": "_match_knowledge", "NUCLEI": "_nuclei_scan"}

    def run_audit(self, failing):
        entered = {}
        credential = {"kind": "ssh", "scope": "192.0.2.10-192.0.2.11", "password": "fixture-password"}
        good = {"checks": [], "findings": [], "inventory": {}, "limitations": []}
        with ExitStack() as stack:
            stack.enter_context(patch("arkon.engine.inspect_host", side_effect=lambda ip, *a, **k: fixture_device(ip)))
            stack.enter_context(patch("arkon.engine._local_inventory", return_value={}))
            stack.enter_context(patch("arkon.engine.device_role", return_value="printer"))  # so that the printer module has something to judge
            for name, target in self.TARGETS.items():
                if name == failing:
                    entered[name] = stack.enter_context(patch(target, side_effect=RuntimeError(self.SECRET)))
                else:
                    original = {"AUTHENTICATED": lambda *a, **k: dict(good)}.get(name)
                    entered[name] = stack.enter_context(patch(target, wraps=original or self.real(target)))
            for name, method in self.METHODS.items():
                original = getattr(AuditEngine, method)
                if name == failing:
                    entered[name] = stack.enter_context(patch.object(AuditEngine, method, side_effect=RuntimeError(self.SECRET)))
                else:
                    entered[name] = stack.enter_context(patch.object(AuditEngine, method, autospec=True, side_effect=original))
            engine = self.engine(credential_lookup=lambda _id: dict(credential))
            engine.start(authorized(scope="192.0.2.10-192.0.2.11", credentialIds=["c1"], concurrency=1))
            result = until(engine)
        return result, entered

    @staticmethod
    def real(target):
        module, _, name = target.rpartition(".")
        return getattr(importlib.import_module(module), name)

    def test_each_module_failing_alone_leaves_the_network_results_the_other_modules_and_the_other_host(self):
        for failing in [*self.TARGETS, *self.METHODS]:
            with self.subTest(module=failing):
                result, calls = self.run_audit(failing)
                self.assertEqual(result["resultStatus"], "complete")
                self.assertEqual([device["ip"] for device in result["devices"]], ["192.0.2.10", "192.0.2.11"])
                for device in result["devices"]:
                    ids = [item["id"] for item in device["checks"]]
                    self.assertNotIn("ENGINE-HOST", ids, "the host is not replaced by a host error")
                    self.assertIn("NET-REACHABILITY", ids, "what the network read stays")
                    errors = [item for item in device["checks"] if item["id"] == f"MODULE-{failing}"]
                    self.assertEqual(len(errors), 1)
                    self.assertEqual((errors[0]["outcome"], errors[0]["title"]), ("error", MODULE_TITLES[failing]))
                    self.assertEqual(device["status"], "limited")
                    self.assertTrue(any(MODULE_TITLES[failing] in text for text in device["limitations"]))
                    self.assertEqual([item for item in device["checks"] if item["id"].startswith("MODULE-") and item["id"] != f"MODULE-{failing}"], [])
                self.assertEqual(result["coverage"]["limited"], 2)
                self.assertEqual(result["coverage"]["checked"], 0)
                self.assertNotIn(self.SECRET, json.dumps(result), "the text of the exception is not copied into the result")
                metrics = check_metrics(result)
                self.assertIsNone(metrics["compliancePercent"])
                self.assertGreaterEqual(metrics["unknown"], 2)
                for other, mock in calls.items():
                    if other != failing:
                        self.assertGreaterEqual(mock.call_count, 2, f"{other} did not run for both hosts after {failing} failed")

    def test_a_host_whose_inspection_fails_is_one_host_error_and_the_next_host_is_audited(self):
        def inspect(ip, *args, **kwargs):
            if ip == "192.0.2.10":
                raise RuntimeError(self.SECRET)
            return fixture_device(ip)

        with patch("arkon.engine.inspect_host", side_effect=inspect), patch("arkon.engine._local_inventory", return_value={}):
            engine = self.engine()
            engine.start(authorized(scope="192.0.2.10-192.0.2.11", concurrency=1))
            result = until(engine)
        self.assertEqual([device["ip"] for device in result["devices"]], ["192.0.2.10", "192.0.2.11"])
        self.assertEqual([item["id"] for item in result["devices"][0]["checks"]], ["ENGINE-HOST"])
        self.assertIn("NET-REACHABILITY", [item["id"] for item in result["devices"][1]["checks"]])
        self.assertNotIn(self.SECRET, json.dumps(result))


class FragileDeviceTests(EngineCase):
    """QA-25: the limits that protect fragile equipment are enforced, and no script that is sent can change a device."""

    SCRIPT_FILES = ("collectors.py", "windows_extended.py", "windows_hardening_scripts.py", "windows_dc_scripts.py")
    ALLOWED_CMDLETS = {"Get-CimInstance", "Get-CimAssociatedInstance", "Invoke-CimMethod", "New-CimSession", "New-CimSessionOption", "Remove-CimSession", "New-Object",
                       "Select-Object", "Where-Object", "ForEach-Object", "ConvertTo-Json", "ConvertFrom-Json", "ConvertTo-SecureString",
                       "Add-Failure", "Test-Deadline", "Read-Registry", "Read-RegistryValue", "Read-Safe", "ConvertTo-Number", "Invoke-Getter"}
    ALLOWED_METHODS = {"GetStringValue", "GetDWORDValue", "GetExpandedStringValue", "EnumKey", "EnumValues", "GetSecurityDescriptor", "GetEncryptionMethod", "IsEnabled", "IsActivated"}
    VERB = re.compile(r"\b(?:Get|Set|New|Remove|Add|Start|Stop|Restart|Enable|Disable|Install|Uninstall|Invoke|Out|Write|Read|Import|Export|Select|Where|ForEach|Test|"
                      r"ConvertTo|ConvertFrom|Clear|Copy|Move|Rename|Register|Unregister|Update|Format|Measure|Sort|Compare|Group|Join|Split|Resolve|Send|Receive|Enter|"
                      r"Exit|Disconnect|Connect|Grant|Revoke|Reset|Resume|Suspend|Wait|Show|Hide|Lock|Unlock|Mount|Dismount|Publish|Save|Use|Push|Pop|Debug|Trace|Find|Search)"
                      r"-[A-Z][A-Za-z]+")

    def test_the_windows_reads_use_only_the_listed_read_only_cmdlets_and_getters(self):
        found, methods = set(), set()
        for name in self.SCRIPT_FILES:
            text = (ROOT / "backend" / "arkon" / name).read_text(encoding="utf-8")
            found |= set(self.VERB.findall(text))
            methods |= set(re.findall(r"-MethodName\s+'([A-Za-z]+)'", text))
            methods |= set(re.findall(r"Invoke-Getter\s+\$_\s+'([A-Za-z]+)'", text))
            methods |= set(re.findall(r"""['"]((?:Get|Enum)[A-Za-z]*(?:Value|Key|Values|Method))['"]""", text))
        self.assertTrue(found, "the scan found no PowerShell at all")
        self.assertEqual(found - self.ALLOWED_CMDLETS, set(), "a cmdlet outside the read-only list is used by a script")
        self.assertEqual(methods - self.ALLOWED_METHODS, set())
        self.assertEqual({item for item in methods if not item.startswith(("Get", "Enum", "Is"))}, set(), "every CIM method called is a getter or an enumeration")
        for name in self.SCRIPT_FILES:
            text = (ROOT / "backend" / "arkon" / name).read_text(encoding="utf-8")
            for forbidden in ("Invoke-Expression", "Invoke-Command", "Invoke-WebRequest", "Invoke-RestMethod", "Out-File", "Set-Item", "Remove-Item", "Start-Process", "Stop-Service",
                              "Restart-Computer", "Enable-PSRemoting", "Set-ExecutionPolicy", "iex ", "DownloadString", "Start-Sleep"):
                self.assertNotIn(forbidden, text, f"{forbidden} in {name}")

    def test_the_limits_that_protect_fragile_equipment_refuse_before_any_probe(self):
        cases = {"concurrency above the limit": authorized(concurrency=65), "too many ports": authorized(ports=list(range(1000, 1065))),
                 "timeout below the minimum": authorized(timeoutMs=99), "timeout above the maximum": authorized(timeoutMs=10001),
                 "scope larger than maxHosts": authorized(scope="127.0.0.1-127.0.0.9", maxHosts=4), "the whole address space": authorized(scope="0.0.0.0/0"),
                 "an unbounded range": authorized(scope="10.0.0.0-10.255.255.255"), "no exclusions type": authorized(exclusions="127.0.0.1"), "no authorization": authorized(authorization={}),
                 "expired authorization": authorized(authorization={"confirmed": True, "expiresAt": "2020-01-01T00:00:00Z"})}
        engine = self.engine()
        with patch("arkon.engine.inspect_host") as inspect, patch.object(socket.socket, "connect", side_effect=AssertionError("no probe may be sent")):
            for name, request in cases.items():
                with self.subTest(name), self.assertRaises(ValueError):
                    engine.start(request)
            inspect.assert_not_called()

    def test_the_other_protocols_only_read(self):
        source = {path.name: path.read_text(encoding="utf-8") for path in (ROOT / "backend" / "arkon").glob("*.py") if not path.name.startswith("i18n_ru")}
        written = [name for name, text in source.items() if re.search(r"\bset_cmd\b|\bsetCmd\b|\bSetRequestPDU\b|\bbulk_set\b", text)]
        self.assertEqual(written, [], "an SNMP write is used")
        ldap_writes = [name for name, text in source.items()
                       if re.search(r"\b(?:connection|conn|ldap_connection)\.(?:modify|modify_dn|delete|add|extend)\b", text)]
        self.assertEqual(ldap_writes, [], "an LDAP write is used")
        self.assertRegex(source["ad_reader.py"], r"connection\.search\(")
        self.assertRegex(source["snmp.py"], r"api\.get_cmd")
        self.assertRegex(source["snmp.py"], r"api\.next_cmd")
        self.assertNotRegex(source["restconf_acl.py"], r"(?:POST|PUT|PATCH|DELETE) \{")
        self.assertRegex(source["restconf_acl.py"], r'f"GET \{path\} HTTP/1\.1')
        self.assertRegex(source["onvif.py"], r"_envelope")

    def probe_load(self, concurrency):
        """The most hosts being connected to at once, and the most connections one address ever had in flight, while three hosts with three ports each are audited."""
        lock, per_address, in_flight, peak = threading.Lock(), {}, [0], {"all": 0, "one": 0}
        real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex

        def slow(original):
            def wrapper(sock, address, *args, **kwargs):
                if not isinstance(address, tuple):
                    return original(sock, address, *args, **kwargs)
                host = str(address[0])
                with lock:
                    in_flight[0] += 1
                    per_address[host] = per_address.get(host, 0) + 1
                    peak["all"], peak["one"] = max(peak["all"], in_flight[0]), max(peak["one"], per_address[host])
                try:
                    time.sleep(0.03)
                    return original(sock, address, *args, **kwargs)
                finally:
                    with lock:
                        in_flight[0] -= 1
                        per_address[host] -= 1
            return wrapper

        with patch.object(socket.socket, "connect", slow(real_connect)), patch.object(socket.socket, "connect_ex", slow(real_connect_ex)):
            engine = self.engine()
            engine.start(authorized(scope="127.0.0.1-127.0.0.3", ports=[65530, 65531, 65532], concurrency=concurrency, timeoutMs=300))
            result = until(engine, timeout=20)
        self.assertEqual(result["resultStatus"], "complete")
        self.assertEqual(len(result["devices"]), 3)
        return peak

    def test_the_hosts_probed_at_once_never_exceed_the_chosen_concurrency_and_one_host_gets_one_connection_at_a_time(self):
        for concurrency in (1, 2):
            with self.subTest(concurrency=concurrency):
                peak = self.probe_load(concurrency)
                self.assertEqual(peak["all"], concurrency, "the limit is reached but never passed")
                self.assertEqual(peak["one"], 1, "a fragile device never receives parallel connections")


if __name__ == "__main__":
    unittest.main()
