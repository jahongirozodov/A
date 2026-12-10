"""CON-02…09 end to end: an audit runs the real SSH collector against a controlled localhost server, the connection record reaches the stored snapshot, the report and
the local API, and no secret appears anywhere."""
from __future__ import annotations

import copy
import json
import time
import unittest
from datetime import datetime, timedelta, timezone

from arkon.engine import AuditEngine
from arkon.reports import render_report
from backend.tests import connection_fixtures as fx
from backend.tests.test_risk_api import PASSWORD, RiskApiBase


def authorized(**options):
    return {"scope": "127.0.0.1", "ports": [65534], "timeoutMs": 200, "concurrency": 1, "collectorTimeoutMs": 15000,
            "authorization": {"confirmed": True, "expiresAt": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat()}, **options}


def until(engine, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        snapshot = engine.snapshot()
        if snapshot["resultStatus"] in {"complete", "stopped"}:
            return snapshot
        time.sleep(0.02)
    raise AssertionError("the audit did not finish")


class AuditConnectionTests(unittest.TestCase):
    def run_audit(self, credential):
        engine = AuditEngine(credential_lookup={"cred-fixture": credential}.get)
        self.addCleanup(engine.shutdown)
        engine.start(authorized(credentialIds=["cred-fixture"]))
        return until(engine)

    def test_a_key_login_is_recorded_with_method_account_type_and_privilege(self):
        host = fx.SshHost()
        self.addCleanup(host.close)
        pem = host.private_key_pem()
        snapshot = self.run_audit(host.credential(privateKey=pem))
        device, = snapshot["devices"]
        connection, = device["connections"]
        self.assertEqual((connection["status"], connection["method"], connection["protocol"]), ("connected", "publickey", "SSH"))
        self.assertEqual((connection["accountType"], connection["accountTypeSource"]), ("local", "username_form"))
        self.assertEqual(host.server.attempts, ["publickey"])
        privilege = connection["privilege"]
        # the controlled server refuses every fixed read with exit code 77: the account's rights are visibly limited, and the checks that show it are listed
        self.assertEqual(privilege["level"], "limited")
        self.assertEqual((privilege["answered"], privilege["undecided"]), (0, 0))
        self.assertGreater(privilege["denied"], 5)
        self.assertEqual(len(privilege["affected"]), min(privilege["denied"], 40))
        self.assertTrue(all(item["id"].startswith("LIN-") and item["outcome"] == "permission_denied" for item in privilege["affected"]))
        proof = next(item for item in device["checks"] if item["id"] == "LIN-CONNECT")
        self.assertEqual((proof["outcome"], proof["evidence"]["details"]["method"]), ("observed", "publickey"))
        self.assertEqual(len(connection["evidence"]["sha256"]), 64)
        text = json.dumps(snapshot)
        for secret in (fx.SECRET, "PRIVATE KEY", pem.splitlines()[1][:30]):
            self.assertNotIn(secret, text)
        self.assertNotIn(fx.USER, json.dumps(connection), "the connection record carries no user name")

    def test_a_failed_connection_is_a_connection_record_and_never_coverage(self):
        host = fx.SshHost()
        self.addCleanup(host.close)
        credential = host.credential(port=fx.closed_port())
        snapshot = self.run_audit(credential)
        device, = snapshot["devices"]
        connection, = device["connections"]
        self.assertEqual((connection["status"], connection["failure"]["code"], connection["privilege"]["level"]), ("failed", "tcp_refused", "unknown"))
        check = next(item for item in device["checks"] if item["id"] == "LIN-CONNECT")
        self.assertEqual(check["outcome"], "error")
        self.assertIn("Port yopiq", check["reason"])
        self.assertNotEqual(device["status"], "checked")
        self.assertNotIn(fx.SECRET, json.dumps(snapshot))

    def test_a_host_key_change_stops_before_any_authentication_and_is_explained(self):
        host = fx.SshHost(trust="other")
        self.addCleanup(host.close)
        snapshot = self.run_audit(host.credential())
        connection, = snapshot["devices"][0]["connections"]
        self.assertEqual(connection["failure"]["code"], "host_key_mismatch")
        self.assertEqual(host.server.attempts, [])
        self.assertIn("known_hosts", connection["failure"]["advice"])

    def test_the_technical_report_shows_method_account_privilege_and_cause_without_secrets(self):
        host = fx.SshHost()
        self.addCleanup(host.close)
        ok = self.run_audit(host.credential(privateKey=host.private_key_pem()))
        failed = self.run_audit(host.credential(password="not-the-password"))
        for snapshot in (ok, failed):
            blob, _mime, _name = render_report(copy.deepcopy(snapshot), "html", settings={"reportType": "technical"})
            text = blob.decode("utf-8")
            self.assertIn("Ulanish usuli va hisob vakolati", text)
            self.assertNotIn(fx.SECRET, text)
            self.assertNotIn("not-the-password", text)
        html = render_report(copy.deepcopy(ok), "html", settings={"reportType": "technical"})[0].decode("utf-8")
        for expected in ("Ochiq kalit", "Cheklangan", "Lokal hisob", "Vakolat sabab bo‘lgan cheklovlar", "Ruxsat yetarli emas"):
            self.assertIn(expected, html)
        for token in ("(operator)", "(username_form)", "(unresolved)", "(protocol)"):
            self.assertNotIn(token, html, "the account-type source is an Uzbek label, not the stored token")
        html = render_report(copy.deepcopy(failed), "html", settings={"reportType": "technical"})[0].decode("utf-8")
        for expected in ("Hisob ma’lumotlari qabul qilinmadi", "Ulanmadi", "Noma’lum"):
            self.assertIn(expected, html)

    def test_two_accounts_are_two_records_and_one_failure_does_not_stop_the_other(self):
        host = fx.SshHost()
        self.addCleanup(host.close)
        records = {"good": host.credential(id="good", privateKey=host.private_key_pem()), "bad": host.credential(id="bad", password="wrong-password")}
        engine = AuditEngine(credential_lookup=records.get)
        self.addCleanup(engine.shutdown)
        engine.start(authorized(credentialIds=["good", "bad"]))
        snapshot = until(engine)
        connections = snapshot["devices"][0]["connections"]
        self.assertEqual([item["status"] for item in connections], ["connected", "failed"])
        self.assertEqual([item["credentialId"] for item in connections], ["good", "bad"])


class CatalogApiTests(RiskApiBase):
    def test_the_catalogue_lists_allowed_methods_and_the_refused_ones_with_reasons(self):
        view = self.client.get("/api/connection-methods").json()
        windows = view["kinds"]["windows"]
        self.assertEqual([item["id"] for item in windows["methods"]], ["kerberos", "negotiate", "ntlm"])
        self.assertEqual({item["id"] for item in windows["refused"]}, {"basic", "digest", "credssp", "http"})
        self.assertTrue(all(item["reason"] for item in windows["refused"]))
        self.assertEqual([item["id"] for item in view["kinds"]["ssh"]["methods"]], ["publickey", "password"])
        self.assertIn("zaifroq usulga", view["rule"])
        self.post("/api/logout", {})
        self.assertEqual(self.client.get("/api/connection-methods").status_code, 401)

    def test_the_vault_refuses_basic_and_http_and_stores_the_allowed_choice(self):
        base = {"kind": "windows", "scope": "192.0.2.10", "username": "CORP\\svc-audit", "password": "fixture-password"}
        refused = self.post("/api/vault", {**base, "allowedMethods": ["basic"]})
        self.assertEqual(refused.status_code, 400, refused.text)
        self.assertIn("qabul qilinmaydi", refused.text)
        self.assertEqual(self.post("/api/vault", {**base, "transport": "http"}).status_code, 400)
        mismatch = self.post("/api/vault", {**base, "username": "svc-audit", "accountType": "domain"})
        self.assertEqual(mismatch.status_code, 400, mismatch.text)
        saved = self.post("/api/vault", {**base, "allowedMethods": ["kerberos", "ntlm"], "accountType": "domain", "transport": "https"})
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual((saved.json()["allowedMethods"], saved.json()["accountType"]), (["kerberos", "ntlm"], "domain"))
        listing = self.client.get("/api/vault").text
        self.assertNotIn("fixture-password", listing)
        self.assertIn("kerberos", listing)


if __name__ == "__main__":
    unittest.main()
