"""SET-08: the per-account «Tekshirish» action. One read-only attempt, against one in-scope target the operator names and confirms."""
from __future__ import annotations

import json
import socket
import tempfile
import unittest
from pathlib import Path

from backend.arkon import account_privilege, connection_errors, connection_methods, credential_probe as cp, netsource
from backend.tests.settings_fixtures import SettingsApiCase

SECRET = "Zx9-secret-pass-value"


def closed_port():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def ssh(**extra):
    return {"id": "cred-ssh", "name": "Linux serverlar", "kind": "ssh", "scope": "192.0.2.0/24", "username": "svc-audit", "password": SECRET, **extra}


def connected_entry(credential, privilege=None, kind="ssh"):
    selection = connection_methods.select(kind, credential)
    privilege = privilege or account_privilege.evaluate(kind, [{"id": "LIN-OS", "title": "OS", "outcome": "observed"}], connected=True)
    return connection_methods.entry(kind, "192.0.2.10", credential, selection, status="connected", port=22, privilege=privilege)


def fake_collector(entries, seen):
    def collector(ip, credentials, timeout, gate):
        seen.append({"ip": ip, "count": len(credentials), "timeout": timeout, "bound": netsource.current(), "gate": gate()})
        return {"checks": [{"id": "LIN-OS", "outcome": "observed"}], "findings": [], "limitations": [], "inventory": {}, "connections": entries}
    return collector


class TargetTests(unittest.TestCase):
    def test_only_a_single_ip_address_is_accepted(self):
        self.assertEqual(cp.clean_target(" 192.0.2.10 "), "192.0.2.10")
        self.assertEqual(cp.clean_target("2001:db8::5"), "2001:db8::5")
        for bad in (None, "", "   ", "server.local", "192.0.2.0/24", "192.0.2.1,192.0.2.2", "192.0.2.1 192.0.2.2", "192.0.2.1-20", "fe80::1%eth0",
                    "0.0.0.0", "224.0.0.1", "999.1.1.1", 5, ["192.0.2.1"], "1" * 70):
            with self.assertRaises(ValueError, msg=repr(bad)):
                cp.clean_target(bad)

    def test_scope_exclusions_and_organisation_scope_are_all_enforced(self):
        credential = ssh()
        cp.check_allowed(credential, "192.0.2.10", {})
        with self.assertRaises(ValueError) as outside:
            cp.check_allowed(credential, "198.51.100.7", {})
        self.assertIn("doirasida emas", str(outside.exception))
        with self.assertRaises(ValueError) as excluded:
            cp.check_allowed(credential, "192.0.2.10", {"exclude": ["192.0.2.10"]})
        self.assertIn("istisnolar", str(excluded.exception))
        with self.assertRaises(ValueError) as organisation:
            cp.check_allowed(credential, "192.0.2.10", {"scope": "10.0.0.0/8"})
        self.assertIn("tashkilot doirasidan", str(organisation.exception))
        cp.check_allowed(credential, "192.0.2.10", {"scope": "192.0.2.0/25"})
        cp.check_allowed(credential, "192.0.2.10", {"scope": ""})
        with self.assertRaises(ValueError):
            cp.check_allowed({**credential, "scope": ""}, "192.0.2.10", {})

    def test_kinds_without_a_connection_test_are_refused_before_anything_is_sent(self):
        for kind in ("snmp", "onvif", "restconf"):
            with self.assertRaises(ValueError) as raised:
                cp.check_allowed({**ssh(), "kind": kind}, "192.0.2.10", {})
            self.assertIn("Hech narsa yuborilmadi", str(raised.exception))


class RunTests(unittest.TestCase):
    def run_probe(self, credential=None, target="192.0.2.10", confirmed=True, entries=None, settings=None, network=None):
        credential = credential or ssh()
        seen = []
        result = cp.run(credential, target, settings or {}, confirmed=confirmed,
                        collector=fake_collector([connected_entry(credential)] if entries is None else entries, seen), network=network)
        return result, seen

    def test_a_connected_account_shows_method_result_and_privilege(self):
        result, seen = self.run_probe()
        self.assertEqual((result["ok"], result["status"], result["statusLabel"]), (True, "connected", "Ulandi"))
        self.assertEqual((result["method"]["id"], result["method"]["label"]), ("password", "Parol"))
        self.assertEqual(result["privilege"]["level"], "full")
        self.assertEqual(result["privilege"]["label"], "To‘liq")
        self.assertTrue(result["readOnly"] and not result["stored"])
        self.assertEqual(seen, [{"ip": "192.0.2.10", "count": 1, "timeout": cp.DEFAULT_TIMEOUT, "bound": None, "gate": True}])

    def test_a_failure_carries_the_classified_uzbek_cause_and_an_unknown_privilege(self):
        credential = ssh()
        failure = connection_errors.describe("tcp_refused", stage="tcp", port=22)
        entry = connection_methods.entry("ssh", "192.0.2.10", credential, connection_methods.select("ssh", credential), status="failed", port=22, failure=failure,
                                         privilege=account_privilege.evaluate("ssh", [], connected=False))
        result, _ = self.run_probe(entries=[entry])
        self.assertEqual((result["ok"], result["status"]), (False, "failed"))
        self.assertEqual(result["failure"]["code"], "tcp_refused")
        self.assertIn("Port yopiq", result["failure"]["label"])
        self.assertTrue(result["failure"]["advice"])
        self.assertEqual(result["privilege"]["level"], "unknown")
        self.assertTrue(result["networkRequests"])

    def test_a_limited_account_lists_what_was_refused(self):
        credential = ssh()
        checks = [{"id": "LIN-SHADOW", "title": "Parol fayli", "outcome": "permission_denied", "reason": "Huquq yo‘q"},
                  {"id": "LIN-OS", "title": "OS", "outcome": "observed"}]
        result, _ = self.run_probe(entries=[connected_entry(credential, account_privilege.evaluate("ssh", checks, connected=True))])
        self.assertEqual(result["privilege"]["level"], "limited")
        self.assertEqual([row["id"] for row in result["privilege"]["affected"]], ["LIN-SHADOW"])

    def test_nothing_runs_without_confirmation_or_inside_a_bad_target(self):
        for kwargs in ({"confirmed": False}, {"confirmed": None}, {"confirmed": "true"}, {"confirmed": 1}, {"target": "198.51.100.1"}, {"target": "srv.local"}):
            seen = []
            with self.assertRaises(ValueError, msg=kwargs):
                cp.run(ssh(), kwargs.get("target", "192.0.2.10"), {}, confirmed=kwargs.get("confirmed", True), collector=fake_collector([], seen))
            self.assertEqual(seen, [], "the collector must not be called")

    def test_the_chosen_source_address_applies_during_the_test_only(self):
        result, seen = self.run_probe(network=netsource.description({"name": "lo", "address": "127.0.0.2"}))
        self.assertEqual((seen[0]["bound"], result["sourceAddress"]), ("127.0.0.2", "127.0.0.2"))
        self.assertIsNone(netsource.current())

    def test_a_secret_never_appears_in_the_answer_even_when_a_library_echoes_it(self):
        credential = ssh()
        failure = connection_errors.describe("unknown", stage="ssh", port=22)
        failure["cause"] = f"Server javobi: {SECRET} noto‘g‘ri"
        entry = connection_methods.entry("ssh", "192.0.2.10", credential, connection_methods.select("ssh", credential), status="failed", port=22, failure=failure)
        result, _ = self.run_probe(credential, entries=[entry])
        text = json.dumps(result, ensure_ascii=False)
        self.assertNotIn(SECRET, text)
        self.assertNotIn("svc-audit", text)
        self.assertIn("[yashirilgan]", result["failure"]["cause"])

    def test_no_connection_record_is_not_a_success(self):
        result, _ = self.run_probe(entries=[])
        self.assertEqual((result["ok"], result["status"]), (False, "not_attempted"))
        self.assertFalse(result["networkRequests"])

    def test_the_real_collector_reports_a_closed_port_honestly(self):
        with tempfile.TemporaryDirectory() as temp:
            known_hosts = Path(temp) / "known_hosts"
            known_hosts.touch()
            credential = {"id": "c3", "name": "Linux", "kind": "ssh", "scope": "127.0.0.1/32", "username": "svc", "password": SECRET, "port": closed_port(),
                          "knownHostsPath": str(known_hosts)}
            result = cp.run(credential, "127.0.0.1", {}, confirmed=True, timeout=3)
        self.assertEqual((result["ok"], result["status"]), (False, "failed"))
        self.assertEqual(result["failure"]["code"], "tcp_refused")
        self.assertEqual(result["privilege"]["level"], "unknown")
        self.assertNotIn(SECRET, json.dumps(result, ensure_ascii=False))

    def test_the_real_collector_without_a_stored_secret_does_not_connect(self):
        credential = {"id": "c4", "name": "SSH", "kind": "ssh", "scope": "127.0.0.1/32", "username": "svc", "port": closed_port()}
        result = cp.run(credential, "127.0.0.1", {}, confirmed=True, timeout=3)
        self.assertFalse(result["ok"])
        self.assertFalse(result["networkRequests"])
        self.assertTrue(result["failure"] or result["reason"])


class ApiTests(SettingsApiCase):
    def add(self, **extra):
        made = self.post("/api/vault", {"id": "cred-ssh", "name": "Linux serverlar", "kind": "ssh", "scope": "127.0.0.1/32", "username": "svc-audit",
                                        "password": SECRET, "port": closed_port(), **extra})
        self.assertEqual(made.status_code, 200, made.text)

    def test_the_test_runs_against_the_named_target_logs_it_and_returns_no_secret(self):
        self.add(knownHostsPath=str(self.data_dir / "known_hosts"))
        made = self.post("/api/vault/cred-ssh/test", {"target": "127.0.0.1", "confirmed": True})
        self.assertEqual(made.status_code, 200, made.text)
        value = made.json()
        self.assertEqual((value["ok"], value["credential"]["id"], value["target"], value["stored"]), (False, "cred-ssh", "127.0.0.1", False))
        self.assertTrue(value["failure"] and value["method"]["id"] == "password")
        self.assertNotIn(SECRET, made.text)
        self.assertNotIn("svc-audit", made.text)
        events = [event for event in self.store.list_events() if event["action"] == "credential.tested"]
        self.assertEqual(len(events), 1)
        self.assertEqual((events[0]["reference"], events[0]["details"]["target"], events[0]["actor"]), ("cred-ssh", "127.0.0.1", "admin"))
        self.assertNotIn(SECRET, json.dumps(self.store.list_events()))
        self.assertNotIn(SECRET, json.dumps(self.get("/api/vault").json()))

    def test_refusals_send_nothing(self):
        self.add()
        for payload, text in (({"target": "127.0.0.1"}, "tasdiqlang"), ({"target": "127.0.0.1", "confirmed": False}, "tasdiqlang"),
                              ({"target": "198.51.100.9", "confirmed": True}, "doirasida emas"), ({"target": "127.0.0.0/24", "confirmed": True}, "bitta IP"),
                              ({"target": "", "confirmed": True}, "IP manzil"), ({"target": "127.0.0.1", "confirmed": True, "password": "x"}, "faqat")):
            made = self.post("/api/vault/cred-ssh/test", payload)
            self.assertEqual(made.status_code, 400, payload)
            self.assertIn(text, made.json()["detail"])
        self.assertFalse([event for event in self.store.list_events() if event["action"] == "credential.tested"])
        self.assertEqual(self.post("/api/vault/missing/test", {"target": "127.0.0.1", "confirmed": True}).status_code, 404)

    def test_snmp_accounts_have_no_connection_test(self):
        made = self.post("/api/vault", {"id": "cred-snmp", "name": "SNMP", "kind": "snmp", "scope": "127.0.0.1/32", "username": "u", "authKey": "a" * 12, "privKey": "b" * 12})
        self.assertEqual(made.status_code, 200, made.text)
        refused = self.post("/api/vault/cred-snmp/test", {"target": "127.0.0.1", "confirmed": True})
        self.assertEqual(refused.status_code, 400)
        self.assertIn("Hech narsa yuborilmadi", refused.json()["detail"])

    def test_only_an_administrator_may_test(self):
        self.add()
        self.login_as("auditor1", "auditor")
        self.assertEqual(self.post("/api/vault/cred-ssh/test", {"target": "127.0.0.1", "confirmed": True}).status_code, 403)
        self.login_admin()
        self.login_as("viewer1", "viewer")
        self.assertEqual(self.post("/api/vault/cred-ssh/test", {"target": "127.0.0.1", "confirmed": True}).status_code, 403)

    def test_it_does_not_run_while_an_audit_or_retest_runs(self):
        self.add()
        context = self.app.state.arkon
        self.assertTrue(context.retest_lock.acquire(blocking=False))
        try:
            busy = self.post("/api/vault/cred-ssh/test", {"target": "127.0.0.1", "confirmed": True})
        finally:
            context.retest_lock.release()
        self.assertEqual(busy.status_code, 409)

    def test_a_vanished_source_interface_stops_the_test(self):
        self.add()
        self.store.save_settings({"networkInterface": {"name": "ghost0", "address": "192.0.2.77"}}, actor="test")
        refused = self.post("/api/vault/cred-ssh/test", {"target": "127.0.0.1", "confirmed": True})
        self.assertEqual(refused.status_code, 400)
        self.assertIn("Audit boshlanmadi", refused.json()["detail"])


if __name__ == "__main__":
    unittest.main()
