"""TZ 21.1 «Audit yo‘nalishlari»: the result of one stored audit grouped by direction, with coverage and compliance kept apart."""
from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from backend.arkon.api import create_app
from backend.arkon.directions import DIRECTIONS, build_directions


def result(identifier, outcome, reason="", **extra):
    return {"id": identifier, "title": identifier, "outcome": outcome, "status": outcome, "reason": reason, "evidence": {"source": "network"}, **extra}


def device(ident, checks, ip="10.0.0.2"):
    return {"id": ident, "ip": ip, "name": ip, "checks": list(checks)}


def snapshot(devices, **extra):
    return {"auditId": "A-1", "source": "network", "devices": devices, **extra}


def row(view, key):
    return next(item for item in view["directions"] if item["key"] == key)


class GroupingTests(unittest.TestCase):
    def test_every_direction_of_the_tz_is_listed_even_when_nothing_was_checked(self):
        view = build_directions(snapshot([]))
        self.assertEqual([item["key"] for item in view["directions"]], [spec[0] for spec in DIRECTIONS])
        self.assertEqual(len(view["directions"]), 8)
        for item in view["directions"]:
            self.assertEqual((item["results"], item["devices"], item["state"]), (0, 0, "no_results"))
            self.assertIsNone(item["coveragePercent"])
            self.assertIsNone(item["compliancePercent"])  # no verdict is never 0 % and never 100 %
            self.assertTrue(item["needs"])

    def test_catalogue_codes_go_to_their_direction_and_antivirus_is_apart_from_windows(self):
        checks = [result("AD-011", "pass"), result("WIN-04", "observed"), result("WIN-06", "pass"), result("WIN-09", "finding"), result("LNX-03", "finding"),
                  result("CAM-02", "pass"), result("NET-09", "observed"), result("PRN-01", "pass"), result("IOT-02", "not_checked"), result("WEB-03", "pass")]
        view = build_directions(snapshot([device("d", checks)]))
        counts = {item["key"]: item["results"] for item in view["directions"]}
        self.assertEqual(counts, {"ad": 1, "windows": 1, "linux": 1, "endpoint_protection": 2, "camera": 1, "network": 1, "printer_iot": 2, "web": 1})

    def test_raw_read_records_and_unknown_ids_are_never_counted(self):
        raw = [result("WIN-COMPUTER", "observed"), result("AD-ROOTDSE", "observed"), result("SNMP-SYSTEM", "observed"), result("LIN-OS", "observed"),
               result("ONVIF-IDENTITY", "observed"), result("ZZZ-01", "pass"), result("WIN-1", "pass"), result("WIN-0004", "pass"), result(None, "pass"), result(5, "pass")]
        view = build_directions(snapshot([device("d", raw)]))
        self.assertEqual(sum(item["results"] for item in view["directions"]), 0)

    def test_damaged_input_gives_an_empty_view_and_never_raises(self):
        for value in (None, [], "text", {}, {"devices": None}, {"devices": [None, "x", {"checks": None}, {"checks": ["a", None, {"id": "AD-001"}]}]}):
            view = build_directions(value)
            self.assertEqual(len(view["directions"]), 8)
        view = build_directions({"devices": [{"id": "d", "checks": [{"id": "AD-001"}, {"id": "AD-002", "outcome": ["pass"]}, {"id": "AD-003", "status": 5}]}]})
        self.assertEqual((row(view, "ad")["results"], row(view, "ad")["compliant"]), (3, 0))  # a result with no readable outcome is not checked


class CoverageAndComplianceTests(unittest.TestCase):
    def test_coverage_and_compliance_are_separate_numbers(self):
        checks = [result("WIN-10", "pass"), result("WIN-11", "finding"), result("WIN-12", "observed"), result("WIN-13", "not_checked"),
                  result("WIN-14", "permission_denied"), result("WIN-15", "not_applicable")]
        item = row(build_directions(snapshot([device("d", checks)])), "windows")
        self.assertEqual((item["compliant"], item["failed"], item["observed"], item["notChecked"], item["notApplicable"]), (1, 1, 1, 2, 1))
        self.assertEqual(item["coveragePercent"], 60.0)   # 3 executed of 5 applicable
        self.assertEqual(item["compliancePercent"], 50.0)  # 1 compliant of the 2 with a known verdict; observed and unread results do not enter it
        self.assertEqual(item["outcomes"]["permission_denied"], 1)

    def test_an_unread_result_is_never_compliant_and_never_lifts_compliance(self):
        for outcome in ("not_checked", "permission_denied", "unreachable", "error", "tentative", "observed", "unknown", "", "PASS-ish"):
            item = row(build_directions(snapshot([device("d", [result("AD-001", outcome)])])), "ad")
            self.assertEqual(item["compliant"], 0, outcome)
            self.assertIsNone(item["compliancePercent"], outcome)

    def test_only_failed_results_give_zero_percent_compliance(self):
        item = row(build_directions(snapshot([device("d", [result("LNX-01", "finding"), result("LNX-02", "fail")])])), "linux")
        self.assertEqual((item["compliancePercent"], item["coveragePercent"], item["failed"]), (0.0, 100.0, 2))

    def test_the_outcome_words_of_the_audit_metrics_are_understood(self):
        checks = [result("AD-001", "compliant"), result("AD-002", "passed"), result("AD-003", "pass"), result("AD-004", "non_compliant"), result("AD-005", "failed"), result("AD-006", "finding")]
        item = row(build_directions(snapshot([device("d", checks)])), "ad")
        self.assertEqual((item["compliant"], item["failed"]), (3, 3))

    def test_the_same_code_on_several_devices_counts_every_result_but_one_code(self):
        devices = [device("a", [result("WIN-10", "pass")], "10.0.0.2"), device("b", [result("WIN-10", "finding")], "10.0.0.3"), device("c", [result("WIN-10", "not_checked")], "10.0.0.4")]
        item = row(build_directions(snapshot(devices)), "windows")
        self.assertEqual((item["devices"], item["results"], item["codesWithResult"], item["codesExecuted"]), (3, 3, 1, 1))

    def test_a_code_that_was_never_executed_is_not_counted_as_executed(self):
        item = row(build_directions(snapshot([device("a", [result("WIN-10", "not_checked"), result("WIN-11", "pass")])])), "windows")
        self.assertEqual((item["codesWithResult"], item["codesExecuted"]), (2, 1))


class ReasonAndCatalogueTests(unittest.TestCase):
    def test_the_most_frequent_reasons_of_unread_results_are_listed_with_counts(self):
        reasons = ["Hisob berilmagan.", "Hisob berilmagan.", "Hisob berilmagan.", "Port yopiq.", "Port yopiq.", "Boshqa sabab.", "To‘rtinchi sabab."]
        checks = [result(f"WIN-{index + 10}", "not_checked", reason) for index, reason in enumerate(reasons)]
        item = row(build_directions(snapshot([device("d", checks)])), "windows")
        self.assertEqual([entry["text"] for entry in item["reasons"]][:2], ["Hisob berilmagan.", "Port yopiq."])
        self.assertEqual(item["reasons"][0]["count"], 3)
        self.assertLessEqual(len(item["reasons"]), 3)

    def test_executed_and_not_applicable_results_give_no_reason_and_a_long_reason_is_cut(self):
        checks = [result("AD-001", "pass", "Mos."), result("AD-002", "not_applicable", "Qo‘llanilmaydi."), result("AD-003", "not_checked", "x" * 2000 + "\x00\n")]
        item = row(build_directions(snapshot([device("d", checks)])), "ad")
        self.assertEqual(len(item["reasons"]), 1)
        self.assertLessEqual(len(item["reasons"][0]["text"]), 220)
        self.assertNotIn("\x00", item["reasons"][0]["text"])

    def test_the_catalogue_only_says_how_many_codes_a_direction_has(self):
        catalogue = [{"id": "AD-001"}, {"id": "AD-002"}, {"id": "WIN-06"}, {"id": "WIN-10"}, {"id": "WIN-11"}, {"id": "QA-01"}, {"id": "LAN-01"}, "x", None, {"id": 3}]
        view = build_directions(snapshot([device("d", [result("AD-001", "pass")])]), catalogue)
        counts = {item["key"]: item["catalogCodes"] for item in view["directions"]}
        self.assertEqual((counts["ad"], counts["windows"], counts["endpoint_protection"], counts["linux"]), (2, 2, 1, 0))
        self.assertEqual(row(view, "ad")["codesExecuted"], 1)
        self.assertIsNone(row(build_directions(snapshot([])), "ad")["catalogCodes"])      # without a catalogue the number is absent, not invented
        self.assertIsNone(row(build_directions(snapshot([]), []), "ad")["catalogCodes"])
        self.assertIsNone(row(build_directions(snapshot([]), "text"), "ad")["catalogCodes"])


class ImportedAuditTests(unittest.TestCase):
    def test_an_imported_audit_is_not_a_live_check_and_gives_no_compliance(self):
        checks = [result("AD-001", "pass", "Fayl shunday dedi."), result("WIN-10", "finding", "Fayl shunday dedi.")]
        view = build_directions(snapshot([device("d", checks)], source="import"))
        for key in ("ad", "windows"):
            item = row(view, key)
            self.assertEqual((item["compliant"], item["failed"], item["observed"], item["notChecked"]), (0, 0, 0, 1))
            self.assertIsNone(item["compliancePercent"])
            self.assertEqual((item["coveragePercent"], item["state"], item["reasons"]), (0.0, "imported", []))
        self.assertTrue(any("import" in text for text in view["limits"]))

    def test_the_view_never_changes_the_snapshot(self):
        value = snapshot([device("d", [result("AD-001", "pass", "Mos."), result("WIN-10", "not_checked", "Yo‘q.")])])
        before = json.dumps(value, sort_keys=True)
        build_directions(value, [{"id": "AD-001"}])
        self.assertEqual(json.dumps(value, sort_keys=True), before)


class InterfaceTableTests(unittest.TestCase):
    def test_the_interface_uses_the_same_direction_table_as_the_server(self):
        source = (Path(__file__).resolve().parents[2] / "src" / "direction-panels.js").read_text(encoding="utf-8")
        found = re.search(r"/\*DIRECTION-MAP-START\*/(.*?)/\*DIRECTION-MAP-END\*/", source, re.S)
        self.assertIsNotNone(found)
        self.assertEqual(json.loads(found.group(1)), {key: list(prefixes) for key, _label, _section, prefixes, _needs in DIRECTIONS})


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app(self.tmp.name, allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(lambda: self.client.__exit__(None, None, None))

    def login(self):
        csrf = self.client.get("/api/bootstrap").json()["csrf"]
        response = self.client.post("/api/setup", json={"username": "admin", "password": "Test-password-42!"}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 200, response.text)

    def save(self, devices, ident="audit-1", **extra):
        value = {"auditId": ident, "scope": "10.1.0.0/24", "source": "network", "complete": True, "resultStatus": "complete", "partial": False,
                 "finishedAt": "2026-01-01T00:00:00Z", "devices": devices, **extra}
        return self.app.state.arkon.store.save_run(value)

    def test_it_needs_a_session_and_an_existing_audit(self):
        self.assertEqual(self.client.get("/api/audits/audit-1/directions").status_code, 401)
        self.login()
        self.assertEqual(self.client.get("/api/audits/missing/directions").status_code, 404)

    def test_a_stored_audit_gives_its_directions_and_stays_byte_identical(self):
        self.login()
        stored = self.save([device("a", [result("AD-011", "pass"), result("WIN-10", "not_checked", "Hisob berilmagan.")])])
        before = json.dumps(self.app.state.arkon.store.get_run("audit-1"), sort_keys=True)
        response = self.client.get("/api/audits/audit-1/directions")
        self.assertEqual(response.status_code, 200, response.text)
        view = response.json()
        self.assertEqual((view["schema"], view["auditId"], view["snapshotSha256"]), ("arkon-directions-1", "audit-1", stored.get("sha256")))
        self.assertEqual(row(view, "ad")["compliant"], 1)
        self.assertEqual(row(view, "windows")["notChecked"], 1)
        self.assertEqual(json.dumps(self.app.state.arkon.store.get_run("audit-1"), sort_keys=True), before)

    def test_the_catalogue_of_the_installation_supplies_the_code_counts(self):
        self.login()
        self.save([device("a", [result("AD-011", "pass")])])
        view = self.client.get("/api/audits/audit-1/directions").json()
        self.assertEqual(row(view, "ad")["catalogCodes"], 44)
        self.assertEqual(row(view, "windows")["catalogCodes"], 29)  # WIN-06..09 are the antivirus and EDR direction
        self.assertEqual(row(view, "endpoint_protection")["catalogCodes"], 4)
        self.assertEqual(row(view, "linux")["catalogCodes"], 20)

    def test_the_response_carries_no_credentials(self):
        self.login()
        secret = "S3cret-Passw0rd-xyz"
        self.save([device("a", [result("AD-011", "pass")])], configuration={"credentials": {"password": secret}})
        self.assertNotIn(secret, self.client.get("/api/audits/audit-1/directions").text)


class RussianTextTests(unittest.TestCase):
    def test_every_direction_text_the_page_shows_has_a_russian_entry(self):
        from backend.arkon import i18n
        for _key, label, _section, _prefixes, needs in DIRECTIONS:
            self.assertNotEqual(i18n.tr(needs, "ru"), needs, needs)
            if label != "Active Directory":  # a product name stays as it is
                self.assertNotEqual(i18n.tr(label, "ru"), label, label)
        for text in build_directions(snapshot([]))["limits"]:
            self.assertNotEqual(i18n.tr(text, "ru"), text, text)


if __name__ == "__main__":
    unittest.main()
