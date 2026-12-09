"""RISK-01, 03, 05, 06, 14, 15, 16 through the local API: operator records, current view, mitigation, re-assessment, register, history and the register report."""
from __future__ import annotations

import base64
import csv
import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from arkon import network
from arkon.api import create_app
from arkon.risk_model import ALGORITHM, fingerprint
from backend.tests.web_fixtures import response, web_server

PASSWORD = "Test-password-42!"
HTML = ("Content-Type", "text/html; charset=utf-8")


def fid(run):
    """The id the import gave to the first (only) finding."""
    return run["findings"][0]["id"]


def later(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


class RiskApiBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / "root"
        (root / "trust").mkdir(parents=True)
        (root / "index.html").write_text("<!doctype html><html lang=\"uz\"><head></head><body></body></html>", encoding="utf-8")
        self.app = create_app(Path(self.tmp.name) / "data", root, allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        made = self.post("/api/setup", {"username": "admin", "password": PASSWORD})
        self.assertEqual(made.status_code, 200, made.text)
        self.csrf = made.json()["csrf"]

    def post(self, path, value):
        return self.client.post(path, json=value, headers={"X-CSRF-Token": self.csrf})

    def put(self, path, value):
        return self.client.put(path, json=value, headers={"X-CSRF-Token": self.csrf})

    def login(self, username, role):
        self.assertEqual(self.post("/api/users", {"username": username, "password": PASSWORD, "role": role}).status_code, 200)
        self.post("/api/logout", {})
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        made = self.post("/api/login", {"username": username, "password": PASSWORD})
        self.assertEqual(made.status_code, 200, made.text)
        self.csrf = made.json()["csrf"]

    def relogin_admin(self):
        self.post("/api/logout", {})
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        self.csrf = self.post("/api/login", {"username": "admin", "password": PASSWORD}).json()["csrf"]

    def imported(self, *, severity="Yuqori", title="Sinov topilmasi", cve=None, name="lab.json", ip="192.0.2.10", host="arxiv-serveri"):
        finding = {"id": "f1", "ip": ip, "title": title, "severity": severity, **({"cve": cve} if cve else {})}
        payload = {"devices": [{"ip": ip, "name": host, "category": "server", "type": "Server", "services": [{"port": 80, "name": "HTTP"}]}],
                   "findings": [finding]}
        made = self.post("/api/import", {"filename": name, "contentBase64": base64.b64encode(json.dumps(payload).encode()).decode()})
        self.assertEqual(made.status_code, 200, made.text)
        return made.json()

    def asset_of(self, run):
        view = self.client.get(f"/api/audits/{run['auditId']}/risk").json()
        return view["devices"][0]["assetId"]


class RecordsApiTests(RiskApiBase):
    def test_the_model_is_served_with_its_fingerprint_and_needs_a_session(self):
        model = self.client.get("/api/risk/model").json()
        self.assertEqual((model["id"], model["fingerprint"]), (ALGORITHM, fingerprint()))
        self.assertEqual({item["id"] for item in model["factors"]}, {"severity", "criticality", "kev", "epss", "default", "exposure", "mitigation"})
        self.assertEqual([item["id"] for item in model["categories"]], ["server", "workstation", "network", "camera", "printer", "other"])
        self.post("/api/logout", {})
        self.assertEqual(self.client.get("/api/risk/model").status_code, 401)

    def test_criticality_is_unset_until_a_person_sets_it_and_then_only_the_view_changes(self):
        run = self.imported(severity="Past")
        asset = self.asset_of(run)
        view = self.client.get(f"/api/audits/{run['auditId']}/risk").json()
        row = view["devices"][0]
        self.assertEqual((row["criticality"]["name"], row["criticality"]["level"]), ("belgilanmagan", None))
        self.assertEqual(view["differsFromStored"], 0)
        stored_before = self.client.get(f"/api/audits/{run['auditId']}").json()
        saved = self.put(f"/api/risk/assets/device/{asset}", {"criticality": 4, "reason": "Asosiy arxiv serveri"})
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(saved.json()["criticality"]["by"], "admin")
        after = self.client.get(f"/api/audits/{run['auditId']}/risk").json()
        self.assertGreater(after["differsFromStored"], 0)
        self.assertEqual(after["devices"][0]["criticality"]["source"], "device")
        self.assertEqual(after["findings"][fid(run)]["impact"], 4)
        self.assertEqual(after["algorithm"], {"id": ALGORITHM, "fingerprint": fingerprint()})
        stored_after = self.client.get(f"/api/audits/{run['auditId']}").json()
        self.assertEqual(stored_after["snapshotIntegrity"]["sha256"], stored_before["snapshotIntegrity"]["sha256"], "the immutable snapshot did not change")
        self.assertEqual(stored_after["findings"][0]["contextRisk"], stored_before["findings"][0]["contextRisk"])

    def test_a_group_criticality_applies_to_devices_of_that_category_and_a_device_record_wins(self):
        run = self.imported(severity="Past")
        asset = self.asset_of(run)
        self.assertEqual(self.put("/api/risk/assets/group/server", {"criticality": "Yuqori", "reason": "Server guruhi muhim"}).status_code, 200)
        view = self.client.get(f"/api/audits/{run['auditId']}/risk").json()
        self.assertEqual((view["devices"][0]["criticality"]["source"], view["devices"][0]["criticality"]["group"]), ("group", "server"))
        self.assertEqual(self.put(f"/api/risk/assets/device/{asset}", {"criticality": 2, "reason": "Bu server unchalik muhim emas"}).status_code, 200)
        view = self.client.get(f"/api/audits/{run['auditId']}/risk").json()
        self.assertEqual(view["devices"][0]["criticality"]["source"], "device")
        listed = self.client.get("/api/risk/assets").json()
        self.assertEqual({(item["kind"], item["key"]) for item in listed["items"]}, {("group", "server"), ("device", asset)})

    def test_invalid_records_unknown_devices_roles_and_csrf_are_refused(self):
        run = self.imported()
        asset = self.asset_of(run)
        for path, payload in ((f"/api/risk/assets/device/{asset}", {"criticality": 4}), (f"/api/risk/assets/device/{asset}", {"criticality": 9, "reason": "yaroqsiz daraja"}),
                              (f"/api/risk/assets/device/{asset}", {}), (f"/api/risk/assets/device/{asset}", {"owner": "x"}),
                              ("/api/risk/assets/device/asset-000000000000000000ff", {"criticality": 4, "reason": "noma’lum qurilma"}),
                              ("/api/risk/assets/group/domen", {"criticality": 4, "reason": "noma’lum guruh"}), ("/api/risk/assets/host/x", {"criticality": 4, "reason": "noma’lum tur"}),
                              ("/api/risk/assets/group/server", {"internetFacing": True, "reason": "guruhga qo‘yilmaydi"})):
            self.assertEqual(self.put(path, payload).status_code, 400, (path, payload))
        self.assertEqual(self.client.put(f"/api/risk/assets/device/{asset}", json={"criticality": 4, "reason": "CSRF tokensiz"}).status_code, 403)
        self.login("observer", "viewer")
        self.assertEqual(self.put(f"/api/risk/assets/device/{asset}", {"criticality": 4, "reason": "kuzatuvchi yoza olmaydi"}).status_code, 403)
        self.assertEqual(self.client.get("/api/risk/assets").status_code, 200)
        self.assertEqual(self.client.get("/api/risk/assets").json()["items"], [])

    def test_the_internet_facing_flag_is_the_operators_statement_and_raises_the_view(self):
        run = self.imported(severity="O‘rta")
        asset = self.asset_of(run)
        before = self.client.get(f"/api/audits/{run['auditId']}/risk").json()["findings"][fid(run)]
        self.assertEqual(self.put(f"/api/risk/assets/device/{asset}", {"internetFacing": True, "reason": "NAT orqali tashqariga ochilgan"}).status_code, 200)
        after = self.client.get(f"/api/audits/{run['auditId']}/risk").json()
        item = next(factor for factor in after["findings"][fid(run)]["factors"] if factor["id"] == "exposure")
        self.assertEqual(item["state"], "internet")
        self.assertEqual(after["findings"][fid(run)]["likelihood"], before["likelihood"] + 1)
        self.assertEqual(self.put(f"/api/risk/assets/device/{asset}", {"internetFacing": False, "reason": "Qoida olib tashlandi"}).status_code, 200)
        again = self.client.get(f"/api/audits/{run['auditId']}/risk").json()["findings"][fid(run)]
        self.assertEqual(again["likelihood"], before["likelihood"], "declaring the device internal never lowers the risk below what the audit gave")

    def test_the_audit_log_records_who_changed_what_and_holds_no_free_text(self):
        run = self.imported()
        asset = self.asset_of(run)
        self.put(f"/api/risk/assets/device/{asset}", {"criticality": 3, "reason": "Maxfiy sabab matni 12345"})
        logs = self.client.get("/api/logs").json()
        text = json.dumps(logs, ensure_ascii=False)
        self.assertIn("risk.asset.updated", text)
        self.assertNotIn("Maxfiy sabab matni", text)


class MitigationApiTests(RiskApiBase):
    def record_of(self, run):
        return next(item for item in run["vulnerabilities"] if item["findingIds"])

    def mitigate(self, run, record, **extra):
        payload = {"auditId": run["auditId"], "recordId": record["id"], "description": "Port 80 tarmoq ekrani orqali yopildi", "evidenceRef": "CHG-2042 (ticket)",
                   "expiresAt": later(20), **extra}
        return self.post("/api/risk/mitigations", payload)

    def test_a_valid_mitigation_lowers_the_view_shows_the_unmitigated_level_and_revoking_restores_it(self):
        run = self.imported(severity="Kritik", cve="CVE-2026-99001")
        record = self.record_of(run)
        base = self.client.get(f"/api/audits/{run['auditId']}/risk").json()["findings"][fid(run)]
        made = self.mitigate(run, record)
        self.assertEqual(made.status_code, 200, made.text)
        mitigation = made.json()
        self.assertEqual((mitigation["recordId"], mitigation["by"], mitigation["revokedAt"]), (record["id"], "admin", None))
        view = self.client.get(f"/api/audits/{run['auditId']}/risk").json()
        lowered = view["findings"][fid(run)]
        self.assertTrue(lowered["mitigated"])
        self.assertEqual(lowered["unmitigatedLevel"], base["level"])
        self.assertEqual(lowered["likelihood"], base["likelihood"] - 1)
        self.assertEqual(view["mitigations"][record["id"]][0]["state"], "active")
        self.assertEqual(view["inputs"]["activeMitigations"], 1)
        listed = self.client.get("/api/risk/mitigations").json()["items"]
        self.assertEqual([(item["id"], item["state"]) for item in listed], [(mitigation["id"], "active")])
        revoked = self.post(f"/api/risk/mitigations/{mitigation['id']}/revoke", {"reason": "Ekran qoidasi olib tashlandi"})
        self.assertEqual(revoked.status_code, 200, revoked.text)
        restored = self.client.get(f"/api/audits/{run['auditId']}/risk").json()
        self.assertFalse(restored["findings"][fid(run)]["mitigated"])
        self.assertEqual(restored["findings"][fid(run)]["level"], base["level"])
        self.assertEqual(restored["mitigations"][record["id"]][0]["state"], "revoked")
        self.assertEqual(self.post(f"/api/risk/mitigations/{mitigation['id']}/revoke", {"reason": "yana bekor qilish"}).status_code, 400)

    def test_missing_evidence_a_past_or_far_expiry_and_an_unknown_record_are_refused(self):
        run = self.imported()
        record = self.record_of(run)
        for extra in ({"evidenceRef": ""}, {"description": "qisqa"}, {"expiresAt": later(-1)}, {"expiresAt": later(400)}, {"expiresAt": "kelgusi hafta"}, {"recordId": "vuln-yoq"},
                      {"by": "boshqa"}):
            self.assertEqual(self.mitigate(run, record, **extra).status_code, 400, extra)
        self.assertEqual(self.post("/api/risk/mitigations", {"recordId": record["id"], "description": "auditsiz so‘rov matni", "evidenceRef": "CHG-1", "expiresAt": later(5)}).status_code, 400)
        self.assertEqual(self.client.get("/api/risk/mitigations").json()["items"], [])

    def test_only_the_administrator_records_a_mitigation_and_an_auditor_may_revoke_one(self):
        run = self.imported()
        record = self.record_of(run)
        made = self.mitigate(run, record).json()
        self.login("auditor1", "auditor")
        self.assertEqual(self.mitigate(run, record).status_code, 403)
        self.assertEqual(self.post(f"/api/risk/mitigations/{made['id']}/revoke", {"reason": "Auditor bekor qildi"}).status_code, 200)
        self.relogin_admin()
        self.login("observer", "viewer")
        self.assertEqual(self.post(f"/api/risk/mitigations/{made['id']}/revoke", {"reason": "kuzatuvchi bekor qila olmaydi"}).status_code, 403)

    def test_the_register_follows_the_mitigation_and_the_workflow(self):
        run = self.imported(severity="Kritik", cve="CVE-2026-99001")
        record = self.record_of(run)
        register = self.client.get(f"/api/audits/{run['auditId']}/risk/register").json()
        item = register["items"][0]
        self.assertEqual((item["status"], item["ownerMissing"], item["dueDate"]), ("open", True, None))
        self.mitigate(run, record)
        patched = self.client.patch(f"/api/audits/{run['auditId']}/findings/{fid(run)}", json={"status": "remediation", "owner": "Aziz", "dueDate": later(3)},
                                    headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(patched.status_code, 200, patched.text)
        item = self.client.get(f"/api/audits/{run['auditId']}/risk/register").json()["items"][0]
        self.assertEqual((item["status"], item["workflowStatus"], item["owner"], item["overdue"]), ("mitigated", "remediation", "Aziz", False))
        self.assertTrue(item["risk"]["mitigated"])


class ReassessmentApiTests(RiskApiBase):
    def test_versions_are_stored_next_to_the_original_and_an_unchanged_basis_is_refused(self):
        run = self.imported(severity="Past")
        asset = self.asset_of(run)
        before = self.client.get(f"/api/audits/{run['auditId']}").json()
        refused = self.post(f"/api/audits/{run['auditId']}/reassessments", {"reason": "Hech narsa o‘zgarmadi, lekin sinab ko‘ramiz"})
        self.assertEqual(refused.status_code, 400)
        self.assertIn("asos o‘zgarmagan", refused.json()["detail"])
        self.put(f"/api/risk/assets/device/{asset}", {"criticality": 4, "reason": "Asosiy arxiv serveri"})
        made = self.post(f"/api/audits/{run['auditId']}/reassessments", {"reason": "Muhimlik belgilangandan keyin qayta baholash"})
        self.assertEqual(made.status_code, 200, made.text)
        version = made.json()
        self.assertEqual((version["version"], version["by"], version["algorithm"]["id"], version["policyVersion"]), (1, "admin", ALGORITHM, 1))
        self.assertEqual(version["against"]["kind"], "original")
        self.assertEqual(version["changes"][0]["change"], "changed")
        self.assertIn("criticality", version["changes"][0]["factors"])
        self.assertEqual(self.post(f"/api/audits/{run['auditId']}/reassessments", {"reason": "Yana shu holatda qayta baholash"}).status_code, 400)
        self.put(f"/api/risk/assets/device/{asset}", {"criticality": 2, "reason": "Muhimlik pasaytirildi"})
        second = self.post(f"/api/audits/{run['auditId']}/reassessments", {"reason": "Muhimlik pasaytirilgandan keyin"}).json()
        self.assertEqual((second["version"], second["against"]), (2, {"kind": "version", "version": 1}))
        listed = self.client.get(f"/api/audits/{run['auditId']}/reassessments").json()["items"]
        self.assertEqual([item["version"] for item in listed], [1, 2])
        self.assertNotIn("findings", listed[0])
        full = self.client.get(f"/api/audits/{run['auditId']}/reassessments/1").json()
        self.assertEqual(full["findings"][fid(run)]["impact"], 4)
        self.assertEqual(self.client.get(f"/api/audits/{run['auditId']}/reassessments/9").status_code, 404)
        after = self.client.get(f"/api/audits/{run['auditId']}").json()
        self.assertEqual(after["snapshotIntegrity"]["sha256"], before["snapshotIntegrity"]["sha256"])
        self.assertEqual(after["findings"][0]["contextRisk"], before["findings"][0]["contextRisk"], "the original assessment stays as it was")
        self.assertEqual([item["version"] for item in self.client.get(f"/api/audits/{run['auditId']}/risk").json()["versions"]], [1, 2])

    def test_bad_requests_roles_and_a_missing_score_package_are_refused(self):
        run = self.imported(severity="Past")
        asset = self.asset_of(run)
        self.put(f"/api/risk/assets/device/{asset}", {"criticality": 4, "reason": "Asosiy arxiv serveri"})
        path = f"/api/audits/{run['auditId']}/reassessments"
        for payload in ({}, {"reason": "qisqa"}, {"reason": "Yaroqli sabab matni", "extra": 1}, {"reason": "Yaroqli sabab matni", "refreshScores": "ha"}):
            self.assertEqual(self.post(path, payload).status_code, 400, payload)
        refused = self.post(path, {"reason": "Yangi KEV/EPSS bilan baholash", "refreshScores": True})
        self.assertEqual(refused.status_code, 400)
        self.assertIn("bilim paketi", refused.json()["detail"])
        self.assertEqual(self.post("/api/audits/audit-yoq/reassessments", {"reason": "Yaroqli sabab matni"}).status_code, 404)
        self.login("observer", "viewer")
        self.assertEqual(self.post(path, {"reason": "Kuzatuvchi qayta baholay olmaydi"}).status_code, 403)
        self.assertEqual(self.client.get(path).status_code, 200)

    def test_history_shows_the_stored_points_and_the_reassessment_marker_for_the_right_origin(self):
        run = self.imported(severity="Past")
        asset = self.asset_of(run)
        self.put(f"/api/risk/assets/device/{asset}", {"criticality": 4, "reason": "Asosiy arxiv serveri"})
        self.post(f"/api/audits/{run['auditId']}/reassessments", {"reason": "Muhimlik belgilangandan keyin qayta baholash"})
        history = self.client.get("/api/risk/history").json()
        self.assertEqual(history["series"]["live"], [])
        point = history["series"]["import"][0]
        self.assertEqual((point["auditId"], point["reassessments"][0]["version"]), (run["auditId"], 1))
        self.assertEqual(point["counts"], run["risk"]["counts"])
        track = history["devices"][0]
        self.assertEqual(track["assetId"], asset)
        self.assertEqual(len(track["origins"]["import"]), 1)
        self.assertEqual(self.client.get("/api/risk/history?assetId=../x").status_code, 400)

    def test_the_device_history_keeps_the_audit_list_and_narrows_only_the_devices(self):
        """The device panel asks for ?assetId=: its audits must still be listed (a gap for an audit that did not list the device), with only that device's points."""
        first = self.imported(severity="Past", name="birinchi.json")
        second = self.imported(severity="Yuqori", name="ikkinchi.json", ip="192.0.2.20", host="boshqa-server")
        third = self.imported(severity="Kritik", name="uchinchi.json")
        asset = self.asset_of(first)
        full = self.client.get("/api/risk/history").json()
        narrowed = self.client.get(f"/api/risk/history?assetId={asset}").json()
        self.assertEqual(len(narrowed["series"]["import"]), 3, "every stored audit stays in the series")
        self.assertEqual(narrowed["series"], full["series"], "the audit list does not depend on the device filter")
        self.assertEqual([track["assetId"] for track in narrowed["devices"]], [asset], "only the requested device is returned")
        points = narrowed["devices"][0]["origins"]["import"]
        self.assertEqual({point["auditId"] for point in points}, {first["auditId"], third["auditId"]})
        self.assertNotIn(second["auditId"], {point["auditId"] for point in points}, "the audit that did not list the device is a gap, never a zero point")
        self.assertIn(second["auditId"], {point["auditId"] for point in narrowed["series"]["import"]})
        self.assertEqual(len(full["devices"]), 2, "the unfiltered answer still carries every device")
        unknown = self.client.get("/api/risk/history?assetId=asset-yoq").json()
        self.assertEqual(unknown["devices"], [])
        self.assertEqual(len(unknown["series"]["import"]), 3)


class ReportApiTests(RiskApiBase):
    def test_the_risk_register_report_carries_the_register_in_every_format_without_secrets(self):
        run = self.imported(severity="Kritik", cve="CVE-2026-99001", title="=HYPERLINK(\"x\")")
        path = f"/api/audits/{run['auditId']}/report"
        as_json = self.client.get(path + "?type=risk_register&format=json")
        self.assertEqual(as_json.status_code, 200, as_json.text)
        body = as_json.json()
        self.assertEqual(body["reportType"], "risk_register")
        register = body["snapshot"]["riskRegister"]
        self.assertEqual(register["audit"]["auditId"], run["auditId"])
        self.assertEqual(register["items"][0]["status"], "open")
        self.assertTrue(any("Joriy daraja operator yozuvlari" in text for text in body["limitations"]))
        as_csv = self.client.get(path + "?type=risk_register&format=csv")
        self.assertEqual(as_csv.status_code, 200)
        rows = list(csv.reader(io.StringIO(as_csv.content.decode("utf-8-sig"))))
        titles = [row[0] for row in rows if len(row) == 1]
        self.assertIn("Xavf registri", titles)
        header = next(row for row in rows if row[:3] == ["Qurilma", "IP", "Zaiflik / topilma"])
        record = rows[rows.index(header) + 1]
        self.assertEqual(record[header.index("Holat")], "Ochiq")
        self.assertTrue(record[2].startswith("'="), "a formula in a title is neutralised in CSV")
        self.assertEqual(self.client.get(path + "?type=risk_register&format=html").status_code, 200)
        self.assertEqual(self.client.get(path + "?type=risk_register&format=xlsx").status_code, 200)
        self.assertEqual(self.client.get(path + "?type=nomalum&format=json").status_code, 400)
        # the report of another type is unchanged by the register and carries the algorithm id
        technical = self.client.get(path + "?type=technical&format=json").json()
        self.assertNotIn("riskRegister", technical["snapshot"])
        self.assertTrue(any(label == "Xavf algoritmi" for label in [row[0] for row in csv.reader(io.StringIO(self.client.get(path + "?type=technical&format=csv").content.decode("utf-8-sig"))) if row]))
        self.assertNotIn(PASSWORD, as_json.text + as_csv.text)

    def test_the_report_register_reflects_the_mitigation_at_the_time_of_the_report(self):
        run = self.imported(severity="Kritik", cve="CVE-2026-99001")
        record = next(item for item in run["vulnerabilities"] if item["findingIds"])
        self.post("/api/risk/mitigations", {"auditId": run["auditId"], "recordId": record["id"], "description": "Port 80 tarmoq ekrani orqali yopildi", "evidenceRef": "CHG-2042",
                                            "expiresAt": later(10)})
        body = self.client.get(f"/api/audits/{run['auditId']}/report?type=risk_register&format=json").json()
        item = body["snapshot"]["riskRegister"]["items"][0]
        self.assertEqual((item["status"], item["risk"]["mitigated"]), ("mitigated", True))
        self.assertIn("Port 80 tarmoq ekrani orqali yopildi", json.dumps(body, ensure_ascii=False))
        csv_text = self.client.get(f"/api/audits/{run['auditId']}/report?type=risk_register&format=csv").content.decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(csv_text)))
        header = next(row for row in rows if row[:3] == ["Qurilma", "Zaiflik", "Holat"])
        mitigation_row = rows[rows.index(header) + 1]
        self.assertEqual(mitigation_row[header.index("Holat")], "Amalda", "the state is an Uzbek label, not the stored token")
        self.assertNotIn(mitigation_row[header.index("Holat")], {"active", "expired", "revoked", "not_started", "invalid"})
        self.assertTrue(any(row[:2] == ["Manba turi", "Import qilingan natija"] for row in rows), "the origin is an Uzbek label, not 'import'")
        self.assertTrue(any(row[0] == "Ochiq va himoyalangan (joriy daraja): Kritik" for row in rows if row))


class AuditCapturesRecordsTests(RiskApiBase):
    """A real audit of a loopback web server captures the operator's records when it starts and keeps them."""

    def audit(self, port):
        started = self.post("/api/audits", {"scope": "127.0.0.1", "ports": [port], "timeoutMs": 1500, "concurrency": 1,
                                            "authorization": {"confirmed": True, "expiresAt": later(0.01)}})
        self.assertEqual(started.status_code, 200, started.text)
        ident, end, run = started.json()["auditId"], time.monotonic() + 30, {}
        while time.monotonic() < end:
            run = self.client.get("/api/audits/" + ident).json()
            if run.get("complete"):
                break
            time.sleep(0.05)
        self.assertTrue(run.get("complete"), run.get("resultStatus"))
        return run

    def test_records_set_before_the_audit_are_applied_and_recorded_and_later_changes_do_not_rewrite_it(self):
        context = web_server(lambda _head: response("200 OK", [HTML, ("Server", "nginx")]))
        port, _received = context.__enter__()
        self.addCleanup(lambda: context.__exit__(None, None, None))
        patcher = patch.object(network, "HTTP_PORTS", {port})
        patcher.start()
        self.addCleanup(patcher.stop)
        first = self.audit(port)
        self.assertEqual(first["risk"]["inputs"], {"applied": True, **{key: first["risk"]["inputs"][key] for key in first["risk"]["inputs"] if key != "applied"}})
        self.assertEqual((first["risk"]["inputs"]["criticalityGroups"], first["risk"]["inputs"]["criticalityDevices"]), (0, 0))
        category = first["devices"][0]["category"]
        self.assertTrue(first["findings"], "the loopback server has a finding to rate")
        self.assertEqual(self.put(f"/api/risk/assets/group/{category}", {"criticality": 4, "reason": "Sinov guruhi muhim"}).status_code, 200)
        second = self.audit(port)
        self.assertEqual(second["risk"]["inputs"]["criticalityGroups"], 1)
        rated = second["findings"][0]["contextRisk"]
        item = next(factor for factor in rated["factors"] if factor["id"] == "criticality")
        self.assertEqual((item["state"], item["source"], item["value"]), ("used", "group", 4))
        self.assertEqual(rated["version"], ALGORITHM)
        self.assertEqual(second["risk"]["algorithm"], {"id": ALGORITHM, "fingerprint": fingerprint()})
        self.put(f"/api/risk/assets/group/{category}", {"criticality": 1, "reason": "Sinov guruhi muhim emas"})
        unchanged = self.client.get(f"/api/audits/{second['auditId']}").json()
        self.assertEqual(unchanged["findings"][0]["contextRisk"], rated, "a later change does not rewrite the stored assessment")
        view = self.client.get(f"/api/audits/{second['auditId']}/risk").json()
        self.assertEqual(view["devices"][0]["criticality"]["level"], 1)
        history = self.client.get("/api/risk/history").json()
        self.assertEqual([point["auditId"] for point in history["series"]["live"]], sorted([first["auditId"], second["auditId"]], key=lambda ident: next(
            r["startedAt"] for r in (first, second) if r["auditId"] == ident)))


if __name__ == "__main__":
    unittest.main()
