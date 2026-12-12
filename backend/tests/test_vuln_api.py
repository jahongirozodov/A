"""VUL-11..20 through the local API: records, false-positive marks, retest, V2 permission records, history, stale base and the web view."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from arkon import network
from arkon.api import create_app
from backend.tests.web_fixtures import response, web_server

HTML = ("Content-Type", "text/html; charset=utf-8")
BAD = [HTML, ("Server", "nginx")]
GOOD = [HTML, ("X-Content-Type-Options", "nosniff"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")]


def future(days=0.01):
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


class VulnApiBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / "root"
        (root / "trust").mkdir(parents=True)
        (root / "index.html").write_text("<!doctype html><html lang=\"uz\"><head></head><body></body></html>", encoding="utf-8")
        self.client = TestClient(create_app(Path(self.tmp.name) / "data", root, allow_test_host=True))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        made = self.post("/api/setup", {"username": "admin", "password": "Test-password-42!"})
        self.assertEqual(made.status_code, 200, made.text)
        self.csrf = made.json()["csrf"]

    def post(self, path, value):
        return self.client.post(path, json=value, headers={"X-CSRF-Token": self.csrf})

    def put(self, path, value):
        return self.client.put(path, json=value, headers={"X-CSRF-Token": self.csrf})

    def patch(self, path, value):
        return self.client.patch(path, json=value, headers={"X-CSRF-Token": self.csrf})

    def audit(self, port, **extra):
        settle = time.monotonic() + 10
        while True:  # "complete" of the previous audit is visible a moment before its engine thread ends; the start answers 409 until then
            started = self.post("/api/audits", {"scope": "127.0.0.1", "ports": [port], "timeoutMs": 1500, "concurrency": 1,
                                                "authorization": {"confirmed": True, "expiresAt": future()}, **extra})
            if started.status_code != 409 or time.monotonic() > settle:
                break
            time.sleep(0.05)
        self.assertEqual(started.status_code, 200, started.text)
        ident, end, run = started.json()["auditId"], time.monotonic() + 30, {}
        while time.monotonic() < end:
            run = self.client.get("/api/audits/" + ident).json()
            if run.get("complete"):
                break
            time.sleep(0.05)
        self.assertTrue(run.get("complete"), run.get("resultStatus"))
        return run

    def retest(self, run, finding_id, **extra):
        return self.post(f"/api/audits/{run['auditId']}/findings/{finding_id}/retest", {"authorization": {"confirmed": True, "expiresAt": future()}, **extra})


class WebRetestTests(VulnApiBase):
    """A real audit of a loopback web server, then retests of its missing-headers finding against the same server."""

    def first_audit(self, headers):
        state = {"headers": headers}
        context = web_server(lambda _head: response("200 OK", state["headers"]))
        port, _received = context.__enter__()
        self.addCleanup(lambda: context.__exit__(None, None, None) if not state.get("closed") else None)
        patcher = patch.object(network, "HTTP_PORTS", {port})
        patcher.start()
        self.addCleanup(patcher.stop)
        run = self.audit(port)
        finding = next(item for item in run["findings"] if item["checkId"] == "WEB-HEADERS")
        return state, port, run, finding, context

    def test_audit_snapshot_carries_confidence_reason_and_the_merged_record(self):
        _state, port, run, finding, _ctx = self.first_audit(BAD)
        record = next(item for item in run["vulnerabilities"] if finding["id"] in item["findingIds"])
        self.assertEqual((record["confidence"]["level"], record["confidence"]["rule"]), ("confirmed", "R-CONFIG-READ"))
        self.assertTrue(record["confidence"]["reason"])
        self.assertEqual((finding["vulnerabilityId"], finding["confidenceLevel"]), (record["id"], "confirmed"))
        self.assertEqual(record["webService"], {"ports": [port], "portUnknown": False})
        counts = run["risk"]["counts"]
        self.assertEqual(sum(counts.values()), len(run["findings"]), "records never change the finding counts")
        self.assertIn("vulnerabilities", run["risk"])

    def test_retest_with_the_same_defect_keeps_it_open_and_records_new_evidence(self):
        _state, _port, run, finding, _ctx = self.first_audit(BAD)
        before = self.client.get("/api/audits/" + run["auditId"]).json()["snapshotIntegrity"]["sha256"]
        result = self.retest(run, finding["id"])
        self.assertEqual(result.status_code, 200, result.text)
        entry = result.json()["retest"]
        self.assertEqual(entry["outcome"], "present")
        self.assertTrue(entry["evidence"] and entry["sha256"] and entry["networkRequests"])
        self.assertEqual(entry["identity"]["state"], "ip_only")
        workflow = result.json()["workflow"]
        self.assertNotEqual(workflow["status"], "resolved")
        self.assertEqual(len(workflow["retests"]), 1)
        after = self.client.get("/api/audits/" + run["auditId"]).json()
        self.assertEqual(after["snapshotIntegrity"]["sha256"], before, "the final snapshot stays immutable")
        self.assertEqual(after["findingWorkflow"][finding["id"]]["retests"][0]["id"], entry["id"])

    def test_retest_closes_only_with_fresh_pass_evidence_of_the_producing_check(self):
        state, _port, run, finding, _ctx = self.first_audit(BAD)
        state["headers"] = GOOD
        result = self.retest(run, finding["id"])
        self.assertEqual(result.status_code, 200, result.text)
        entry = result.json()["retest"]
        self.assertEqual(entry["outcome"], "closed", entry["reason"])
        self.assertEqual(result.json()["workflow"]["status"], "resolved")
        proof = [item for source in entry["sources"] for item in source["checks"]]
        self.assertTrue(proof and all(item["outcome"] == "pass" and len(item["evidenceSha256"]) == 64 for item in proof))
        self.assertEqual(self.client.get("/api/audits/" + run["auditId"]).json()["findings"][0]["id"], run["findings"][0]["id"])

    def test_retest_that_cannot_read_evidence_keeps_the_finding_open(self):
        state, _port, run, finding, context = self.first_audit(BAD)
        state["closed"] = True
        context.__exit__(None, None, None)  # the server is gone: nothing can be read
        result = self.retest(run, finding["id"])
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["retest"]["outcome"], "insufficient")
        self.assertNotEqual(result.json()["workflow"]["status"], "resolved")
        self.assertTrue(result.json()["retest"]["reason"])

    def test_retest_unreadable_response_is_never_a_pass(self):
        state, _port, run, finding, _ctx = self.first_audit(BAD)
        state["headers"] = [HTML, ("X-Content-Type-Options", "nosniff"), ("X-Content-Type-Options", "nosniff")]  # duplicated header: ambiguous, not a pass
        result = self.retest(run, finding["id"])
        self.assertEqual(result.status_code, 200, result.text)
        self.assertNotEqual(result.json()["retest"]["outcome"], "closed")
        self.assertNotEqual(result.json()["workflow"]["status"], "resolved")

    def test_a_retest_that_closes_a_false_positive_moves_the_mark_to_the_history(self):
        state, _port, run, finding, _ctx = self.first_audit(BAD)
        path = f"/api/audits/{run['auditId']}/findings/{finding['id']}"
        marked = self.patch(path, {"status": "false_positive", "evidence": "Buyruq №7", "falsePositiveReason": "Bu sinov stendi; ishlab chiqarishda emas"})
        self.assertEqual(marked.status_code, 200, marked.text)
        same = self.retest(run, finding["id"])
        self.assertEqual((same.json()["retest"]["outcome"], same.json()["workflow"]["status"]), ("present", "false_positive"), "a retest that finds it again keeps the operator's decision")
        self.assertEqual(same.json()["workflow"]["falsePositive"]["reason"], marked.json()["falsePositive"]["reason"])
        state["headers"] = GOOD
        closed = self.retest(run, finding["id"])
        workflow = closed.json()["workflow"]
        self.assertEqual((closed.json()["retest"]["outcome"], workflow["status"]), ("closed", "resolved"))
        self.assertIsNone(workflow["falsePositive"])
        history = workflow["falsePositiveHistory"]
        self.assertEqual((len(history), history[0]["reason"], history[0]["by"], history[0]["newStatus"]), (1, marked.json()["falsePositive"]["reason"], "admin", "resolved"))
        record = next(item for item in self.client.get("/api/audits/" + run["auditId"]).json()["vulnerabilities"] if finding["id"] in item["findingIds"])
        self.assertFalse(record["confidence"]["operatorMarked"], "the withdrawn mark no longer changes the displayed level")

    def test_retest_after_resolution_that_finds_it_again_reopens(self):
        state, _port, run, finding, _ctx = self.first_audit(BAD)
        state["headers"] = GOOD
        self.assertEqual(self.retest(run, finding["id"]).json()["workflow"]["status"], "resolved")
        state["headers"] = BAD
        again = self.retest(run, finding["id"])
        self.assertEqual((again.json()["retest"]["outcome"], again.json()["workflow"]["status"]), ("present", "reappeared"))
        self.assertEqual(len(again.json()["workflow"]["retests"]), 2)

    def test_retest_needs_an_unexpired_authorization_and_refuses_unknown_findings(self):
        _state, _port, run, finding, _ctx = self.first_audit(BAD)
        expired = self.post(f"/api/audits/{run['auditId']}/findings/{finding['id']}/retest",
                            {"authorization": {"confirmed": True, "expiresAt": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()}})
        self.assertEqual(expired.status_code, 400, expired.text)
        missing = self.post(f"/api/audits/{run['auditId']}/findings/{finding['id']}/retest", {})
        self.assertEqual(missing.status_code, 400)
        self.assertEqual(self.retest(run, "no-such-finding").status_code, 404)
        self.assertIn(self.client.post(f"/api/audits/{run['auditId']}/findings/{finding['id']}/retest", json={}).status_code, (401, 403))

    def test_retest_refuses_a_device_that_is_excluded_now(self):
        _state, _port, run, finding, _ctx = self.first_audit(BAD)
        self.assertEqual(self.put("/api/settings", {"exclude": ["127.0.0.1"]}).status_code, 200)
        refused = self.retest(run, finding["id"])
        self.assertEqual(refused.status_code, 400, refused.text)
        self.assertIn("istisno", refused.json()["detail"])

    def test_retest_is_refused_while_an_audit_is_running(self):
        _state, _port, run, finding, _ctx = self.first_audit(BAD)
        context = self.client.app.state.arkon
        with patch.object(context.engine, "is_busy", return_value=True):
            busy = self.retest(run, finding["id"])
        self.assertEqual(busy.status_code, 409, busy.text)

    def test_false_positive_needs_reason_author_and_date_and_keeps_the_evidence(self):
        _state, _port, run, finding, _ctx = self.first_audit(BAD)
        path = f"/api/audits/{run['auditId']}/findings/{finding['id']}"
        self.assertEqual(self.patch(path, {"status": "false_positive", "evidence": "Stend"}).status_code, 400, "no reason")
        self.assertEqual(self.patch(path, {"status": "false_positive", "evidence": "Stend", "falsePositiveReason": "qisqa"}).status_code, 400)
        self.assertEqual(self.patch(path, {"status": "reviewed", "falsePositiveReason": "Bu sinov stendi serveri"}).status_code, 400)
        done = self.patch(path, {"status": "false_positive", "evidence": "Buyruq №7", "falsePositiveReason": "Bu sinov stendi; ishlab chiqarishda emas"})
        self.assertEqual(done.status_code, 200, done.text)
        mark = done.json()["falsePositive"]
        self.assertEqual(mark["by"], "admin")
        self.assertTrue(mark["at"] and "sinov stendi" in mark["reason"])
        shown = self.client.get("/api/audits/" + run["auditId"]).json()
        record = next(item for item in shown["vulnerabilities"] if finding["id"] in item["findingIds"])
        self.assertEqual((record["confidence"]["level"], record["confidence"]["operatorMarked"]), ("false_positive", True))
        self.assertEqual(record["confidence"]["automatic"]["level"], "confirmed")
        self.assertEqual(record["sources"][0]["evidenceSha256"], finding["evidence"]["sha256"], "evidence is kept")
        self.assertEqual(next(item for item in shown["findings"] if item["id"] == finding["id"])["confidenceLevel"], "false_positive")
        reopened = self.patch(path, {"status": "reviewed"})
        self.assertIsNone(reopened.json()["falsePositive"])
        self.assertEqual(reopened.json()["falsePositiveHistory"][0]["reason"], mark["reason"])
        self.assertEqual(len(reopened.json()["history"]), 2)

    def test_web_view_lists_the_service_its_checks_and_what_is_not_covered(self):
        _state, port, run, finding, _ctx = self.first_audit(BAD)
        view = run["webServices"]
        row = next(item for item in view["services"] if item["port"] == port)
        self.assertEqual((row["scheme"], row["identified"]), ("http", True))
        self.assertTrue(any(item["id"] == "WEB-05" for item in row["checkList"]))
        self.assertEqual({item["issueId"] for item in row["records"]}, {"WEB-HEADERS", "NET-HTTP-CLEARTEXT"})
        self.assertEqual(row["findings"], 2)
        self.assertTrue(any("Nuclei" in text for text in view["notCovered"]))
        self.assertTrue(any("pentest" in text for text in view["notCovered"]))

    def test_vulnerability_history_per_device_and_cve_across_audits(self):
        state, _port, first, finding, _ctx = self.first_audit(BAD)
        state["headers"] = GOOD
        second = self.audit(_port)
        state["headers"] = BAD
        third = self.audit(_port)
        record = next(item for item in first["vulnerabilities"] if finding["id"] in item["findingIds"])
        shown = self.client.get("/api/vulnerabilities?assetId=" + record["assetId"]).json()
        item = next(row for row in shown["items"] if row["id"] == record["id"])
        self.assertEqual([event["type"] for event in item["events"]], ["first_seen", "closed", "reopened"], item["events"])
        self.assertEqual((item["state"], item["reopenedCount"], item["seenCount"]), ("reopened", 1, 2))
        self.assertEqual((item["firstSeen"]["auditId"], item["lastSeen"]["auditId"]), (first["auditId"], third["auditId"]))
        self.assertIsNone(item["closed"], "reopened, so it is not closed now")
        self.assertEqual(item["lastClosed"]["auditId"], second["auditId"])
        self.assertTrue(item["events"][1]["proof"])
        self.assertEqual(self.client.get("/api/vulnerabilities?assetId=asset-unknown").json()["items"], [])


class GatedRetestTests(VulnApiBase):
    """Retests that must not touch the network: unsupported families, V2 without permission, a device outside the audit scope."""

    def stored(self, findings=(), advisories=(), scope="127.0.0.1"):  # also called by ReportTests with its own test case as ``self``
        from backend.tests.test_vuln_records import snapshot
        value = snapshot(findings=list(findings), advisories=list(advisories))
        value.update(auditId="AUD-STORED", startedAt="2026-12-01T00:00:00Z", finishedAt="2026-12-01T00:10:00Z", complete=True, resultStatus="complete",
                     scope=scope, configuration={"ports": [80], "exclusions": []})
        value["devices"][0].update(ip="127.0.0.1", responsive=True)
        for item in value["findings"] + value["advisories"] + value["devices"][0]["advisories"]:
            item["ip"] = "127.0.0.1"
        self.client.app.state.arkon.store.save_run(value, actor="test")
        return self.client.get("/api/audits/AUD-STORED").json()

    def test_unsupported_family_is_recorded_as_insufficient_without_any_request(self):
        from backend.tests.test_vuln_records import finding
        run = self.stored(findings=[finding(code="XYZ-1", port=0)])
        with patch("arkon.api.AuditEngine") as engine:
            result = self.retest(run, run["findings"][0]["id"])
        self.assertEqual(result.status_code, 200, result.text)
        engine.assert_not_called()
        self.assertEqual((result.json()["retest"]["outcome"], result.json()["retest"]["networkRequests"]), ("insufficient", False))
        self.assertNotEqual(result.json()["workflow"]["status"], "resolved")

    def test_template_retest_without_a_permission_choice_sends_nothing(self):
        from backend.tests.test_vuln_records import nuclei
        run = self.stored(advisories=[nuclei()])
        record = run["vulnerabilities"][0]
        with patch("arkon.api.AuditEngine") as engine:
            result = self.retest(run, record["workflowId"])
        self.assertEqual(result.status_code, 200, result.text)
        engine.assert_not_called()
        entry = result.json()["retest"]
        self.assertEqual((entry["outcome"], entry["networkRequests"]), ("insufficient", False))
        self.assertIn("V2", entry["reason"])
        self.assertIn("Hech qanday so‘rov yuborilmadi", entry["reason"])

    def test_device_outside_the_audit_scope_is_refused(self):
        from backend.tests.test_vuln_records import finding
        run = self.stored(findings=[finding(code="WEB-HEADERS", port=80)], scope="10.99.0.0/24")
        with patch("arkon.api.AuditEngine") as engine:
            refused = self.retest(run, run["findings"][0]["id"])
        self.assertEqual(refused.status_code, 400, refused.text)
        self.assertIn("scope", refused.json()["detail"])
        engine.assert_not_called()

    def test_credentialed_finding_asks_for_a_credential_before_anything_runs(self):
        from backend.tests.test_vuln_records import finding
        run = self.stored(findings=[finding(code="WIN-20", port=0)])
        with patch("arkon.api.AuditEngine") as engine:
            refused = self.retest(run, run["findings"][0]["id"])
        self.assertEqual(refused.status_code, 400, refused.text)
        self.assertIn("hisobni tanlang", refused.json()["detail"])
        engine.assert_not_called()
        unknown = self.retest(run, run["findings"][0]["id"], credentialIds=["cred-none"])
        self.assertEqual(unknown.status_code, 400)

    def test_stored_snapshot_is_not_changed_by_any_retest_record(self):
        from backend.tests.test_vuln_records import finding
        run = self.stored(findings=[finding(code="XYZ-1", port=0)])
        digest = run["snapshotIntegrity"]["sha256"]
        self.retest(run, run["findings"][0]["id"])
        self.assertEqual(self.client.get("/api/audits/AUD-STORED").json()["snapshotIntegrity"]["sha256"], digest)

    def test_candidate_only_record_has_its_own_workflow_and_false_positive_mark(self):
        from backend.tests.test_vuln_records import candidate
        run = self.stored(advisories=[candidate(kind="linux-package")])
        record = run["vulnerabilities"][0]
        self.assertEqual((record["kind"], record["findingIds"]), ("candidate", []))
        path = f"/api/audits/AUD-STORED/findings/{record['workflowId']}"
        done = self.patch(path, {"status": "false_positive", "evidence": "Paket yangilangan", "falsePositiveReason": "Paket qo‘lda yangilangan, versiya eskirgan"})
        self.assertEqual(done.status_code, 200, done.text)
        shown = self.client.get("/api/audits/AUD-STORED").json()["vulnerabilities"][0]
        self.assertEqual((shown["confidence"]["level"], shown["workflow"]["status"]), ("false_positive", "false_positive"))
        self.assertEqual(shown["candidateIds"], record["candidateIds"])
        self.assertEqual(self.patch("/api/audits/AUD-STORED/findings/not-a-record", {"status": "reviewed"}).status_code, 404)


class ReportTests(VulnApiBase):
    def report(self, ident, fmt="html", kind="technical"):
        response = self.client.get(f"/api/audits/{ident}/report?format={fmt}&type={kind}")
        self.assertEqual(response.status_code, 200, response.text)
        return response.content.decode("utf-8", "replace")

    def test_report_carries_confidence_reason_sources_base_date_and_web_view(self):
        from backend.tests.test_vuln_records import candidate, finding
        run = GatedRetestTests.stored(self, findings=[finding(code="WEB-HEADERS", port=80)], advisories=[candidate(kind="linux-package")])
        text = self.report(run["auditId"])
        for needle in ("Zaiflik yozuvlari va ishonchlilik", "Tasdiqlangan", "R-CONFIG-READ", "R-VERSION-ONLY", "Taxminiy", "Dalil manbalari",
                       "CVE bazasi sanasi", "Ichki veb-xizmatlar", "qamrab olinmagan", "pentest"):
            self.assertIn(needle, text)

    def test_stale_base_is_a_report_limitation_and_a_marked_summary_row(self):
        from backend.tests.test_vuln_records import finding
        from arkon.knowledge_age import base_state
        run = GatedRetestTests.stored(self, findings=[finding(code="WEB-HEADERS", port=80)])
        stale = base_state({"installed": True, "sequence": 5, "createdAt": "2026-01-01T00:00:00Z"}, threshold_days=30, at="2026-12-01T00:00:00Z")
        stored = self.client.app.state.arkon.store._get("runs", "AUD-STORED")
        self.assertIsNotNone(stored)
        self.client.app.state.arkon.store._put("runs", "AUD-STORED", {**stored, "knowledgeBase": stale})
        text = self.report(run["auditId"], kind="management")
        self.assertIn("ESKIRGAN", text)
        self.assertIn("CVE bazasi eskirgan", text)

    def test_false_positive_mark_and_retests_are_listed_in_the_report(self):
        from backend.tests.test_vuln_records import finding
        run = GatedRetestTests.stored(self, findings=[finding(code="XYZ-1", port=0)])
        ident = run["findings"][0]["id"]
        self.retest(run, ident)
        done = self.patch(f"/api/audits/AUD-STORED/findings/{ident}", {"status": "false_positive", "evidence": "Stend", "falsePositiveReason": "Bu sinov stendi serveri"})
        self.assertEqual(done.status_code, 200, done.text)
        text = self.report("AUD-STORED")
        self.assertIn("Soxta topilma", text)
        self.assertIn("Bu sinov stendi serveri", text)
        self.assertIn("Qayta tekshiruvlar (yangi dalil)", text)


class PermissionApiTests(VulnApiBase):
    def form(self, **changes):
        value = {"grantedBy": "Karimov A., axborot xavfsizligi boshlig‘i", "documentRef": "Buyruq № 12", "scope": ["127.0.0.0/24"], "exclusions": [],
                 "expiresAt": future(10)}
        value.update(changes)
        return value

    def test_permission_record_is_stored_listed_and_revoked_with_audit_events(self):
        created = self.post("/api/v2-permissions", self.form())
        self.assertEqual(created.status_code, 200, created.text)
        ident = created.json()["id"]
        self.assertEqual([item["id"] for item in self.client.get("/api/v2-permissions").json()["items"]], [ident])
        revoked = self.post(f"/api/v2-permissions/{ident}/revoke", {})
        self.assertEqual(revoked.status_code, 200, revoked.text)
        self.assertTrue(revoked.json()["revokedAt"])
        actions = [item["action"] for item in self.client.get("/api/logs").json()["items"]]
        self.assertIn("v2permission.created", actions)
        self.assertIn("v2permission.revoked", actions)

    def test_incomplete_expired_or_exploit_level_records_are_refused(self):
        for bad in ({"grantedBy": ""}, {"documentRef": ""}, {"scope": []}, {"expiresAt": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()},
                    {"level": "E"}, {"expiresAt": "kecha"}, {"unknown": 1}):
            with self.subTest(bad=bad):
                self.assertEqual(self.post("/api/v2-permissions", self.form(**bad)).status_code, 400)
        self.assertEqual(self.client.get("/api/v2-permissions").json()["items"], [])

    def test_permission_records_cannot_be_written_through_settings(self):
        self.assertEqual(self.put("/api/settings", {"v2Permissions": [{"id": "v2p-x"}]}).status_code, 400)

    def test_audit_with_v2_choice_needs_a_real_unrevoked_unexpired_permission_and_nuclei_on(self):
        unknown = self.post("/api/audits", {"scope": "127.0.0.1", "ports": [65531], "timeoutMs": 200, "concurrency": 1,
                                            "authorization": {"confirmed": True, "expiresAt": future()},
                                            "safeConfirmation": {"permissionId": "v2p-none", "confirmed": True}})
        self.assertEqual(unknown.status_code, 400, unknown.text)
        ident = self.post("/api/v2-permissions", self.form()).json()["id"]
        unconfirmed = self.post("/api/audits", {"scope": "127.0.0.1", "ports": [65531], "timeoutMs": 200, "concurrency": 1,
                                                "authorization": {"confirmed": True, "expiresAt": future()}, "safeConfirmation": {"permissionId": ident}})
        self.assertEqual(unconfirmed.status_code, 400, unconfirmed.text)
        off = self.post("/api/audits", {"scope": "127.0.0.1", "ports": [65531], "timeoutMs": 200, "concurrency": 1,
                                        "authorization": {"confirmed": True, "expiresAt": future()}, "safeConfirmation": {"permissionId": ident, "confirmed": True}})
        self.assertEqual(off.status_code, 400, "Nuclei is off, so there is no V2 step to run")
        self.assertIn("Nuclei", off.json()["detail"])
        self.post(f"/api/v2-permissions/{ident}/revoke", {})
        revoked = self.post("/api/audits", {"scope": "127.0.0.1", "ports": [65531], "timeoutMs": 200, "concurrency": 1,
                                            "authorization": {"confirmed": True, "expiresAt": future()}, "safeConfirmation": {"permissionId": ident, "confirmed": True}})
        self.assertEqual(revoked.status_code, 400, revoked.text)


class ImportedEvidenceApiTests(VulnApiBase):
    def imported(self, findings):
        payload = {"devices": [{"ip": "192.0.2.10", "name": "Import qurilma"}], "findings": findings}
        return self.post("/api/import", {"filename": "lab.json", "contentBase64": base64.b64encode(json.dumps(payload).encode()).decode()})

    def test_odd_shaped_evidence_hash_in_an_import_is_invalid_evidence_not_a_server_error(self):
        for odd in ([1, 2], ["a" * 64], {"k": "v"}, {"sha256": "a" * 64}, 7, 3.5, None, True):
            with self.subTest(sha256=odd):
                findings = [{"id": f"imp-{number}", "ip": "192.0.2.10", "title": "Eskirgan xizmat", "severity": "high", "source": "import",
                             "evidence": {"method": "import", "sha256": odd}} for number in (1, 2)]
                made = self.imported(findings)
                self.assertEqual(made.status_code, 200, made.text)
                run = made.json()
                self.assertEqual(len(run["vulnerabilities"]), 1, "both findings are one issue on one asset")
                record = run["vulnerabilities"][0]
                self.assertEqual(len(record["sources"]), 2)
                self.assertTrue(all(src["evidenceSha256"] is None for src in record["sources"]), "an invalid hash is never shown as evidence")
                self.assertIn(record["confidence"]["level"], ("tentative", "unverifiable", "false_positive"), "never above tentative")
                self.assertEqual(self.client.get("/api/audits/" + run["auditId"]).status_code, 200)
                self.assertEqual(self.client.get("/api/vulnerabilities?assetId=" + record["assetId"]).status_code, 200)
                self.assertEqual(self.client.get("/api/audits").status_code, 200)


class StaleBaseApiTests(VulnApiBase):
    def test_threshold_is_configurable_validated_and_applied_to_the_status(self):
        self.assertEqual(self.put("/api/settings", {"knowledgeStaleDays": 0}).status_code, 400)
        self.assertEqual(self.put("/api/settings", {"knowledgeStaleDays": 400}).status_code, 400)
        self.assertEqual(self.put("/api/settings", {"knowledgeStaleDays": "30"}).status_code, 400)
        self.assertEqual(self.put("/api/settings", {"knowledgeStaleDays": 7}).json()["knowledgeStaleDays"], 7)

    def test_audit_without_a_base_says_so_instead_of_claiming_a_date(self):
        run = self.audit(65530)
        self.assertEqual(run["knowledgeBase"]["state"], "absent")
        self.assertEqual(run["risk"]["knowledgeBase"]["state"], "absent")
        self.assertEqual(run["checkMetrics"]["knowledgeBase"]["state"], "absent")
        self.assertIsNone(run["knowledgeBase"]["date"])


if __name__ == "__main__":
    unittest.main()
