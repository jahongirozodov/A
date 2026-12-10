"""SET-19: retention periods, the dry-run, archive-then-delete with confirmations, legal holds and the log of deletions."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from backend.arkon import retention as rt
from backend.arkon.storage import Store
from backend.tests.settings_fixtures import SettingsApiCase

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
PASSWORD = "Test-password-42!"


def ago(days):
    return (NOW - timedelta(days=days)).isoformat().replace("+00:00", "Z")


def snapshot(ident, days=400, source="network", final=True, **extra):
    value = {"schemaVersion": "2.0", "auditId": ident, "source": source, "demo": False, "scope": "192.0.2.0/24", "startedAt": ago(days + 1),
             "finishedAt": ago(days) if final else None, "resultStatus": "complete" if final else "running", "complete": final, "partial": False,
             "devices": [{"id": "d1", "ip": "192.0.2.4", "name": "srv", "type": "Server", "status": "checked", "source": source, "services": [], "checks": [], "findings": []}],
             "findings": [{"id": "finding-1", "ip": "192.0.2.4", "title": "Sinov", "severity": "medium", "outcome": "finding", "evidence": "dalil", "recommendation": "tuzating"}],
             "coverage": {"planned": 1, "discovered": 1, "checked": 1, "limited": 0, "unreachable": 0, "pending": 0}}
    value.update(extra)
    return value


def request(**changes):
    return {"classes": ["audits", "evidence"], "confirmWorkflow": False, "archiveSha256": None, "withoutArchive": True, "overrides": {}, **changes}


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.store = Store(self.directory.name)
        self.addCleanup(self.store.close)

    def add(self, ident, **kwargs):
        return self.store.save_run(snapshot(ident, **kwargs))

    def ids(self):
        return sorted(row["id"] for row in self.store.retention_rows())

    def actions(self, name):
        return [event for event in reversed(self.store.list_events(1000)) if event["action"] == name]


class ValidationTests(unittest.TestCase):
    def test_periods_have_defaults_and_the_old_single_period_is_the_audit_period(self):
        self.assertEqual(rt.effective(None), {"auditDays": 365, "evidenceDays": 365, "logDays": 730})
        self.assertEqual(rt.effective(None, 90)["auditDays"], 90)
        self.assertEqual(rt.effective({"auditDays": 30}, 90)["auditDays"], 30)
        self.assertEqual(rt.effective(None, 99999)["auditDays"], 365)

    def test_period_settings_are_validated(self):
        self.assertEqual(rt.validate_settings({"auditDays": 30}), {"auditDays": 30, "evidenceDays": 365, "logDays": 730})
        for bad in ([], {"auditDays": 0}, {"auditDays": 3651}, {"auditDays": "30"}, {"auditDays": True}, {"auditDays": 1.5}, {"keepForever": 1}):
            with self.assertRaises(ValueError, msg=bad):
                rt.validate_settings(bad)

    def test_a_deletion_needs_every_confirmation(self):
        good = {"classes": ["audits"], "confirmed": True, "withoutArchive": True}
        self.assertEqual(rt.validate_apply(good)["classes"], ["audits"])
        digest = "a" * 64
        self.assertEqual(rt.validate_apply({"confirmed": True, "archiveSha256": digest})["archiveSha256"], digest)
        for bad in ([], {**good, "confirmed": False}, {"classes": ["audits"], "withoutArchive": True}, {"classes": ["audits"], "confirmed": True},
                    {**good, "classes": ["logs"]}, {**good, "classes": []}, {**good, "classes": ["audits", "audits"]}, {**good, "classes": ["tmp"]},
                    {**good, "extra": 1}, {**good, "confirmWorkflow": "yes"}, {**good, "withoutArchive": 1}, {"confirmed": True, "archiveSha256": "short"},
                    {**good, "auditDays": 0}, {**good, "days": 0}, {**good, "days": True}):
            with self.assertRaises(ValueError, msg=bad):
                rt.validate_apply(bad)

    def test_logs_cannot_be_deleted(self):
        with self.assertRaises(ValueError) as raised:
            rt.validate_apply({"classes": ["logs"], "confirmed": True, "withoutArchive": True})
        self.assertIn("o‘chirilmaydi", str(raised.exception))


class PlanTests(StoreCase):
    def test_the_dry_run_lists_old_finished_audits_and_changes_nothing(self):
        self.add("old", days=400)
        self.add("new", days=10)
        self.add("running", days=400, final=False)
        self.add("undated", days=400, finishedAt="not a date")
        before = (self.ids(), self.store.verify_log()["count"])
        plan = self.store.retention_plan(now=NOW)
        part = plan["classes"]["audits"]
        self.assertTrue(plan["dryRun"])
        self.assertEqual([item["id"] for item in part["items"]], ["old"])
        self.assertEqual((part["retainedRunning"], part["retainedRecent"], part["retainedUndated"]), (1, 1, 1))
        self.assertEqual((part["deletableCount"], part["blockedByHold"], part["needsWorkflowConfirmation"]), (1, 0, 0))
        self.assertEqual(part["items"][0]["sha256"], self.store.get_run("old")["snapshotIntegrity"]["sha256"])
        self.assertEqual((self.ids(), self.store.verify_log()["count"]), before, "a dry-run changes no data and writes no log entry")

    def test_imported_evidence_has_its_own_period(self):
        self.add("net-100", days=100)
        self.add("imp-100", days=100, source="import")
        self.store.save_settings({"retention": {"auditDays": 365, "evidenceDays": 30, "logDays": 730}})
        plan = self.store.retention_plan(now=NOW)
        self.assertEqual([item["id"] for item in plan["classes"]["audits"]["items"]], [])
        self.assertEqual([item["id"] for item in plan["classes"]["evidence"]["items"]], ["imp-100"])
        preview = self.store.retention_plan(overrides={"auditDays": 30}, now=NOW)
        self.assertEqual([item["id"] for item in preview["classes"]["audits"]["items"]], ["net-100"])
        self.assertEqual(self.store.get_settings()["retention"]["auditDays"], 365, "a preview with another period does not save it")

    def test_settings_keep_the_old_audit_period_in_step(self):
        self.store.save_settings({"retention": {"auditDays": 120}})
        settings = self.store.get_settings()
        self.assertEqual((settings["retentionDays"], settings["retention"]["auditDays"], settings["retention"]["logDays"]), (120, 120, 730))
        self.store.save_settings({"retentionDays": 200})
        settings = self.store.get_settings()
        self.assertEqual((settings["retentionDays"], settings["retention"]["auditDays"], settings["retention"]["evidenceDays"]), (200, 200, 365))
        with self.assertRaises(ValueError):
            self.store.save_settings({"retention": {"auditDays": 0}})
        with self.assertRaises(ValueError):
            self.store.save_settings({"retention": {"logDays": "x"}})

    def test_a_batch_limit_keeps_one_deletion_bounded(self):
        for index in range(5):
            self.add(f"old-{index}", days=500 + index)
        with patch.object(rt, "BATCH_LIMIT", 2):
            plan = self.store.retention_plan(now=NOW)
            part = plan["classes"]["audits"]
            self.assertEqual((part["olderCount"], part["shownCount"], part["moreCount"]), (5, 2, 3))
            result = self.store.apply_retention(request(), actor="admin", now=NOW)
        self.assertEqual((result["deletedCount"], result["moreCandidates"]), (2, 3))
        self.assertEqual(len(self.ids()), 3)


class DeletionTests(StoreCase):
    def test_a_confirmed_deletion_removes_the_audit_and_logs_it(self):
        self.add("old", days=400)
        self.add("new", days=10)
        keep = self.store.get_run("new")["snapshotIntegrity"]["sha256"]
        digest = self.store.get_run("old")["snapshotIntegrity"]["sha256"]
        result = self.store.apply_retention(request(), actor="admin", now=NOW)
        self.assertEqual((result["deletedCount"], result["deletedIds"], result["perClass"]), (1, ["old"], {"audits": 1, "evidence": 0}))
        self.assertIsNone(self.store.get_run("old"))
        self.assertEqual(self.store.get_run("new")["snapshotIntegrity"]["sha256"], keep)
        entries = self.actions("retention.deleted")
        self.assertEqual(len(entries), 1)
        self.assertEqual((entries[0]["reference"], entries[0]["actor"], entries[0]["details"]["sha256"], entries[0]["details"]["archived"]), ("old", "admin", digest, False))
        applied = self.actions("retention.applied")[0]
        self.assertEqual((applied["details"]["deletedCount"], applied["details"]["archived"]), (1, False))
        self.assertTrue(self.store.verify_log()["valid"], "deleting audits never breaks the log chain")

    def test_nothing_is_deleted_without_an_archive_or_the_explicit_waiver(self):
        self.add("old", days=400)
        with self.assertRaises(ValueError):
            self.store.apply_retention(request(withoutArchive=False), actor="admin", now=NOW)
        with self.assertRaises(ValueError) as stale:
            self.store.apply_retention(request(withoutArchive=False, archiveSha256="0" * 64), actor="admin", now=NOW)
        self.assertIn("mos emas", str(stale.exception))
        self.assertEqual(self.ids(), ["old"])
        self.assertFalse(self.actions("retention.deleted"))

    def test_an_archive_bound_to_this_selection_allows_the_deletion(self):
        self.add("old", days=400)
        self.add("older", days=500, source="import")
        blob, digest, count = self.store.retention_archive(["audits", "evidence"], {}, actor="admin", now=NOW)
        document = json.loads(blob)
        self.assertEqual((count, document["count"], document["archiveSha256"], document["kind"]), (2, 2, digest, "arkon-retention-archive"))
        self.assertEqual({item["auditId"] for item in document["items"]}, {"old", "older"})
        item = next(item for item in document["items"] if item["auditId"] == "old")
        self.assertEqual(item["snapshotSha256"], self.store.get_run("old")["snapshotIntegrity"]["sha256"])
        self.assertEqual(item["snapshot"]["auditId"], "old")
        self.assertEqual(self.ids(), ["old", "older"], "making the archive deletes nothing")
        result = self.store.apply_retention(request(archiveSha256=digest, withoutArchive=False), actor="admin", now=NOW)
        self.assertEqual((result["deletedCount"], result["archived"], result["archiveSha256"]), (2, True, digest))
        self.assertEqual(self.actions("retention.deleted")[0]["details"]["archived"], True)

    def test_an_archive_of_another_selection_is_refused(self):
        self.add("a", days=400)
        _, digest, _ = self.store.retention_archive(["audits", "evidence"], {}, actor="admin", now=NOW)
        self.add("b", days=401)  # the list changed after the archive was made
        with self.assertRaises(ValueError):
            self.store.apply_retention(request(archiveSha256=digest, withoutArchive=False), actor="admin", now=NOW)
        self.assertEqual(self.ids(), ["a", "b"])

    def test_workflow_records_need_their_own_confirmation(self):
        self.add("old", days=400)
        self.store.update_finding("old", "finding-1", {"status": "reviewed"}, "admin")
        plan = self.store.retention_plan(now=NOW)
        self.assertEqual((plan["classes"]["audits"]["needsWorkflowConfirmation"], plan["classes"]["audits"]["workflowRecords"]), (1, 1))
        with self.assertRaises(ValueError) as refused:
            self.store.apply_retention(request(), actor="admin", now=NOW)
        self.assertIn("topilma jarayoni", str(refused.exception))
        self.assertEqual(self.ids(), ["old"])
        self.assertEqual(len(self.store._all("workflow")), 1)
        result = self.store.apply_retention(request(confirmWorkflow=True), actor="admin", now=NOW)
        self.assertEqual((result["deletedCount"], result["workflowRecordsDeleted"]), (1, 1))
        self.assertEqual(self.store._all("workflow"), [])
        self.assertEqual(self.actions("retention.deleted")[0]["details"]["workflowRecords"], 1)

    def test_a_legal_hold_is_never_overridden(self):
        self.add("old", days=400)
        self.store.set_legal_hold("old", "Ichki tergov № 12", actor="admin")
        plan = self.store.retention_plan(now=NOW)
        self.assertEqual((plan["classes"]["audits"]["items"][0]["blocked"], plan["classes"]["audits"]["blockedByHold"], plan["classes"]["audits"]["deletableCount"]), ("legal_hold", 1, 0))
        result = self.store.apply_retention(request(confirmWorkflow=True), actor="admin", now=NOW)
        self.assertEqual((result["deletedCount"], result["blockedByHold"]), (0, 1))
        self.assertEqual(self.ids(), ["old"])
        self.assertEqual(self.store.prune_runs(365, actor="admin")["retainedLegalHold"], 1)
        self.assertEqual(self.ids(), ["old"])
        released = self.store.release_legal_hold("old", "Tergov yakunlandi", actor="admin")
        self.assertEqual((released["releasedBy"], released["releaseReason"]), ("admin", "Tergov yakunlandi"))
        self.assertEqual(self.store.apply_retention(request(), actor="admin", now=NOW)["deletedCount"], 1)

    def test_holds_have_a_reason_an_author_and_a_history(self):
        self.add("a", days=400)
        for bad in (None, "", "aniq", "x" * 501):
            with self.assertRaises(ValueError, msg=bad):
                self.store.set_legal_hold("a", bad, actor="admin")
        with self.assertRaises(KeyError):
            self.store.set_legal_hold("missing", "Sabab bor", actor="admin")
        hold = self.store.set_legal_hold("a", "Birinchi sabab", actor="admin")
        self.assertEqual((hold["by"], hold["releasedAt"]), ("admin", None))
        with self.assertRaises(ValueError):
            self.store.set_legal_hold("a", "Yana", actor="admin")
        with self.assertRaises(ValueError):
            self.store.release_legal_hold("a", "", actor="admin")
        self.store.release_legal_hold("a", "Birinchi yakun", actor="admin")
        with self.assertRaises(KeyError):
            self.store.release_legal_hold("a", "Yana yakun", actor="admin")
        again = self.store.set_legal_hold("a", "Ikkinchi sabab", actor="admin")
        self.assertEqual([item["reason"] for item in again["history"]], ["Birinchi sabab"])
        self.assertEqual({event["action"] for event in self.store.list_events(100)} & {"retention.hold.set", "retention.hold.released"}, {"retention.hold.set", "retention.hold.released"})

    def test_unfinished_recent_and_undated_audits_are_never_deleted(self):
        self.add("running", days=400, final=False)
        self.add("recent", days=5)
        self.add("undated", days=400, finishedAt="bad")
        self.assertEqual(self.store.apply_retention(request(), actor="admin", now=NOW)["deletedCount"], 0)
        self.assertEqual(self.ids(), ["recent", "running", "undated"])

    def test_the_audit_started_after_the_plan_was_made_is_not_touched(self):
        self.add("old", days=400)
        plan = self.store.retention_plan(now=NOW)
        self.add("newer", days=2)
        self.store.apply_retention(request(), actor="admin", now=NOW)
        self.assertEqual(self.ids(), ["newer"])
        self.assertEqual(plan["classes"]["audits"]["items"][0]["id"], "old")


class LogTests(StoreCase):
    def test_log_entries_are_exported_never_deleted(self):
        for index in range(4):
            self.store.log_event("admin", "test.event", str(index))
        before = self.store.verify_log()
        blob, digest, count = self.store.log_archive(1, actor="admin", now=datetime.now(timezone.utc) + timedelta(days=3))
        document = json.loads(blob)
        self.assertEqual((document["kind"], document["deleted"], document["days"], count), ("arkon-log-archive", False, 1, document["count"]))
        self.assertGreaterEqual(count, 4)
        self.assertTrue(all(event["at"] < document["cutoff"] for event in document["events"]))
        self.assertTrue(document["logIntegrity"]["valid"])
        after = self.store.verify_log()
        self.assertTrue(after["valid"])
        self.assertGreater(after["count"], before["count"], "the export itself is logged; nothing is removed")
        self.assertEqual(len(digest), 64)
        self.assertEqual(self.actions("retention.log_archived")[0]["details"]["sha256"], digest)

    def test_the_plan_says_the_log_is_not_deletable(self):
        info = self.store.retention_plan(now=NOW)["logs"]
        self.assertFalse(info["deletable"])
        self.assertEqual(info["days"], 730)
        self.assertIn("o‘chirilmaydi", info["note"])
        with self.assertRaises(ValueError):
            rt.validate_apply({"classes": ["logs"], "confirmed": True, "withoutArchive": True})


class ApiTests(SettingsApiCase):
    def old(self, ident, days=400, **extra):
        self.store.save_run(snapshot(ident, days=days, **extra))

    def apply(self, **extra):
        return self.post("/api/retention/apply", {"classes": ["audits", "evidence"], "confirmed": True, "withoutArchive": True, **extra})

    def test_plan_is_a_read_only_preview_for_the_administrator(self):
        self.old("old")
        listing = self.get("/api/retention/plan")
        self.assertEqual(listing.status_code, 200, listing.text)
        self.assertTrue(listing.json()["dryRun"])
        self.assertEqual([item["id"] for item in listing.json()["classes"]["audits"]["items"]], ["old"])
        self.assertEqual(self.get("/api/retention/plan?auditDays=0").status_code, 400)
        self.assertEqual(self.get("/api/retention/plan?auditDays=900").json()["classes"]["audits"]["items"], [])
        self.assertIsNotNone(self.store.get_run("old"))
        self.login_as("auditor1", "auditor")
        self.assertEqual(self.get("/api/retention/plan").status_code, 403)

    def test_the_archive_is_downloaded_and_its_hash_then_authorises_the_deletion(self):
        self.old("old")
        made = self.post("/api/retention/archive", {"classes": ["audits", "evidence"]})
        self.assertEqual(made.status_code, 200, made.text)
        digest = made.headers["x-content-sha256"]
        self.assertEqual(json.loads(made.content)["archiveSha256"], digest)
        self.assertEqual(made.headers["x-archive-count"], "1")
        refused = self.post("/api/retention/apply", {"classes": ["audits", "evidence"], "confirmed": True})
        self.assertEqual(refused.status_code, 400)
        self.assertIsNotNone(self.store.get_run("old"))
        done = self.post("/api/retention/apply", {"classes": ["audits", "evidence"], "confirmed": True, "archiveSha256": digest})
        self.assertEqual(done.status_code, 200, done.text)
        self.assertEqual((done.json()["deletedCount"], done.json()["archived"]), (1, True))
        self.assertIsNone(self.store.get_run("old"))

    def test_every_confirmation_is_enforced_by_the_api(self):
        self.old("old")
        self.store.update_finding("old", "finding-1", {"status": "reviewed"}, "admin")
        self.assertEqual(self.post("/api/retention/apply", {"classes": ["audits"], "withoutArchive": True}).status_code, 400)
        self.assertEqual(self.post("/api/retention/apply", {"classes": ["logs"], "confirmed": True, "withoutArchive": True}).status_code, 400)
        workflow = self.apply()
        self.assertEqual(workflow.status_code, 400)
        self.assertIn("topilma jarayoni", workflow.json()["detail"])
        self.assertIsNotNone(self.store.get_run("old"))
        self.assertEqual(self.apply(confirmWorkflow=True).json()["deletedCount"], 1)

    def test_holds_are_set_listed_and_released_through_the_api(self):
        self.old("old")
        made = self.post("/api/retention/holds", {"auditId": "old", "reason": "Ichki tergov № 7"})
        self.assertEqual(made.status_code, 200, made.text)
        self.assertEqual(self.get("/api/retention/holds").json()["items"][0]["auditId"], "old")
        blocked = self.apply(confirmWorkflow=True)
        self.assertEqual((blocked.json()["deletedCount"], blocked.json()["blockedByHold"]), (0, 1))
        self.assertEqual(self.post("/api/retention/holds", {"auditId": "old", "reason": "x" * 3}).status_code, 400)
        self.assertEqual(self.post("/api/retention/holds", {"auditId": "old", "reason": "Yana sabab", "extra": 1}).status_code, 400)
        self.assertEqual(self.post("/api/retention/holds/old/release", {"reason": ""}).status_code, 400)
        self.assertEqual(self.post("/api/retention/holds/missing/release", {"reason": "Sabab bor"}).status_code, 404)
        self.assertEqual(self.post("/api/retention/holds/old/release", {"reason": "Tergov yopildi"}).status_code, 200)
        self.assertEqual(self.apply().json()["deletedCount"], 1)

    def test_the_older_prune_endpoint_is_safe_too(self):
        self.old("held")
        self.old("linked", days=401)
        self.old("plain", days=402)
        self.store.update_finding("linked", "finding-1", {"status": "reviewed"}, "admin")
        self.store.set_legal_hold("held", "Tergov uchun saqlanadi", actor="admin")
        refused = self.post("/api/retention/prune", {"days": 365, "confirmed": True})
        self.assertEqual(refused.status_code, 400)
        self.assertIn("confirmWorkflow", refused.json()["detail"])
        self.assertEqual(len(self.store.list_runs()), 3)
        done = self.post("/api/retention/prune", {"days": 365, "confirmed": True, "confirmWorkflow": True})
        self.assertEqual(done.status_code, 200, done.text)
        self.assertEqual((sorted(done.json()["deletedIds"]), done.json()["retainedLegalHold"]), (["linked", "plain"], 1))
        self.assertIsNotNone(self.store.get_run("held"))
        self.assertEqual(self.post("/api/retention/prune", {"days": 365}).status_code, 400)

    def test_nothing_runs_while_a_retest_or_audit_is_running(self):
        self.old("old")
        context = self.app.state.arkon
        self.assertTrue(context.retest_lock.acquire(blocking=False))
        try:
            self.assertEqual(self.apply().status_code, 409)
        finally:
            context.retest_lock.release()
        self.assertIsNotNone(self.store.get_run("old"))

    def test_the_log_archive_is_a_file_and_the_log_stays_whole(self):
        before = self.store.verify_log()["count"]
        made = self.get("/api/retention/logs?days=1")
        self.assertEqual(made.status_code, 200)
        self.assertEqual(json.loads(made.content)["kind"], "arkon-log-archive")
        self.assertEqual(len(made.headers["x-content-sha256"]), 64)
        self.assertGreaterEqual(self.store.verify_log()["count"], before)
        self.assertTrue(self.store.verify_log()["valid"])
        self.assertEqual(self.get("/api/retention/logs?days=0").status_code, 400)

    def test_only_an_administrator_changes_anything(self):
        self.old("old")
        self.login_as("auditor1", "auditor")
        for path, body in (("/api/retention/apply", {"classes": ["audits"], "confirmed": True, "withoutArchive": True}), ("/api/retention/archive", {"classes": ["audits"]}),
                           ("/api/retention/holds", {"auditId": "old", "reason": "Sabab bor"}), ("/api/retention/prune", {"days": 30, "confirmed": True})):
            self.assertEqual(self.post(path, body).status_code, 403, path)
        self.assertEqual(self.get("/api/retention/holds").status_code, 200)
        self.assertIsNotNone(self.store.get_run("old"))

    def test_settings_carry_the_periods(self):
        saved = self.put("/api/settings", {"retention": {"auditDays": 90, "evidenceDays": 60, "logDays": 1000}})
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual((saved.json()["retention"]["logDays"], saved.json()["retentionDays"]), (1000, 90))
        self.assertEqual(self.put("/api/settings", {"retention": {"auditDays": 0}}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
