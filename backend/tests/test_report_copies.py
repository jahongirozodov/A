"""REP-01, 16, 17, 20: immutable versioned report copies, the integrity manifest and optional signature, approvals, export history, the automatic report."""
from __future__ import annotations

import base64
import json
import socketserver
import threading
import time
import unittest
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from arkon import report_integrity as ri
from arkon.report_service import ReportService, SkipReport
from arkon.storage import Store, canonical
from backend.tests.settings_fixtures import SettingsApiCase
from backend.tests.test_audit_comparison import clean, vulnerable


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


class ReportCase(SettingsApiCase):
    """The local API with an admin session; audits are either stored directly (fixtures) or run against a controlled loopback listener."""

    def stored_audit(self, run=None):
        run = run or vulnerable("aud-1", "2026-01-01")
        self.store.save_run(run, actor="test")
        return run["auditId"]

    def loopback_audit(self, wait_reports=True):
        with Listener(("127.0.0.1", 0), Peer) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            port = server.server_address[1]
            expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
            made = self.post("/api/audits", {"scope": "127.0.0.1", "ports": [port], "timeoutMs": 200, "concurrency": 1, "authorization": {"confirmed": True, "expiresAt": expires}})
            self.assertEqual(made.status_code, 200, made.text)
            ident = made.json()["auditId"]
            end = time.monotonic() + 20
            while time.monotonic() < end:
                run = self.get("/api/audits/" + ident).json()
                if run.get("complete"):
                    break
                time.sleep(.05)
            server.shutdown()
        self.assertTrue(run["complete"], run)
        engine = self.app.state.arkon.engine
        idle = time.monotonic() + 20
        while engine.is_busy() and time.monotonic() < idle:  # the saved result is visible a moment before the engine thread is gone; the next audit may start only after that
            time.sleep(.02)
        self.assertFalse(engine.is_busy(), "the engine did not become idle after the audit")
        if wait_reports:
            self.assertTrue(self.app.state.arkon.reports.wait(60), "the automatic set is made in the background; wait for it")
        return ident

    def generate(self, ident, kind="technical", fmt="html", options=None, expected=200):
        made = self.post(f"/api/audits/{ident}/report-copies", {"type": kind, "format": fmt, **({"options": options} if options is not None else {})})
        self.assertEqual(made.status_code, expected, made.text)
        return made.json()

    def download(self, copy_id):
        return self.get(f"/api/report-copies/{copy_id}/download")

    def actions(self):
        return [event["action"] for event in self.store.list_events(1000)]


class VersionedCopyTests(ReportCase):
    def test_every_generation_is_a_new_immutable_version_and_old_ones_stay_readable(self):
        ident = self.stored_audit()
        first, second = self.generate(ident), self.generate(ident)
        self.assertEqual((first["version"], second["version"]), (1, 2))
        other_format = self.generate(ident, fmt="json")
        self.assertEqual(other_format["version"], 1, "versions count per audit, type and format")
        first_bytes = self.download(first["id"]).content
        listed = self.get(f"/api/audits/{ident}/report-copies").json()["items"]
        self.assertEqual([(item["type"], item["format"], item["version"]) for item in listed if item["format"] == "html"], [("technical", "html", 2), ("technical", "html", 1)])
        self.assertEqual(self.download(first["id"]).content, first_bytes, "an old version is not touched by a newer one")
        self.assertEqual(self.download(second["id"]).headers["X-Report-Version"], "2")

    def test_nothing_can_change_or_remove_a_stored_copy(self):
        ident = self.stored_audit()
        copy = self.generate(ident)
        for method in (self.put, self.patch):
            self.assertEqual(method(f"/api/report-copies/{copy['id']}", {"version": 9}).status_code, 405)
        self.assertEqual(self.delete(f"/api/report-copies/{copy['id']}").status_code, 405)
        stored = self.store.get_report_copy(copy["id"])
        blob = self.store.get_report_blob(copy["id"])
        with self.assertRaises(RuntimeError):
            self.store.add_report_copy(stored, blob, actor="admin")
        for name in ("update_report_copy", "delete_report_copy", "replace_report_copy", "set_report_copy"):
            self.assertFalse(hasattr(Store, name), name)
        self.assertEqual(self.store.get_report_blob(copy["id"]), blob)

    def test_a_copy_records_when_by_whom_with_which_versions_and_hashes(self):
        ident = self.import_run()["auditId"]
        copy = self.get(f"/api/report-copies/{self.generate(ident)['id']}").json()
        self.assertEqual((copy["generatedBy"], copy["trigger"], copy["auditId"], copy["type"], copy["format"]), ("admin", "manual", ident, "technical", "html"))
        self.assertRegex(copy["generatedAt"], r"^\d{4}-\d\d-\d\dT")
        run = self.get(f"/api/audits/{ident}").json()
        self.assertEqual(copy["source"]["snapshotSha256"], run["snapshotIntegrity"]["sha256"])
        self.assertEqual(copy["file"]["sha256"], ri.sha256_hex(self.download(copy["id"]).content))
        versions = copy["versions"]
        self.assertTrue(versions["application"] and versions["template"]["sha256"])
        self.assertIn("normative", versions)
        self.assertEqual(copy["manifest"]["file"]["sha256"], copy["file"]["sha256"])
        self.assertIn(f"Hisobot nusxasi: {copy['id']}", self.download(copy["id"]).text, "the report names the copy it is")

    def test_the_download_endpoint_stores_a_copy_and_logs_the_export(self):
        ident = self.stored_audit()
        response = self.get(f"/api/audits/{ident}/report?format=json&type=technical")
        self.assertEqual(response.status_code, 200)
        copy_id, version = response.headers["X-Report-Id"], response.headers["X-Report-Version"]
        self.assertEqual(version, "1")
        self.assertEqual(response.headers["X-Content-SHA256"], ri.sha256_hex(response.content))
        self.assertEqual(self.get(f"/api/report-copies/{copy_id}").json()["file"]["sha256"], ri.sha256_hex(response.content))
        history = self.get(f"/api/audits/{ident}/report-history").json()
        self.assertEqual([(item["format"], item["by"], item["sha256"], item["version"]) for item in history["exports"]], [("json", "admin", ri.sha256_hex(response.content), 1)])

    def test_a_tampered_stored_copy_is_refused_and_reported(self):
        ident = self.stored_audit()
        copy = self.generate(ident)
        record = self.store._get("reportblob", copy["id"])
        record["base64"] = base64.b64encode(b"<html>changed</html>").decode()
        self.store._put("reportblob", copy["id"], record)
        self.assertEqual(self.download(copy["id"]).status_code, 409)
        verdict = self.get(f"/api/report-copies/{copy['id']}/verify").json()
        self.assertFalse(verdict["valid"])
        self.assertIn("yaxlitligi buzilgan", json.dumps(verdict, ensure_ascii=False))
        self.assertEqual(self.get(f"/api/report-copies/{copy['id']}/package").status_code, 409)

    def test_a_copy_whose_stored_file_is_missing_is_an_error_not_an_empty_download(self):
        ident = self.stored_audit()
        copy = self.generate(ident)
        with self.store._lock, self.store._db:
            self.store._db.execute("DELETE FROM records WHERE collection='reportblob' AND id=?", (copy["id"],))
        with self.assertRaises(RuntimeError):
            self.store.get_report_blob(copy["id"])
        self.assertIsNone(self.store.get_report_blob("rep-doesnotexist00000000"))
        for path in ("download", "package"):
            response = self.get(f"/api/report-copies/{copy['id']}/{path}")
            self.assertEqual(response.status_code, 409, path)
            self.assertIn("topilmadi", response.json()["detail"])
        verdict = self.get(f"/api/report-copies/{copy['id']}/verify").json()
        self.assertFalse(verdict["valid"])
        self.assertEqual(self.get(f"/api/audits/{ident}/report-history").json()["exports"], [], "a refused download is not logged as an export")

    def test_only_admin_and_auditor_generate_or_approve_but_everyone_signed_in_reads(self):
        ident = self.stored_audit()
        copy = self.generate(ident)
        self.login_as("viewer1", "viewer")
        self.assertEqual(self.post(f"/api/audits/{ident}/report-copies", {"type": "technical", "format": "html"}).status_code, 403)
        self.assertEqual(self.post(f"/api/report-copies/{copy['id']}/approve", {}).status_code, 403)
        self.assertEqual(self.get(f"/api/audits/{ident}/report-copies").status_code, 200)
        self.assertEqual(self.download(copy["id"]).status_code, 200)
        self.login_admin()
        self.login_as("auditor1", "auditor")
        self.assertEqual(self.post(f"/api/audits/{ident}/report-copies", {"type": "technical", "format": "html"}).status_code, 200)
        self.assertEqual(self.post(f"/api/report-copies/{copy['id']}/approve", {}).status_code, 200)

    def test_a_missing_audit_or_copy_is_not_found_and_bad_input_is_refused(self):
        self.assertEqual(self.post("/api/audits/none/report-copies", {"type": "technical", "format": "html"}).status_code, 404)
        self.assertEqual(self.get("/api/report-copies/rep-none").status_code, 404)
        ident = self.stored_audit()
        for payload in ({"type": "x", "format": "html"}, {"type": "technical", "format": "exe"}, {"type": "technical", "format": "html", "extra": 1},
                        {"type": "technical", "format": "html", "options": {"unknown": 1}}, {"type": "technical", "format": "html", "options": {"masking": {"ip": "yes"}}}):
            self.assertEqual(self.post(f"/api/audits/{ident}/report-copies", payload).status_code, 400, payload)

    def test_a_report_that_does_not_fit_is_refused_with_the_reason_and_nothing_is_stored(self):
        ident = self.stored_audit()
        with patch.object(Store, "REPORT_COPY_MAX", 1000):
            made = self.post(f"/api/audits/{ident}/report-copies", {"type": "technical", "format": "html"})
        self.assertEqual(made.status_code, 400)
        self.assertIn("chegarasidan katta", made.json()["detail"])
        with patch.object(Store, "REPORT_STORE_MAX", 1000):
            made = self.post(f"/api/audits/{ident}/report-copies", {"type": "technical", "format": "html"})
        self.assertEqual(made.status_code, 400)
        self.assertIn("joy to‘ldi", made.json()["detail"])
        self.assertEqual(self.get(f"/api/audits/{ident}/report-copies").json()["items"], [])

    def test_retention_removes_the_copies_of_a_removed_audit_and_nothing_else(self):
        old = deepcopy(vulnerable("old-audit", "2020-01-01"))
        old["finishedAt"] = "2020-01-01T00:10:00Z"
        self.store.save_run(old, actor="test")
        kept = self.stored_audit(vulnerable("new-audit", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))
        old_copy, kept_copy = self.generate("old-audit"), self.generate(kept)
        self.assertEqual(self.store.prune_runs(30)["deletedIds"], ["old-audit"])
        self.assertIsNone(self.store.get_report_copy(old_copy["id"]))
        self.assertIsNone(self.store.get_report_blob(old_copy["id"]))
        self.assertIsNotNone(self.store.get_report_copy(kept_copy["id"]))
        self.assertEqual(self.store.list_report_approvals(audit_id="old-audit"), [])

    def test_backup_and_restore_keep_the_copies(self):
        ident = self.stored_audit()
        copy = self.generate(ident)
        blob = self.store.backup("a-long-backup-password")
        self.store.restore("a-long-backup-password", blob)
        self.assertEqual(self.store.get_report_copy(copy["id"])["file"]["sha256"], copy["file"]["sha256"])
        self.assertEqual(ri.sha256_hex(self.store.get_report_blob(copy["id"])), copy["file"]["sha256"])


class ManifestTests(unittest.TestCase):
    META = {"reportId": "rep-1", "auditId": "a1", "reportType": "technical", "format": "html", "version": 1, "generatedAt": "2026-01-01T00:00:00Z", "generatedBy": "admin",
            "trigger": "manual", "source": {"snapshotSha256": "a" * 64}, "versions": {"application": "1"}, "confidentiality": {"marking": "Maxfiy"},
            "masking": {"ip": False}, "options": {}, "file": {"name": "r.html", "mime": "text/html"}}
    CONTENT = b"<html>report</html>"

    def manifest(self, key=None):
        return ri.build_manifest(copy_meta=self.META, content=self.CONTENT, signing_record=key)

    def test_the_manifest_verifies_and_detects_a_changed_file_or_a_changed_manifest(self):
        manifest = self.manifest()
        self.assertTrue(ri.verify(manifest, self.CONTENT)["valid"])
        changed_file = ri.verify(manifest, self.CONTENT + b" ")
        self.assertFalse(changed_file["valid"])
        self.assertEqual([item["name"] for item in changed_file["checks"] if not item["ok"]], ["file"])
        for edit in (lambda m: m["file"].update(sha256="0" * 64), lambda m: m.update(generatedBy="someone"), lambda m: m["confidentiality"].update(marking="Ochiq"),
                     lambda m: m["source"].update(snapshotSha256="b" * 64), lambda m: m.pop("manifestSha256")):
            forged = deepcopy(manifest)
            edit(forged)
            verdict = ri.verify(forged, self.CONTENT)
            self.assertFalse(verdict["valid"])
            self.assertIn("manifest", [item["name"] for item in verdict["checks"] if not item["ok"]])
        self.assertFalse(ri.verify({"not": "a manifest"}, self.CONTENT)["valid"])
        self.assertFalse(ri.verify(None)["valid"])

    def test_without_a_key_the_report_is_not_signed_and_says_so(self):
        manifest = self.manifest()
        self.assertEqual(manifest["signature"]["state"], "not_signed")
        self.assertIn("imzolanmagan", manifest["signature"]["reason"])
        verdict = ri.verify(manifest, self.CONTENT)
        self.assertEqual((verdict["signature"], verdict["trusted"]), ("not_signed", False))
        self.assertTrue(any("imzolanmagan" in item["text"] for item in verdict["checks"]))
        self.assertNotIn("value", manifest["signature"])

    def test_a_signature_is_checked_and_a_forged_one_is_refused(self):
        key = ri.generate_key("admin")
        manifest = self.manifest(key)
        self.assertEqual(manifest["signature"]["state"], "signed")
        verdict = ri.verify(manifest, self.CONTENT, trusted_public_key=key["publicKey"])
        self.assertEqual((verdict["valid"], verdict["signature"], verdict["trusted"]), (True, "valid", True))
        other = ri.generate_key("someone")
        foreign = self.manifest(other)
        verdict = ri.verify(foreign, self.CONTENT, trusted_public_key=key["publicKey"])
        self.assertEqual((verdict["valid"], verdict["signature"], verdict["trusted"]), (True, "valid", False), "valid for its own key, but not this installation's key")
        forged = deepcopy(manifest)
        forged["generatedBy"] = "someone"
        forged["manifestSha256"] = ri.manifest_hash(forged)  # the attacker fixes the hash too, but cannot sign
        verdict = ri.verify(forged, self.CONTENT, trusted_public_key=key["publicKey"])
        self.assertEqual((verdict["valid"], verdict["signature"]), (False, "invalid"))
        swapped = deepcopy(manifest)
        swapped["signature"]["publicKey"] = other["publicKey"]
        swapped["manifestSha256"] = ri.manifest_hash(swapped)
        self.assertEqual(ri.verify(swapped, self.CONTENT)["signature"], "invalid")

    def test_keys_are_validated_and_the_private_key_is_never_shown(self):
        key = ri.generate_key("admin")
        state = ri.public_state(key)
        self.assertTrue(state["configured"])
        self.assertNotIn("PRIVATE", json.dumps(state))
        self.assertNotIn("pem", state)
        self.assertFalse(ri.public_state(None)["configured"])
        for bad in ("", "not a key", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", None, 5):
            with self.assertRaises(ValueError):
                ri.import_key(bad, "admin")
        imported = ri.import_key(key["pem"], "admin")
        self.assertEqual((imported["fingerprint"], imported["origin"]), (key["fingerprint"], "imported"))
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        rsa_pem = rsa.generate_private_key(65537, 2048).private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        with self.assertRaises(ValueError):
            ri.import_key(rsa_pem, "admin")

    def test_a_package_carries_file_manifest_and_instructions_and_is_checked_on_reading(self):
        manifest = self.manifest()
        package = ri.build_package(manifest, self.CONTENT)
        read_manifest, content = ri.read_package(package)
        self.assertEqual(content, self.CONTENT)
        self.assertTrue(ri.verify(read_manifest, content)["valid"])
        import io
        import zipfile
        with zipfile.ZipFile(io.BytesIO(package)) as archive:
            self.assertEqual(sorted(archive.namelist()), ["README.txt", "manifest.json", "r.html"])
            self.assertIn("imzolanmagan", archive.read("README.txt").decode())
        for bad in (b"not a zip", b""):
            with self.assertRaises(ValueError):
                ri.read_package(bad)
        evil = io.BytesIO()
        with zipfile.ZipFile(evil, "w") as archive:
            archive.writestr("manifest.json", json.dumps(manifest))
            archive.writestr("../r.html", b"x")
        with self.assertRaises(ValueError):
            ri.read_package(evil.getvalue())


class SigningApiTests(ReportCase):
    def test_signing_is_admin_only_optional_and_the_private_key_never_leaves(self):
        self.assertFalse(self.get("/api/report-signing").json()["configured"])
        ident = self.stored_audit()
        unsigned = self.generate(ident)
        self.assertEqual(self.get(f"/api/report-copies/{unsigned['id']}").json()["manifest"]["signature"]["state"], "not_signed")
        self.assertIn("IMZOLANMAGAN", self.download(unsigned["id"]).text)
        self.assertEqual(self.download(unsigned["id"]).headers["X-Report-Signed"], "no")
        self.login_as("auditor1", "auditor")
        self.assertEqual(self.post("/api/report-signing", {"action": "generate"}).status_code, 403)
        self.login_admin()
        self.assertEqual(self.post("/api/report-signing", {}).status_code, 400)
        made = self.post("/api/report-signing", {"action": "generate"})
        self.assertEqual(made.status_code, 200, made.text)
        self.assertNotIn("PRIVATE", made.text + self.get("/api/report-signing").text)
        self.assertEqual(self.post("/api/report-signing", {"action": "generate"}).status_code, 409)
        signed = self.generate(ident)
        response = self.download(signed["id"])
        self.assertEqual(response.headers["X-Report-Signed"], "yes")
        self.assertNotIn("IMZOLANMAGAN", response.text)
        verdict = self.get(f"/api/report-copies/{signed['id']}/verify").json()
        self.assertEqual((verdict["valid"], verdict["signature"], verdict["trusted"]), (True, "valid", True))
        self.assertTrue(any(event == "report.signing.configured" for event in self.actions()))
        self.assertNotIn("PRIVATE", json.dumps(self.store.list_events(500)))
        old = self.get(f"/api/report-copies/{unsigned['id']}").json()
        self.assertEqual(old["manifest"]["signature"]["state"], "not_signed", "an earlier copy is not re-signed")
        self.assertEqual(self.delete("/api/report-signing").status_code, 200)
        self.assertFalse(self.get("/api/report-signing").json()["configured"])
        self.assertEqual(self.get(f"/api/report-copies/{signed['id']}/verify").json()["trusted"], False)

    def test_a_file_from_outside_is_verified_with_its_manifest_and_a_changed_one_is_caught(self):
        ident = self.stored_audit()
        copy = self.generate(ident, fmt="json")
        blob = self.download(copy["id"]).content
        manifest = self.get(f"/api/report-copies/{copy['id']}/manifest").json()
        good = self.post("/api/reports/verify", {"manifest": manifest, "contentBase64": base64.b64encode(blob).decode()})
        self.assertTrue(good.json()["valid"], good.text)
        bad = self.post("/api/reports/verify", {"manifest": manifest, "contentBase64": base64.b64encode(blob + b"\n").decode()})
        self.assertFalse(bad.json()["valid"])
        package = self.get(f"/api/report-copies/{copy['id']}/package")
        self.assertEqual(package.status_code, 200)
        self.assertTrue(self.post("/api/reports/verify", {"packageBase64": base64.b64encode(package.content).decode()}).json()["valid"])
        self.assertEqual(self.post("/api/reports/verify", {"packageBase64": "###"}).status_code, 400)


class ApprovalAndExportHistoryTests(ReportCase):
    def test_approval_names_who_when_and_which_version_and_is_bound_to_the_hash(self):
        ident = self.stored_audit()
        v1, v2 = self.generate(ident), self.generate(ident)
        approved = self.post(f"/api/report-copies/{v1['id']}/approve", {"comment": "Rahbariyat bilan kelishildi"})
        self.assertEqual(approved.status_code, 200, approved.text)
        record = approved.json()
        self.assertEqual((record["by"], record["version"], record["sha256"], record["copyId"], record["comment"]), ("admin", 1, v1["file"]["sha256"], v1["id"], "Rahbariyat bilan kelishildi"))
        self.assertRegex(record["at"], r"^\d{4}-")
        listed = {item["id"]: item for item in self.get(f"/api/audits/{ident}/report-copies").json()["items"]}
        self.assertTrue(listed[v1["id"]]["approved"])
        self.assertFalse(listed[v2["id"]]["approved"], "approving one version does not approve another")
        self.assertEqual(self.post(f"/api/report-copies/{v1['id']}/approve", {}).status_code, 409)
        self.assertEqual(self.post("/api/report-copies/rep-none/approve", {}).status_code, 404)
        self.assertEqual(self.post(f"/api/report-copies/{v1['id']}/approve", {"x": 1}).status_code, 400)
        history = self.get(f"/api/audits/{ident}/report-history").json()
        self.assertEqual([(item["kind"], item["version"], item["by"]) for item in history["approvals"]], [("approval", 1, "admin")])
        self.assertIn("report.approved", self.actions())

    def test_revoking_needs_a_reason_keeps_the_history_and_allows_a_new_approval(self):
        ident = self.stored_audit()
        copy = self.generate(ident)
        self.assertEqual(self.post(f"/api/report-copies/{copy['id']}/approval/revoke", {"reason": "Sabab bor"}).status_code, 409, "nothing to revoke yet")
        self.post(f"/api/report-copies/{copy['id']}/approve", {})
        self.assertEqual(self.post(f"/api/report-copies/{copy['id']}/approval/revoke", {}).status_code, 400)
        self.assertEqual(self.post(f"/api/report-copies/{copy['id']}/approval/revoke", {"reason": "x"}).status_code, 400)
        revoked = self.post(f"/api/report-copies/{copy['id']}/approval/revoke", {"reason": "Ma’lumot yangilandi"})
        self.assertEqual(revoked.status_code, 200, revoked.text)
        self.assertFalse(self.get(f"/api/report-copies/{copy['id']}").json()["approved"])
        self.assertEqual(self.post(f"/api/report-copies/{copy['id']}/approve", {}).status_code, 200)
        kinds = [item["kind"] for item in self.get(f"/api/audits/{ident}/report-history").json()["approvals"]]
        self.assertEqual(sorted(kinds), ["approval", "approval", "revocation"], "nothing is erased")
        self.assertIn("report.approval.revoked", self.actions())

    def test_every_export_is_logged_with_format_person_time_hash_and_approval_state(self):
        ident = self.stored_audit()
        copy = self.generate(ident, fmt="csv")
        self.assertEqual(self.get(f"/api/audits/{ident}/report-history").json()["exports"], [])
        self.download(copy["id"])
        self.post(f"/api/report-copies/{copy['id']}/approve", {})
        self.download(copy["id"])
        self.get(f"/api/report-copies/{copy['id']}/package")
        exports = self.get(f"/api/audits/{ident}/report-history").json()["exports"]
        self.assertEqual([(item["channel"], item["approvedAtExport"]) for item in exports], [("package", True), ("download", True), ("download", False)])
        for item in exports:
            self.assertEqual((item["format"], item["by"], item["sha256"], item["version"], item["type"]), ("csv", "admin", copy["file"]["sha256"], 1, "technical"))
            self.assertRegex(item["at"], r"^\d{4}-")
        events = [event for event in self.store.list_events(1000) if event["action"] == "report.exported"]
        self.assertEqual(len(events), 3)
        self.assertEqual({event["details"]["sha256"] for event in events}, {copy["file"]["sha256"]})
        self.assertEqual({event["details"]["format"] for event in events}, {"csv"})
        self.assertEqual({event["seq"] for event in events}, {item["eventSeq"] for item in exports}, "each history entry points at its entry in the hash chain")
        self.assertTrue(self.store.verify_log()["valid"])
        self.assertTrue(all(event["actor"] == "admin" for event in events))

    def test_the_log_stays_valid_and_holds_no_secret_after_all_of_it(self):
        ident = self.stored_audit()
        self.post("/api/report-signing", {"action": "generate"})
        copy = self.generate(ident)
        self.post(f"/api/report-copies/{copy['id']}/approve", {})
        self.download(copy["id"])
        self.assertTrue(self.store.verify_log()["valid"])
        text = json.dumps(self.store.list_events(1000), ensure_ascii=False)
        for forbidden in ("PRIVATE KEY", "BEGIN", '"pem"'):
            self.assertNotIn(forbidden, text)


class AutomaticReportTests(ReportCase):
    def test_a_finished_audit_gets_its_default_report_set_without_anyone_asking(self):
        ident = self.loopback_audit()
        job = self.get(f"/api/audits/{ident}/report-job").json()
        self.assertEqual(job["state"], "ok", job)
        self.assertEqual(sorted((item["type"], item["format"]) for item in job["items"]), [("management", "pdf"), ("technical", "pdf")])
        copies = self.get(f"/api/audits/{ident}/report-copies").json()
        self.assertEqual({(item["type"], item["format"], item["trigger"], item["generatedBy"]) for item in copies["items"]},
                         {("management", "pdf", "auto", "admin"), ("technical", "pdf", "auto", "admin")})
        for item in copies["items"]:
            blob = self.download(item["id"]).content
            self.assertTrue(blob.startswith(b"%PDF"))
            self.assertEqual(ri.sha256_hex(blob), item["file"]["sha256"])
        self.assertIn("report.auto.completed", self.actions())
        self.assertEqual(copies["job"]["state"], "ok")

    def test_reports_are_made_after_the_audit_is_closed_and_never_hold_it_back(self):
        gate, entered = threading.Event(), threading.Event()
        original = ReportService.generate_set

        def slow(this, *args, **kwargs):
            entered.set()
            gate.wait(30)
            return original(this, *args, **kwargs)

        with patch.object(ReportService, "generate_set", slow):
            ident = self.loopback_audit(wait_reports=False)
            self.assertTrue(entered.wait(10))
            self.assertTrue(self.get(f"/api/audits/{ident}").json()["complete"], "the audit is complete while its reports are still being made")
            running = self.get(f"/api/audits/{ident}/report-job").json()
            self.assertEqual((running["state"], running["stateLabel"]), ("running", "Bajarilmoqda"))
            again = self.post(f"/api/audits/{ident}/report-set", {})
            self.assertEqual(again.status_code, 409, "no second set is made while the first one is in progress")
            gate.set()
            self.assertTrue(self.app.state.arkon.reports.wait(60))
        self.assertEqual(self.get(f"/api/audits/{ident}/report-job").json()["state"], "ok")

    def test_the_template_chooses_the_set_and_can_switch_it_off(self):
        self.assertEqual(self.put("/api/report-template", {"defaultFormats": ["html", "json"], "autoReport": {"enabled": True, "types": ["compliance"], "formats": []}}).status_code, 200)
        ident = self.loopback_audit()
        job = self.get(f"/api/audits/{ident}/report-job").json()
        self.assertEqual(sorted((item["type"], item["format"]) for item in job["items"]), [("compliance", "html"), ("compliance", "json")])
        self.assertEqual(self.put("/api/report-template", {"autoReport": {"enabled": False}}).status_code, 200)
        second = self.loopback_audit()
        disabled = self.get(f"/api/audits/{second}/report-job").json()
        self.assertEqual(disabled["state"], "disabled")
        self.assertEqual(self.get(f"/api/audits/{second}/report-copies").json()["items"], [])
        made = self.post(f"/api/audits/{second}/report-set", {})
        self.assertEqual(made.status_code, 200, made.text)
        self.assertEqual(made.json()["state"], "disabled", "the switch applies to a manual request of the set too")

    def test_a_failure_is_shown_and_logged_and_never_stops_the_audit(self):
        with patch.object(ReportService, "generate", side_effect=ValueError("Sinov: hisobot yaratib bo‘lmadi")):
            ident = self.loopback_audit()
        run = self.get(f"/api/audits/{ident}").json()
        self.assertTrue(run["complete"])
        self.assertEqual(run["resultStatus"], "complete")
        job = self.get(f"/api/audits/{ident}/report-job").json()
        self.assertEqual(job["state"], "failed")
        self.assertTrue(all(item["state"] == "failed" and "Sinov: hisobot yaratib bo‘lmadi" in item["error"] for item in job["items"]), job)
        self.assertEqual(job["stateLabel"], "Bajarilmadi")
        failure = next(event for event in self.store.list_events(1000) if event["action"] == "report.auto.failed")
        self.assertEqual(failure["reference"], ident)
        self.assertIn("Sinov", failure["details"]["firstError"])
        self.assertEqual(self.get(f"/api/audits/{ident}/report-copies").json()["items"], [])
        retry = self.post(f"/api/audits/{ident}/report-set", {})
        self.assertEqual(retry.json()["state"], "ok", "the operator can generate the set again once the cause is gone")
        self.assertEqual(len(self.get(f"/api/audits/{ident}/report-copies").json()["items"]), 2)

    def test_a_crash_inside_the_generator_is_also_recorded_not_raised(self):
        with patch.object(ReportService, "default_set", side_effect=OSError("disk")):
            ident = self.loopback_audit()
        job = self.get(f"/api/audits/{ident}/report-job").json()
        self.assertEqual(job["state"], "failed")
        self.assertIn("OSError", job["note"])
        self.assertTrue(self.get(f"/api/audits/{ident}").json()["complete"])

    def test_the_set_is_made_once_per_audit_and_the_comparison_is_skipped_when_nothing_is_comparable(self):
        self.assertEqual(self.put("/api/report-template", {"autoReport": {"enabled": True, "types": ["comparison", "management"], "formats": ["json"]}}).status_code, 200)
        ident = self.loopback_audit()
        job = self.get(f"/api/audits/{ident}/report-job").json()
        states = {item["type"]: item for item in job["items"]}
        self.assertEqual(states["comparison"]["state"], "skipped")
        self.assertIn("oldingi audit", states["comparison"]["error"])
        self.assertEqual(states["management"]["state"], "ok")
        self.assertEqual(job["state"], "ok")
        self.assertEqual(len(self.get(f"/api/audits/{ident}/report-copies").json()["items"]), 1)
        self.get(f"/api/audits/{ident}")  # reading again never generates more
        self.assertEqual(len(self.get(f"/api/audits/{ident}/report-copies").json()["items"]), 1)

    def test_a_set_where_everything_was_skipped_or_nothing_was_asked_is_skipped_not_failed(self):
        self.assertEqual(self.put("/api/report-template", {"autoReport": {"enabled": True, "types": ["comparison"], "formats": ["json"]}}).status_code, 200)
        ident = self.loopback_audit()
        job = self.get(f"/api/audits/{ident}/report-job").json()
        self.assertEqual([item["state"] for item in job["items"]], ["skipped"])
        self.assertEqual((job["state"], job["stateLabel"]), ("skipped", "O‘tkazib yuborildi"))
        self.assertIn("xato yuz bermadi", job["note"])
        self.assertEqual(self.get(f"/api/audits/{ident}/report-copies").json()["items"], [])
        actions = [event["action"] for event in self.store.list_events(1000) if event["reference"] == ident]
        self.assertIn("report.auto.completed", actions)
        self.assertNotIn("report.auto.failed", actions)
        empty = self.app.state.arkon.reports
        with patch.object(ReportService, "default_set", return_value={"enabled": True, "types": [], "formats": ["json"]}):
            made = empty.generate_set(ident, actor="admin", trigger="manual")
        self.assertEqual((made["state"], made["items"]), ("skipped", []))
        self.assertIn("hech narsa tayyorlanmadi", made["note"])

    def test_a_set_with_a_real_failure_is_still_failed_even_when_the_rest_was_skipped(self):
        self.assertEqual(self.put("/api/report-template", {"autoReport": {"enabled": True, "types": ["comparison", "management"], "formats": ["json"]}}).status_code, 200)
        with patch.object(ReportService, "generate", side_effect=[SkipReport("Taqqoslash uchun audit yo‘q"), ValueError("Sinov: xato")]):
            ident = self.loopback_audit()
        job = self.get(f"/api/audits/{ident}/report-job").json()
        self.assertEqual(sorted(item["state"] for item in job["items"]), ["failed", "skipped"])
        self.assertEqual(job["state"], "failed")

    def checkpoint_of(self, ident, status):
        """What the audit engine hands to the application at a checkpoint: the saved audit, with the given result status."""
        value = vulnerable(ident, "2026-05-01")
        value.update(resultStatus=status, complete=status == "complete")
        self.app.state.arkon.checkpoint(value)
        return value

    def test_a_stopped_or_failed_audit_gets_its_report_set_too_and_a_running_one_does_not(self):
        self.checkpoint_of("aud-run", "running")
        self.assertEqual(self.get("/api/audits/aud-run/report-job").json()["state"], "none", "an audit that is still going has no report yet")
        self.assertEqual(self.get("/api/audits/aud-run/report-copies").json()["items"], [])
        for ident, status in (("aud-stop", "stopped"), ("aud-fail", "failed"), ("aud-cut", "interrupted")):
            self.checkpoint_of(ident, status)
            self.assertTrue(self.app.state.arkon.reports.wait(60))
            job = self.get(f"/api/audits/{ident}/report-job").json()
            self.assertEqual(job["state"], "ok", (status, job))
            copies = self.get(f"/api/audits/{ident}/report-copies").json()["items"]
            self.assertEqual({(item["trigger"], item["type"]) for item in copies}, {("auto", "management"), ("auto", "technical")}, status)
        self.assertFalse(self.app.state.arkon.reports.schedule_auto("aud-stop", actor="admin"), "the set of an audit is made once")
        self.assertTrue(self.app.state.arkon.reports.wait(60))
        self.assertEqual(len(self.get("/api/audits/aud-stop/report-copies").json()["items"]), 2)


if __name__ == "__main__":
    unittest.main()
