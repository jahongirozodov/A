"""Behavioral regressions for persistence, evidence imports and signed packages."""
from __future__ import annotations

import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from arkon import __version__
from arkon.storage import Store, canonical
from arkon.imports import parse_import
from arkon.knowledge import KnowledgeStore, verify_license
from arkon.reports import render_report, REPORT_TYPES


PASSWORD = "Testing-only-long-password-27"


def snapshot(ident="audit-1", ip="192.0.2.4", final=True, **kwargs):
    value = {"schemaVersion": "2.0", "auditId": ident, "source": "network", "demo": False,
             "scope": "192.0.2.0/24", "startedAt": "2026-01-01T00:00:00Z", "finishedAt": "2026-01-01T00:00:01Z" if final else None,
             "resultStatus": "complete" if final else "running", "complete": final, "partial": False,
             "devices": [{"id": "host-1", "ip": ip, "name": "=HYPERLINK(\"https://example.invalid\",\"x\")", "type": "Server",
                          "status": "limited", "source": "network", "services": [{"port": 443, "protocol": "tcp", "name": "https"}],
                          "checks": [{"id": "tls", "title": "TLS", "outcome": "not_checked", "reason": "Huquq yetarli emas"}], "findings": []}],
             "findings": [{"id": "finding-1", "ip": ip, "title": "<script>alert(1)</script>", "severity": "medium", "outcome": "finding",
                           "evidence": "Dalil: O‘zbekiston • serial 123", "recommendation": "Sertifikatni tekshiring"}],
             "coverage": {"planned": 1, "discovered": 1, "checked": 0, "limited": 1, "unreachable": 0, "pending": 0}}
    value.update(kwargs)
    return value


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.store = Store(self.directory.name)

    def tearDown(self):
        self.store.close()
        self.directory.cleanup()

    def test_legacy_schema_is_versioned_without_rewriting_encrypted_data(self):
        self.store.setup("admin", PASSWORD)
        self.store.save_settings({"organization": "Old Windows profile"})
        self.store._db.execute("PRAGMA user_version=0")
        self.store._db.commit()
        records = self.store._db.execute("SELECT * FROM records ORDER BY collection,id").fetchall()
        events = self.store._db.execute("SELECT * FROM events ORDER BY seq").fetchall()
        self.store.close()

        self.store = Store(self.directory.name)

        self.assertEqual(self.store._db.execute("PRAGMA user_version").fetchone()[0], 1)
        self.assertEqual(self.store._db.execute("SELECT * FROM records ORDER BY collection,id").fetchall(), records)
        self.assertEqual(self.store._db.execute("SELECT * FROM events ORDER BY seq").fetchall(), events)
        self.assertTrue(self.store.verify_log()["valid"])
        self.assertEqual(self.store.get_settings()["organization"], "Old Windows profile")

    def test_newer_schema_is_refused_without_changing_the_database(self):
        with tempfile.TemporaryDirectory() as directory:
            initial = Store(directory)
            try:
                initial.save_settings({"organization": "New application profile"})
                initial._db.execute("PRAGMA user_version=2")
                initial._db.commit()
            finally:
                initial.close()
            database = Path(directory) / "arkon.sqlite3"
            before = database.read_bytes()

            with self.assertRaisesRegex(RuntimeError, "2.*1"):
                with_store = Store(directory)
                with_store.close()

            self.assertEqual(database.read_bytes(), before)

    def test_argon2_roles_and_no_default_login(self):
        self.assertFalse(self.store.has_users())
        self.assertIsNone(self.store.authenticate("admin", "admin"))
        self.assertEqual(self.store.setup("admin", PASSWORD)["role"], "admin")
        self.assertIsNone(self.store.authenticate("admin", "wrong"))
        self.assertEqual(self.store.authenticate("ADMIN", PASSWORD)["username"], "admin")
        with self.assertRaises(ValueError):
            self.store.setup("second", PASSWORD)
        with self.assertRaises(ValueError):
            self.store.create_user("viewer", "short", "viewer")
        with self.assertRaises(ValueError):
            self.store.create_user("guest", PASSWORD, "superuser")
        self.store.create_user("viewer", PASSWORD, "viewer")
        self.assertEqual(self.store.authenticate("viewer", PASSWORD)["role"], "viewer")
        private = self.store._get("users", "admin")
        self.assertTrue(private["passwordHash"].startswith("$argon2id$"))
        self.assertNotIn("passwordHash", self.store.list_users()[0])

    def test_persistence_and_immutable_final_evidence(self):
        self.store.setup("admin", PASSWORD)
        self.store.save_settings({"organization": "Test O‘zbekiston"})
        current = snapshot(final=False)
        self.store.save_run(current)
        final = snapshot()
        self.store.save_run(final)
        self.store.save_run(final)  # Idempotent persistence callback is allowed.
        with self.assertRaises(ValueError):
            self.store.save_run({**final, "scope": "203.0.113.0/24"})
        self.store.close()
        self.store = Store(self.directory.name)
        self.assertEqual(self.store.get_settings()["organization"], "Test O‘zbekiston")
        self.assertEqual(self.store.get_run("audit-1")["findings"][0]["evidence"], final["findings"][0]["evidence"])
        self.assertTrue(self.store.get_run("audit-1")["snapshotIntegrity"]["encryptedRecordAuthenticated"])
        self.assertEqual(self.store.authenticate("admin", PASSWORD)["role"], "admin")

    def test_vault_scope_separation_redaction_and_ciphertext(self):
        value = self.store.vault_put({"kind": "ssh", "scope": "192.0.2.0/24", "username": "auditor", "password": "NEVER-PLAINTEXT-SECRET", "privateKeyPassphrase": "SECRET-PHRASE"})
        self.assertTrue(value["hasPassword"])
        self.assertNotIn("password", value)
        self.assertNotIn("privateKeyPassphrase", value)
        self.assertEqual(self.store.vault_get(value["id"])["password"], "NEVER-PLAINTEXT-SECRET")
        self.store._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.assertNotIn(b"NEVER-PLAINTEXT-SECRET", (Path(self.directory.name) / "arkon.sqlite3").read_bytes())
        self.assertNotIn(b"SECRET-PHRASE", (Path(self.directory.name) / "arkon.sqlite3").read_bytes())
        with self.assertRaises(ValueError):
            self.store.vault_put({"kind": "windows", "scope": "192.0.2.0/24", "domainAdmin": True})
        with self.assertRaises(ValueError):
            self.store.vault_put({"kind": "ssh", "scope": "example.invalid"})
        with self.assertRaises(ValueError):
            self.store.vault_put({"kind": "snmp", "scope": "192.0.2.0/24", "community": "public"})
        accepted = self.store.vault_put({"kind": "ad", "scopes": ["192.0.2.5"], "domainAdmin": True})
        self.assertEqual(accepted["scope"], "192.0.2.5")
        camera = self.store.vault_put({"kind": "onvif", "scope": "192.0.2.8", "username": "reader", "password": "CAMERA-SECRET", "expectedHostname": "camera.example.invalid"})
        self.assertEqual(camera["port"], 443)
        self.assertNotIn("password", camera)
        self.assertTrue(self.store.vault_delete(value["id"]))
        self.assertIsNone(self.store.vault_get(value["id"]))
        if os.name != "nt":
            self.assertEqual((Path(self.directory.name) / "master.key").stat().st_mode & 0o777, 0o600)

    def test_record_ciphertext_tamper_fails_closed(self):
        self.store.save_settings({"organization": "Secret organization"})
        row = self.store._db.execute("SELECT payload FROM records WHERE collection='settings'").fetchone()[0]
        damaged = row[:-1] + bytes([row[-1] ^ 1])
        self.store._db.execute("UPDATE records SET payload=? WHERE collection='settings'", (damaged,))
        self.store._db.commit()
        with self.assertRaises(RuntimeError):
            self.store.get_settings()

    def test_workflow_does_not_rewrite_evidence(self):
        self.store.save_run(snapshot())
        digest = self.store.get_run("audit-1")["snapshotIntegrity"]["sha256"]
        with self.assertRaises(ValueError):
            self.store.update_finding("audit-1", "finding-1", {"status": "resolved"}, "admin")
        with self.assertRaises(ValueError):
            self.store.update_finding("audit-1", "finding-1", {"status": "resolved", "evidence": "   "}, "admin")
        with self.assertRaises(ValueError):
            self.store.update_finding("audit-1", "finding-1", {"status": "risk_accepted", "note": "approved"}, "admin")
        updated = self.store.update_finding("audit-1", "finding-1", {"status": "resolved", "owner": "Admin", "evidence": "Retest audit-2 tls-1 passed"}, "admin")
        self.assertEqual(updated["status"], "resolved")
        self.assertEqual(updated["history"][0]["actor"], "admin")
        run = self.store.get_run("audit-1")
        self.assertEqual(run["snapshotIntegrity"]["sha256"], digest)
        self.assertEqual(run["findings"][0]["outcome"], "finding")
        self.assertEqual(run["findingWorkflow"]["finding-1"]["status"], "resolved")

    def test_inventory_missing_requires_completed_in_scope_run(self):
        self.store.save_run(snapshot())
        self.store.save_run(snapshot("audit-2", ip="203.0.113.5", scope="203.0.113.0/24", finishedAt="2026-01-02T00:00:00Z"))
        self.assertEqual(self.store.get_inventory()[0]["lifecycle"], "new")
        self.store.save_run(snapshot("audit-3", devices=[], findings=[], partial=True, finishedAt="2026-01-03T00:00:00Z"))
        self.assertEqual(self.store.get_inventory()[0]["lifecycle"], "new")
        self.store.save_run(snapshot("audit-4", devices=[], findings=[], finishedAt="2026-01-04T00:00:00Z"))
        self.assertEqual(self.store.get_inventory()[0]["lifecycle"], "missing")
        self.store.save_run(snapshot("audit-5", finishedAt="2026-01-05T00:00:00Z"))
        self.assertEqual(self.store.get_inventory()[0]["lifecycle"], "reappeared")

    def test_inventory_excluded_address_is_never_marked_missing(self):
        self.store.save_run(snapshot())
        self.store.save_run(snapshot("excluded-later", devices=[], findings=[], finishedAt="2026-02-01T00:00:00Z",
                                     configuration={"exclusions": ["192.0.2.4"]}))
        self.assertEqual(self.store.get_inventory()[0]["lifecycle"], "new")

    def test_audit_chain_detects_tamper_and_redacts(self):
        self.store.log_event("tester", "example", details={"password": "SECRET", "nested": {"authKey": "SECRET2"}})
        self.assertTrue(self.store.verify_log()["valid"])
        self.assertEqual(self.store.list_events()[0]["details"]["password"], "[redacted]")
        self.store._db.execute("UPDATE events SET digest=? WHERE seq=1", ("1" * 64,))
        self.store._db.commit()
        self.assertFalse(self.store.verify_log()["valid"])

    def test_portable_backup_wrong_password_tamper_and_restore(self):
        self.store.setup("admin", PASSWORD)
        self.store.save_settings({"organization": "Portable test"})
        self.store.save_run(snapshot())
        blob = self.store.backup(PASSWORD)
        self.assertNotIn(b"Portable test", blob)
        with tempfile.TemporaryDirectory() as other:
            destination = Store(other)
            try:
                with self.assertRaises(ValueError):
                    destination.restore("Wrong-long-password-18", blob)
                damaged = blob[:-1] + bytes([blob[-1] ^ 1])
                with self.assertRaises(ValueError):
                    destination.restore(PASSWORD, damaged)
                self.assertFalse(destination.has_users())
                result = destination.restore(PASSWORD, blob)
                self.assertTrue(result["sessionsMustBeRevoked"])
                self.assertEqual(destination.get_settings()["organization"], "Portable test")
                self.assertEqual(destination.authenticate("admin", PASSWORD)["role"], "admin")
                self.assertTrue(destination.verify_log()["valid"])
                self.assertEqual(destination.get_run("audit-1")["source"], "network")
            finally:
                destination.close()

    def test_account_lifecycle_protects_last_admin_and_changes_password(self):
        self.store.setup("admin", PASSWORD)
        with self.assertRaises(ValueError):
            self.store.update_user("admin", {"disabled": True}, "admin")
        with self.assertRaises(ValueError):
            self.store.update_user("admin", {"role": "viewer"}, "admin")
        self.store.create_user("second", PASSWORD, "admin")
        self.store.update_user("admin", {"disabled": True}, "second")
        self.assertIsNone(self.store.authenticate("admin", PASSWORD))
        with self.assertRaises(ValueError):
            self.store.change_password("second", "wrong", PASSWORD + "-new")
        self.store.change_password("second", PASSWORD, PASSWORD + "-new")
        self.assertIsNone(self.store.authenticate("second", PASSWORD))
        self.assertEqual(self.store.authenticate("second", PASSWORD + "-new")["role"], "admin")
        with self.assertRaises(ValueError):
            self.store.update_user("second", {"password": "never-reset"}, "second")

    def test_explicit_retention_keeps_live_runs_and_removes_workflows(self):
        old = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
        self.store.save_run(snapshot("expired", finishedAt=old))
        self.store.update_finding("expired", "finding-1", {"status": "reviewed"}, "admin")
        self.store.save_run(snapshot("still-running", final=False, startedAt=old))
        self.store.save_run(snapshot("recent", finishedAt=datetime.now(timezone.utc).isoformat()))
        result = self.store.prune_runs(365, actor="admin")
        self.assertEqual(result["deletedIds"], ["expired"])
        self.assertEqual(result["retainedRunning"], 1)
        self.assertIsNone(self.store.get_run("expired"))
        self.assertIsNotNone(self.store.get_run("recent"))
        self.assertIsNotNone(self.store.get_run("still-running"))
        self.assertEqual(self.store._all("workflow"), [])
        self.assertTrue(self.store.verify_log()["valid"])


class ImportTests(unittest.TestCase):
    def test_nmap_observation_is_not_pass(self):
        blob = b'''<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.4" addrtype="ipv4"/><hostnames><hostname name="server"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.2.3"/></port><port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>'''
        run = parse_import("sample.xml", blob)
        self.assertEqual(run["source"], "import")
        self.assertFalse(run["networkRequests"])
        self.assertEqual(run["coverage"]["checked"], 0)
        self.assertFalse(run["coverageComplete"])
        self.assertEqual(run["devices"][0]["services"][0]["port"], 443)
        self.assertEqual(len(run["devices"][0]["services"]), 1)
        self.assertEqual(run["findings"], [])

    def test_xml_dtd_entity_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_import("attack.xml", b'<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun>&xxe;</nmaprun>')
        with self.assertRaises(ValueError):
            parse_import("attack.xml", '<!DOCTYPE nmaprun><nmaprun/>'.encode("utf-16"))

    def test_csv_dedup_invalid_and_scope(self):
        blob = b"ip,hostname,ports\n192.0.2.4,server,443\n192.0.2.4,duplicate,22\nbad-ip,error,80\n203.0.113.4,outside,80\n"
        run = parse_import("inventory.csv", blob, "192.0.2.0/24")
        self.assertEqual(run["importSummary"]["invalid"], 1)
        self.assertEqual(run["importSummary"]["duplicates"], 1)
        self.assertEqual(run["importSummary"]["outOfScope"], 1)
        self.assertEqual({s["port"] for s in run["devices"][0]["services"]}, {22, 443})
        with self.assertRaises(ValueError):
            parse_import("inventory.csv", blob, "unresolved.example.invalid")

    def test_json_never_inherits_claimed_live_authority(self):
        run = parse_import("export.json", canonical(snapshot()))
        self.assertEqual(run["source"], "import")
        self.assertEqual(run["findings"][0]["outcome"], "suspected")
        self.assertFalse(run["findings"][0]["verified"])
        self.assertFalse(run["devices"][0]["provenance"]["verifiedByScanner"])

    def test_xlsx_real_round_trip(self):
        from openpyxl import Workbook
        book = Workbook()
        sheet = book.active
        sheet.append(["IP", "hostname", "ports"])
        sheet.append(["192.0.2.4", "Server", "443|22"])
        output = io.BytesIO()
        book.save(output)
        run = parse_import("inventory.xlsx", output.getvalue())
        self.assertEqual(run["devices"][0]["ip"], "192.0.2.4")
        self.assertEqual(len(run["devices"][0]["services"]), 2)


class ReportTests(unittest.TestCase):
    def test_all_formats_real_content_and_safe_export(self):
        from openpyxl import load_workbook
        run = snapshot()
        signatures = {"json": b"{", "html": b"<!doctype", "csv": b"\xef\xbb\xbf", "xlsx": b"PK", "docx": b"PK", "pdf": b"%PDF-", "svg": b"<svg", "png": b"\x89PNG"}
        for fmt, magic in signatures.items():
            with self.subTest(fmt=fmt):
                blob, mime, filename = render_report(run, fmt, {"organization": "Test O‘zbekiston"})
                self.assertTrue(blob.startswith(magic))
                self.assertTrue(filename.endswith("." + fmt))
                self.assertTrue(mime)
                if fmt in {"html", "svg"}:
                    self.assertNotIn(b"<script>alert(1)</script>", blob)
                if fmt == "html":
                    self.assertIn(b"&lt;script&gt;", blob)
                    self.assertIn(hashlib.sha256(canonical(run)).hexdigest().encode(), blob)
                if fmt == "csv":
                    self.assertIn(b"'=HYPERLINK", blob)
                if fmt == "xlsx":
                    book = load_workbook(io.BytesIO(blob), data_only=False)
                    cells = [cell for sheet in book for row in sheet for cell in row]
                    self.assertFalse(any(cell.data_type == "f" for cell in cells))
                    self.assertTrue(any(str(cell.value).startswith("'=HYPERLINK") for cell in cells))

    def test_all_report_types_have_distinct_sections(self):
        for kind in REPORT_TYPES:
            blob, _, _ = render_report(snapshot(), "json", {"reportType": kind, "comparison": snapshot("baseline", findings=[])})
            report = json.loads(blob)
            self.assertEqual(report["reportType"], kind)
            self.assertEqual(report["snapshot"]["coverage"]["checked"], 0)
        compared = json.loads(render_report(snapshot(), "json", {"reportType": "comparison", "comparison": snapshot("old", findings=[])})[0])
        self.assertEqual(compared["comparison"][0]["change"], "new")
        compliance = render_report(snapshot(), "html", {"reportType": "compliance"})[0]
        self.assertIn(b"not_checked", compliance)

    def test_comparison_report_distinguishes_devices_sharing_an_ip(self):
        address = "192.0.2.4"

        def device(identifier, mac):
            return {"id": identifier, "ip": address, "mac": mac, "findings": [
                {"id": f"finding-{identifier}", "title": "Qayd etilgan holat", "severity": "medium", "port": 443},
            ]}

        baseline = snapshot("before", findings=[], devices=[
            device("first", "02-00-00-00-00-01"), device("former", "02:00:00:00:00:02"),
        ])
        current = snapshot("after", findings=[], devices=[
            device("same-first", "02:00:00:00:00:01"), device("replacement", "02:00:00:00:00:03"),
        ])
        settings = {"reportType": "comparison", "comparison": baseline}
        rows = json.loads(render_report(current, "json", settings)[0])["comparison"]
        self.assertEqual([row["change"] for row in rows], ["persisting", "not_observed", "new"])
        self.assertEqual([row["mac"] for row in rows], [f"02:00:00:00:00:0{n}" for n in (1, 2, 3)])
        self.assertTrue(all(row["ip"] == address for row in rows))
        self.assertIn(b"02:00:00:00:00:03", render_report(current, "html", settings)[0])

    def test_comparison_report_keeps_legacy_ip_only_matching(self):
        settings = {"reportType": "comparison", "comparison": snapshot("before")}
        rows = json.loads(render_report(snapshot("after"), "json", settings)[0])["comparison"]
        self.assertEqual([row["change"] for row in rows], ["persisting"])

    def test_report_hashes_distinguish_immutable_evidence_from_workflow(self):
        run = snapshot()
        original_digest = hashlib.sha256(canonical(run)).hexdigest()
        run["snapshotIntegrity"] = {"sha256": original_digest, "encryptedRecordAuthenticated": True}
        run["findingWorkflow"] = {"finding-1": {"status": "reviewed", "owner": "Admin"}}
        run["findings"][0]["workflow"] = run["findingWorkflow"]["finding-1"]
        report = json.loads(render_report(run, "json")[0])
        self.assertEqual(report["snapshotSha256"], original_digest)
        self.assertEqual(report["reportDataSha256"], hashlib.sha256(canonical(report["snapshot"])).hexdigest())
        self.assertNotEqual(report["snapshotSha256"], report["reportDataSha256"])

    def test_technical_export_lists_knowledge_candidates_once_separate_from_findings(self):
        run = snapshot()
        candidate = {"id": "candidate-id", "advisoryId": "CVE-2099-9001", "ip": run["devices"][0]["ip"],
                     "source": "offline_knowledge", "matchStatus": "candidate", "observedProduct": "Sample <package>",
                     "observedVersion": "1.2.4", "knowledgeSequence": 18, "matchBasis": "numeric_version_range",
                     "matchedRange": {"minInclusive": "1.2.0", "maxExclusive": "1.3.0"}}
        run["advisories"] = [candidate]
        run["devices"][0]["advisories"] = [candidate]
        technical = render_report(run, "html", {"reportType": "technical"})[0].decode("utf-8")
        first, section = technical.split("<h2>CVE nomzodlari</h2>")
        self.assertNotIn("CVE-2099-9001", first)
        self.assertEqual(section.count("CVE-2099-9001"), 1)
        self.assertIn("Sample &lt;package&gt;", section)
        self.assertIn("≥ 1.2.0, &lt; 1.3.0", section)
        action_plan = render_report(run, "html", {"reportType": "action_plan"})[0].decode("utf-8")
        self.assertNotIn("CVE-2099-9001", action_plan)

    def test_pdf_supports_large_scope_and_compliance_catalog(self):
        run = snapshot(scope=", ".join("192.0.2." + str(n) for n in range(1, 255)))
        run["compliance"] = {"version": 1, "requirements": [{"id": "ORG-1", "title": "Test requirement", "status": "not_checked", "checkIds": ["TLS"], "observations": 0}]}
        pdf = render_report(run, "pdf", {"reportType": "compliance"})[0]
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertIn(b"ORG-1", render_report(run, "html", {"reportType": "compliance"})[0])


class SignedKnowledgeTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.signer = Ed25519PrivateKey.generate()  # Test-only key, never distributed to clients.
        self.public = self.signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.store = KnowledgeStore(self.directory.name, self.public)

    def tearDown(self):
        self.directory.cleanup()

    def bundle(self, sequence=1, tamper=False, signer=None, versions=None, overrides=None, symlink=False, records=None):
        if records is None:
            records = [{"id": "CVE-2026-0001", "product": "TestServer", "versions": versions or ["1.2.3"], "severity": "high", "cvss": 8.0, "description": "Test record"}]
        advisory = records if isinstance(records, bytes) else canonical(records)
        manifest = canonical({"schemaVersion": "1.0", "dataSchemaVersion": "1.0", "minAppVersion": __version__, "maxAppVersion": __version__,
                              "sequence": sequence, "createdAt": "2026-01-01T00:00:00Z", "files": {"advisories.json": hashlib.sha256(advisory).hexdigest()}, **(overrides or {})})
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("manifest.json", manifest)
            archive.writestr("manifest.sig", (signer or self.signer).sign(manifest))
            if symlink:
                entry = zipfile.ZipInfo("advisories.json")
                entry.create_system = 3
                entry.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(entry, advisory)
            else:
                archive.writestr("advisories.json", advisory + b" " if tamper else advisory)
        return stream.getvalue()

    def test_signature_hash_rollback_and_exact_matching(self):
        self.assertFalse(self.store.status()["installed"])
        self.assertTrue(self.store.install_bundle(self.bundle())["signatureVerified"])
        self.assertEqual(self.store.match("TestServer", "1.2.3")[0]["matchBasis"], "exact_product_version")
        self.assertTrue(self.store.match("testserver", "1.2.3")[0]["manualValidationRequired"])
        self.assertEqual(self.store.match("TestServer", "1.2.3-debianpatched"), [])
        self.assertEqual(self.store.match("DifferentServer", "1.2.3"), [])
        with self.assertRaises(ValueError):
            self.store.install_bundle(self.bundle())
        with self.assertRaises(ValueError):
            self.store.install_bundle(self.bundle(2, tamper=True))
        with self.assertRaises(ValueError):
            self.store.install_bundle(self.bundle(2, signer=Ed25519PrivateKey.generate()))
        with self.assertRaises(ValueError):
            self.store.install_bundle(self.bundle(2, versions=["<2.0"]))
        self.assertEqual(self.store.status()["sequence"], 1)
        self.assertEqual(KnowledgeStore(self.directory.name, self.public).status()["sequence"], 1)

    def test_no_public_key_has_no_fake_activation(self):
        store = KnowledgeStore(Path(self.directory.name) / "unsigned")
        self.assertFalse(store.status()["configured"])
        with self.assertRaises(ValueError):
            store.install_bundle(self.bundle())
        self.assertEqual(store.match("TestServer", "1.2.3"), [])

    def test_signed_ranges_are_scoped_and_pinned_to_the_loaded_package(self):
        legacy = self.bundle()
        self.store.install_bundle(legacy)
        legacy_status, legacy_match = self.store.pin()
        bounds = {"minInclusive": "1.9.0", "maxExclusive": "1.12.0"}
        record = {"id": "CVE-2099-9001", "product": "TestServer", "evidenceKind": "linux-package",
                  "versions": ["1.10.0"], "affectedRanges": [bounds], "excludedVersions": ["1.10.1"]}
        blob = self.bundle(2, overrides={"dataSchemaVersion": "1.1"}, records=[record])
        status = self.store.install_bundle(blob)
        self.assertTrue(status["signatureVerified"])
        self.assertEqual(status["dataSchemaVersion"], "1.1")
        pinned, match = KnowledgeStore(self.directory.name, self.public).pin()
        self.assertEqual(pinned, status)
        lower, = match(" testserver ", "1.9.0", "linux-package")
        self.assertEqual(lower["matchBasis"], "numeric_version_range")
        self.assertEqual(lower["matchedRange"], bounds)
        self.assertEqual(lower["dataSchemaVersion"], "1.1")
        self.assertEqual(lower["knowledgeSha256"], hashlib.sha256(blob).hexdigest())
        self.assertEqual(lower["knowledgeSequence"], 2)
        self.assertEqual(len(match("TestServer", "1.10.0", "linux-package")), 1)
        self.assertEqual(match("TestServer", "1.10.0", "linux-package")[0]["matchBasis"], "exact_product_version")
        for version in ["1.8.9", "1.12.0", "1.10.1", "1.10.1-1"]:
            self.assertEqual(match("TestServer", version, "linux-package"), [])
        self.assertEqual(match("TestServer", "1.10.0", "operating-system"), [])
        self.assertEqual(legacy_match("TestServer", "1.2.3", "operating-system")[0]["knowledgeSha256"], legacy_status["sha256"])
        self.assertEqual(match("TestServer", "1.2.3", "linux-package"), [])

    def test_published_knowledge_combines_cpe_msrc_and_debian_proof(self):
        from arkon.knowledge_catalog import InventoryVersion

        nvd = {"kind": "nvd", "id": "CVE-2099-9001", "configurations": [{"operator": "AND", "nodes": [
            {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:fixture:agent:1.2.3:*:*:*:*:*:*:*"}]},
            {"operator": "OR", "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:fixture:os:11:*:*:*:*:*:*:*"}]},
        ]}]}
        msrc = {"kind": "msrc", "id": "CVE-2099-9002", "documentId": "2099-Jan",
                "products": [{"name": "Fixture Windows, x64 Edition", "productId": "42"}]}
        debian = {"kind": "debian", "id": "CVE-2099-9001", "package": "agent-src", "release": "bookworm",
                  "fixedVersion": "1.2.3-1+deb12u2"}
        bindings = [
            {"kind": "binding", "evidenceKind": "linux-package", "product": "fixture-agent",
             "cpe": "cpe:2.3:a:fixture:agent:*:*:*:*:*:*:*:*"},
            {"kind": "binding", "evidenceKind": "operating-system", "product": "Fixture OS",
             "cpe": "cpe:2.3:o:fixture:os:*:*:*:*:*:*:*:*"},
            {"kind": "binding", "evidenceKind": "operating-system", "product": "Fixture Windows",
             "msrcProduct": "Fixture Windows, x64 Edition", "architecture": "x64", "versionPrefix": "10.0.99999"},
        ]
        blob = self.bundle(overrides={"dataSchemaVersion": "1.2"}, records=[nvd, msrc, debian, *bindings])
        status = self.store.install_bundle(blob)
        self.assertEqual(status["advisoryCount"], 3)
        _, matcher = KnowledgeStore(self.directory.name, self.public).pin()
        pkg = InventoryVersion("fixture-agent", "1.2.3", "linux-package", "LIN-PACKAGES", "a" * 64)
        os = InventoryVersion("Fixture OS", "11", "operating-system", "LIN-OS", "b" * 64)
        windows = InventoryVersion("Fixture Windows", "10.0.99999", "operating-system", "WIN-OS", "c" * 64,
                                   architecture="x64", architecture_evidence_sha256="d" * 64)
        self.assertEqual(matcher.match_inventory([pkg]).candidates, {})
        found = matcher.match_inventory([pkg, os, windows]).candidates
        self.assertEqual(found[0][0]["matchBasis"], "cpe_configuration")
        self.assertEqual(found[0][0]["knowledgeSha256"], status["sha256"])
        self.assertEqual(found[2][0]["matchBasis"], "msrc_affected_product")
        self.assertEqual(matcher.match_inventory([replace(windows, architecture="x86")]).candidates, {})
        fixed = replace(pkg, package_manager="dpkg", distro_id="debian", distro_release="bookworm",
                        source_package="agent-src", source_version="1.2.3-1+deb12u2", distro_evidence_sha256="b" * 64)
        result = matcher.match_inventory([fixed, os])
        self.assertEqual(result.candidates[0][0]["matchBasis"], "cpe_configuration")
        self.assertEqual(result.candidates[0][0]["fixThreshold"]["fixedVersion"], "1.2.3-1+deb12u2")
        self.assertEqual(result.backports[0]["fixedVersion"], "1.2.3-1+deb12u2")
        self.assertEqual(matcher.match_inventory([fixed]).candidates, {})
        not_fixed = replace(fixed, source_version="1.2.3-1+deb12u1")
        candidate, = matcher.match_inventory([not_fixed, os]).candidates[0]
        self.assertEqual(candidate["matchBasis"], "debian_package_version")
        self.assertEqual(candidate["fixedVersion"], "1.2.3-1+deb12u2")
        self.assertEqual(matcher.match_inventory([replace(fixed, distro_release="trixie"), os]).candidates[0][0]["matchBasis"],
                         "cpe_configuration")

        backports = {**debian, "release": "bookworm-backports", "fixedVersion": "1.2.4-1~bpo12+2"}
        alternate = {**bindings[0], "cpe": bindings[1]["cpe"], "versionPrefix": "1.2.3"}
        blob = self.bundle(2, overrides={"dataSchemaVersion": "1.2"}, records=[nvd, debian, backports, *bindings, alternate])
        self.store.install_bundle(blob)
        _, matcher = self.store.pin()
        self.assertEqual(matcher.match_inventory([pkg, os]).candidates, {})
        observed = replace(fixed, source_version="1.2.4-1~bpo12+2")
        selected, = matcher.match_inventory([observed]).backports
        self.assertEqual(selected["distributionRelease"], "bookworm-backports")
        self.assertEqual(matcher.match_inventory([replace(observed, distro_release="trixie")]).backports, [])

    def test_distribution_schema_matches_ubuntu_rpm_and_windows_build_thresholds(self):
        from arkon.knowledge_catalog import InventoryVersion

        ubuntu = {"kind": "ubuntu", "id": "CVE-2099-9101", "package": "agent-src", "release": "jammy",
                  "fixedVersion": "1.2.3-1ubuntu0.22.04.2"}
        rpm = {"kind": "rpm", "id": "CVE-2099-9102", "package": "agent", "release": "rhel-9",
               "fixedVersion": "1.2.3-5.el9_4"}
        msrc = {"kind": "msrc", "id": "CVE-2099-9103", "documentId": "2099-Jan", "products": [
            {"name": "Fixture Windows, x64 Edition", "productId": "42", "fixedBuild": "10.0.99999.3155"}]}
        nvd = {"kind": "nvd", "id": "CVE-2099-9103", "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:o:fixture:windows:*:*:*:*:*:*:*:*",
             "versionStartIncluding": "10.0.99999.0", "versionEndExcluding": "10.0.99999.4000"}]}]}]}
        bindings = [
            {"kind": "binding", "evidenceKind": "operating-system", "product": "Fixture Windows",
             "msrcProduct": "Fixture Windows, x64 Edition", "architecture": "x64", "versionPrefix": "10.0.99999"},
            {"kind": "binding", "evidenceKind": "operating-system", "product": "Fixture Windows",
             "cpe": "cpe:2.3:o:fixture:windows:*:*:*:*:*:*:*:*"},
        ]
        with self.assertRaises(ValueError):
            self.store.install_bundle(self.bundle(overrides={"dataSchemaVersion": "1.2"}, records=[ubuntu]))
        blob = self.bundle(overrides={"dataSchemaVersion": "1.3"}, records=[ubuntu, rpm, msrc, nvd, *bindings])
        status = self.store.install_bundle(blob)
        self.assertEqual((status["dataSchemaVersion"], status["advisoryCount"]), ("1.3", 4))
        _, matcher = KnowledgeStore(self.directory.name, self.public).pin()

        deb = InventoryVersion("agent-bin", "1.2.3-1ubuntu0.22.04.2", "linux-package", "LIN-PACKAGES", "a" * 64,
                               package_manager="dpkg", distro_id="ubuntu", distro_release="jammy",
                               distro_evidence_sha256="b" * 64, source_package="agent-src",
                               source_version="1.2.3-1ubuntu0.22.04.2")
        result = matcher.match_inventory([deb])
        self.assertEqual((result.candidates, result.checked), ({}, {0}))
        fixed, = result.backports
        self.assertEqual((fixed["provider"], fixed["matchBasis"], fixed["knowledgeSequence"]),
                         ("Ubuntu", "ubuntu_fixed_threshold", 1))
        candidate, = matcher.match_inventory([replace(deb, source_version="1.2.3-1ubuntu0.22.04.1")]).candidates[0]
        self.assertEqual((candidate["matchBasis"], candidate["providers"]), ("ubuntu_package_version", ["Ubuntu"]))
        for changed in ({"distro_release": "noble"}, {"distro_id": "debian"}, {"source_version": "1.2.3-1ubuntu0.24.04.9"},
                        {"distro_evidence_sha256": None}, {"package_manager": "rpm"}):
            with self.subTest(changed=changed):
                result = matcher.match_inventory([replace(deb, **changed)])
                self.assertEqual((result.candidates, result.backports, result.checked), ({}, [], set()))

        package = InventoryVersion("agent-libs", "1.2.3-5.el9_4", "linux-package", "LIN-PACKAGES", "c" * 64,
                                   package_manager="rpm", distro_id="rhel", distro_version="9.4",
                                   distro_evidence_sha256="d" * 64, source_package="agent", source_version="1.2.3-5.el9_4")
        fixed, = matcher.match_inventory([package]).backports
        self.assertEqual((fixed["provider"], fixed["distributionRelease"], fixed["matchBasis"]),
                         ("Red Hat", "rhel-9", "rpm_fixed_threshold"))
        candidate, = matcher.match_inventory([replace(package, source_version="1.2.3-4.el9")]).candidates[0]
        self.assertEqual((candidate["matchBasis"], candidate["fixedVersion"]), ("rpm_package_version", "1.2.3-5.el9_4"))
        for changed in ({"distro_version": "8.10"}, {"distro_id": "rocky"}, {"source_version": "1.2.3-1.el8"}):
            with self.subTest(changed=changed):
                self.assertEqual(matcher.match_inventory([replace(package, **changed)]).checked, set())

        windows = InventoryVersion("Fixture Windows", "10.0.99999", "operating-system", "WIN-OS", "e" * 64,
                                   architecture="x64", architecture_evidence_sha256="f" * 64,
                                   full_build="10.0.99999.3155", build_evidence_sha256="1" * 64)
        result = matcher.match_inventory([windows])
        nvd_candidate, = result.candidates[0]
        self.assertEqual((nvd_candidate["matchBasis"], nvd_candidate["cpe"].split(":")[5]),
                         ("cpe_configuration", "10.0.99999.3155"))
        self.assertEqual(nvd_candidate["fixThreshold"]["matchBasis"], "msrc_fixed_build")
        self.assertIn("1" * 64, nvd_candidate["contextEvidenceSha256"])
        threshold, = result.backports
        self.assertEqual((threshold["provider"], threshold["installedBuild"], threshold["fixedBuild"]),
                         ("MSRC", "10.0.99999.3155", "10.0.99999.3155"))
        self.assertEqual(threshold["contextEvidenceSha256"], ["f" * 64, "1" * 64])
        below, = matcher.match_inventory([replace(windows, full_build="10.0.99999.3154")]).candidates[0]
        self.assertEqual((below["matchBasis"], below["installedBuild"], sorted(below["providers"])),
                         ("msrc_build_below_fix", "10.0.99999.3154", ["MSRC", "NVD"]))
        for changed in ({"full_build": None}, {"build_evidence_sha256": None}, {"full_build": "10.0.99998.5000"}):
            with self.subTest(changed=changed):
                result = matcher.match_inventory([replace(windows, **changed)])
                self.assertEqual(result.candidates[0][0]["matchBasis"], "msrc_affected_product")
                self.assertEqual(result.backports, [])

    def test_invalid_extended_packages_preserve_the_installed_bundle(self):
        initial = self.bundle()
        status = self.store.install_bundle(initial)
        record = {"id": "CVE-2099-9001", "product": "App", "evidenceKind": "linux-package", "versions": ["1.0.0"]}
        schema = {"dataSchemaVersion": "1.1"}
        ambiguous = b'[' + canonical(record)[:-1] + b',"excludedVersions":["1.0.0"],"excludedVersions":[]}]'
        for candidate in [self.bundle(2, records=[record]),
                          self.bundle(2, overrides=schema, records=[record, {**record, "product": " app "}]),
                          self.bundle(2, overrides=schema, records=ambiguous),
                          self.bundle(2, overrides=schema, records=[record], tamper=True),
                          self.bundle(2, overrides=schema, records=[record], signer=Ed25519PrivateKey.generate()),
                          self.bundle(1, overrides=schema, records=[record])]:
            with self.assertRaises(ValueError):
                self.store.install_bundle(candidate)
            self.assertEqual(self.store.reload()["sha256"], status["sha256"])

    def test_package_compatibility_symlink_and_restore_validation(self):
        initial = self.bundle()
        self.store.install_bundle(initial)
        self.assertTrue(self.store.validate_restore(initial)["valid"])
        for blob in [self.bundle(2, overrides={"minAppVersion": "3.0.0", "maxAppVersion": "3.2.0"}),
                     self.bundle(2, overrides={"dataSchemaVersion": "9.0"}), self.bundle(2, symlink=True),
                     self.bundle(1, versions=["1.2.4"])]:
            with self.subTest(blob_hash=hashlib.sha256(blob).hexdigest()[:8]):
                with self.assertRaises(ValueError):
                    self.store.install_bundle(blob)
                self.assertEqual(self.store.reload()["sha256"], hashlib.sha256(initial).hexdigest())

    def test_backup_restores_verified_knowledge_and_rolls_back_failed_commit(self):
        with tempfile.TemporaryDirectory() as source_dir, tempfile.TemporaryDirectory() as target_dir:
            source, target = Store(source_dir), Store(target_dir)
            try:
                source.setup("admin", PASSWORD)
                source.save_settings({"organization": "Restored organization"})
                target.setup("original", PASSWORD)
                target.save_settings({"organization": "Original organization"})
                source_knowledge = KnowledgeStore(Path(source_dir) / "knowledge", self.public)
                target_knowledge = KnowledgeStore(Path(target_dir) / "knowledge", self.public)
                old, new = self.bundle(), self.bundle(2)
                source_knowledge.install_bundle(new)
                target_knowledge.install_bundle(old)
                backup = source.backup(PASSWORD)
                with self.assertRaises(ValueError):
                    target.restore(PASSWORD, backup)
                self.assertEqual(target.get_settings()["organization"], "Original organization")
                actual_sync = target._sync_directory
                raised = []
                def fail_once(directory):
                    if Path(directory).name == "knowledge" and not raised:
                        raised.append(True)
                        raise OSError("Simulated durability failure after knowledge replacement")
                    return actual_sync(directory)
                with patch.object(target, "_sync_directory", side_effect=fail_once):
                    with self.assertRaises(OSError):
                        with target_knowledge.locked():
                            target.restore(PASSWORD, backup, knowledge_validator=target_knowledge.validate_restore)
                self.assertEqual(target.get_settings()["organization"], "Original organization")
                self.assertEqual(target_knowledge.reload()["sequence"], 1)
                self.assertFalse((Path(target_dir) / "restore.pending").exists())
                with target_knowledge.locked():
                    restored = target.restore(PASSWORD, backup, knowledge_validator=target_knowledge.validate_restore)
                self.assertTrue(restored["knowledgeRestored"])
                self.assertEqual(target.get_settings()["organization"], "Restored organization")
                self.assertEqual(target_knowledge.reload()["sequence"], 2)
            finally:
                source.close()
                target.close()

    def test_restore_journal_recovers_actual_process_interruption(self):
        with tempfile.TemporaryDirectory() as source_dir, tempfile.TemporaryDirectory() as target_dir:
            source = Store(source_dir)
            source.setup("admin", PASSWORD)
            source.save_settings({"organization": "New organization"})
            KnowledgeStore(Path(source_dir) / "knowledge", self.public).install_bundle(self.bundle(2))
            backup_path = Path(source_dir) / "test-backup.arkbackup"
            backup_path.write_bytes(source.backup(PASSWORD))
            source.close()
            target = Store(target_dir)
            target.setup("original", PASSWORD)
            target.save_settings({"organization": "Original organization"})
            target.close()
            KnowledgeStore(Path(target_dir) / "knowledge", self.public).install_bundle(self.bundle())
            script = '''import os,sys,base64
from pathlib import Path
sys.path.insert(0, sys.argv[5])
from arkon import storage
from arkon.knowledge import KnowledgeStore
if Path(storage.__file__).resolve() != Path(sys.argv[5]) / 'arkon' / 'storage.py':
 raise RuntimeError(f'Restore child loaded {storage.__file__}')
s=storage.Store(sys.argv[1]); k=KnowledgeStore(Path(sys.argv[1])/'knowledge',base64.b64decode(sys.argv[3]))
sync=s._sync_directory
def fail(directory):
 if Path(directory).name=='knowledge': os._exit(77)
 return sync(directory)
s._sync_directory=fail
s.restore(sys.argv[4],Path(sys.argv[2]).read_bytes(),knowledge_validator=k.validate_restore)
'''
            source_backend = str(Path(__file__).resolve().parents[1])
            result = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", script, target_dir, str(backup_path),
                                     base64.b64encode(self.public).decode(), PASSWORD, source_backend],
                                    capture_output=True, encoding="utf-8", timeout=30)
            self.assertEqual(result.returncode, 77, result.stderr)
            recovered = Store(target_dir)
            try:
                self.assertEqual(recovered.get_settings()["organization"], "Original organization")
                self.assertEqual(KnowledgeStore(Path(target_dir) / "knowledge", self.public).status()["sequence"], 1)
                self.assertTrue(recovered.verify_log()["valid"])
                self.assertFalse((Path(target_dir) / "restore.pending").exists())
            finally:
                recovered.close()

    def test_license_signature_expiry_organization_device(self):
        now = datetime.now(timezone.utc)
        payload = {"schemaVersion": "1.0", "licenseId": "test-license", "organization": "Example Org", "deviceId": "device-1",
                   "issuedAt": (now - timedelta(days=1)).isoformat(), "expiresAt": (now + timedelta(days=10)).isoformat(), "features": ["audit"]}
        def license_blob(value):
            return canonical({"payload": value, "signature": base64.b64encode(self.signer.sign(canonical(value))).decode()})
        blob = license_blob(payload)
        self.assertTrue(verify_license(blob, self.public, "Example Org", "device-1")["valid"])
        with self.assertRaises(ValueError):
            verify_license(blob, self.public, "Other Org", "device-1")
        with self.assertRaises(ValueError):
            verify_license(blob, self.public, "Example Org", "device-2")
        with self.assertRaises(ValueError):
            verify_license(license_blob({**payload, "expiresAt": (now - timedelta(hours=1)).isoformat()}), self.public)
        envelope = json.loads(blob)
        envelope["payload"]["organization"] = "Altered"
        with self.assertRaises(ValueError):
            verify_license(canonical(envelope), self.public)


class OfflineAdminTests(unittest.TestCase):
    def test_explicit_keygen_build_verify_and_license_issue(self):
        script = Path(__file__).resolve().parents[2] / "tools" / "offline_admin.py"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            private, public = root / "issuer-private.pem", root / "issuer-public.pem"
            def command(*args):
                result = subprocess.run([sys.executable, "-B", str(script), *map(str, args)], capture_output=True, encoding="utf-8", timeout=30,
                                        env={**os.environ, "ARKON_TEST_KEY_PASSPHRASE": "Test-only-issuer-passphrase-93"})
                self.assertEqual(result.returncode, 0, result.stderr)
                return json.loads(result.stdout)
            result = command("keygen", "--private-key", private, "--public-key", public, "--password-env", "ARKON_TEST_KEY_PASSPHRASE")
            self.assertTrue(result["encryptedPrivateKey"])
            self.assertIn(b"ENCRYPTED PRIVATE KEY", private.read_bytes())
            if os.name != "nt":
                self.assertEqual(private.stat().st_mode & 0o777, 0o600)
            advisory = root / "advisories.json"
            advisory.write_text(json.dumps([{"id": "CVE-2026-0001", "product": "TestServer", "versions": ["1.0"], "severity": "high"}]))
            package = root / "knowledge.arkupd"
            command("build-update", "--private-key", private, "--password-env", "ARKON_TEST_KEY_PASSPHRASE", "--advisories", advisory, "--sequence", 1, "--output", package)
            verified = command("verify-update", "--public-key", public, "--input", package)
            self.assertTrue(verified["signatureVerified"])
            license_path = root / "test.arklic"
            expires = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
            command("issue-license", "--private-key", private, "--password-env", "ARKON_TEST_KEY_PASSPHRASE", "--organization", "Test organization", "--device-id", "device-test", "--expires-at", expires, "--output", license_path)
            verified = command("verify-license", "--public-key", public, "--input", license_path, "--organization", "Test organization", "--device-id", "device-test")
            self.assertTrue(verified["valid"])
            repeat = subprocess.run([sys.executable, "-B", str(script), "keygen", "--private-key", str(private), "--public-key", str(public), "--unencrypted"], capture_output=True, timeout=30)
            self.assertEqual(repeat.returncode, 2)


if __name__ == "__main__":
    unittest.main()
