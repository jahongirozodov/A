"""SEC-20: the diagnostics bundle holds named facts only, and a sweep over every outgoing channel finds none of the secrets planted in the product."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import time
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient

from arkon import diagnostics
from arkon.api import create_app
from arkon.storage import Store
from backend.tests.pdf_text import pdf_text

PASSWORD = "Diagnostika-admin-parol-71!"
SECRETS = {
    "vault password": "Vault-Parol-Belgisi-5521",
    "private key body": "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ5521",
    "auth key": "AuthKey-Belgisi-5521-xyz",
    "domain admin password": "DomainAdmin-Xotira-5521!",
    "journal password": "JournalPw5521x",
    "journal token": "JournalTok-5521-abc",
    "report note": "ReportPw5521y",
}
PEM = f"-----BEGIN OPENSSH PRIVATE KEY-----\n{SECRETS['private key body']}\n-----END OPENSSH PRIVATE KEY-----"
TOP_LEVEL = {"schema", "createdAt", "application", "platform", "modules", "settings", "licence", "egress", "journal", "storage", "knowledge", "softwareUpdate",
             "engineBusy", "recentJournal", "notIncluded"}


class DiagnosticsBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = create_app(Path(self.temp.name) / "data", allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.arkon = self.app.state.arkon
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        made = self.post("/api/setup", {"username": "admin", "password": PASSWORD})
        self.assertEqual(made.status_code, 200, made.text)
        self.csrf = made.json()["csrf"]

    def post(self, path, value):
        return self.client.post(path, json=value, headers={"X-CSRF-Token": self.csrf})

    def plant(self):
        """Secrets in every place the product keeps or passes them."""
        self.assertEqual(self.post("/api/vault", {"id": "cred-linux", "kind": "ssh", "scope": "127.0.0.1", "username": "svc", "password": SECRETS["vault password"],
                                                  "privateKey": PEM, "port": 22}).status_code, 200)
        self.assertEqual(self.post("/api/vault", {"id": "cred-snmp", "kind": "snmp", "scope": "127.0.0.1", "username": "u", "authKey": SECRETS["auth key"] + "-aaaa",
                                                  "privKey": SECRETS["auth key"] + "-bbbb"}).status_code, 200)
        self.assertEqual(self.post("/api/vault", {"id": "cred-da", "kind": "ad", "scope": "127.0.0.1", "username": "da@example.local", "domainAdmin": True,
                                                  "password": SECRETS["domain admin password"], "expectedHostname": "dc.example.local"}).status_code, 200)
        self.arkon.store.log_event("admin", "credential.tested", "ref", {"error": f"bind failed: Password={SECRETS['journal password']};", "token": SECRETS["journal token"]})
        value = {"auditId": "AUD-DIAG", "source": "network", "resultStatus": "complete", "complete": True, "finishedAt": "2026-12-10T00:00:00Z", "scope": "10.77.66.55",
                 "devices": [{"id": "d1", "ip": "10.77.66.55", "hostname": "secret-host.example.local", "checks": [], "findings": [],
                              "note": f"dump: Password={SECRETS['report note']};"}], "findings": []}
        self.arkon.store.save_run(value, actor="test")


class BundleTests(DiagnosticsBase):
    def fetch(self):
        made = self.client.get("/api/diagnostics")
        self.assertEqual(made.status_code, 200, made.text)
        return made

    def test_the_bundle_has_exactly_the_named_sections_and_is_a_download(self):
        made = self.fetch()
        self.assertIn("attachment", made.headers["content-disposition"])
        bundle = made.json()
        self.assertEqual(set(bundle), TOP_LEVEL)
        self.assertEqual(bundle["schema"], diagnostics.SCHEMA)
        self.assertEqual(set(bundle["egress"]), set(diagnostics.EGRESS_FACTS))
        self.assertTrue(bundle["egress"]["installed"] and bundle["egress"]["telemetry"] is False)
        self.assertTrue(bundle["journal"]["valid"])
        self.assertEqual(bundle["application"]["dataSchemaVersion"], 1)
        self.assertIsInstance(bundle["storage"]["records"], dict)
        self.assertTrue(all(isinstance(value, bool) for value in bundle["modules"].values()))

    def test_every_planted_secret_stays_out_of_the_bundle_and_so_do_scope_and_names(self):
        self.plant()
        text = self.fetch().text
        for label, secret in SECRETS.items():
            self.assertNotIn(secret, text, label)
        for private in ("10.77.66.55", "secret-host.example.local", "da@example.local", "dc.example.local", "svc", "AUD-DIAG"):
            self.assertNotIn(private, text, private)
        counts = json.loads(text)["storage"]["records"]
        self.assertEqual(counts["vault"], 3)

    def test_the_last_journal_lines_carry_only_sequence_time_and_action(self):
        self.plant()
        lines = self.fetch().json()["recentJournal"]
        self.assertTrue(lines)
        self.assertTrue(all(set(line) == {"seq", "at", "action"} for line in lines))
        self.assertIn("credential.tested", [line["action"] for line in lines])
        self.assertLessEqual(len(lines), diagnostics.JOURNAL_LINES)

    def test_an_old_event_that_still_holds_a_secret_is_removed_by_the_final_pass(self):
        bundle = diagnostics.collect(self.arkon)
        poisoned = dict(bundle)
        poisoned["notes"] = f"x Password={SECRETS['journal password']}"
        from arkon import redaction
        self.assertNotIn(SECRETS["journal password"], json.dumps(redaction.redact_value(poisoned)))

    def test_only_an_administrator_may_fetch_it_and_it_is_journalled(self):
        before = self.arkon.store.event_count()
        self.fetch()
        self.assertIn("diagnostics.exported", [event["action"] for event in self.arkon.store.list_events(5)])
        self.assertGreater(self.arkon.store.event_count(), before)
        self.assertEqual(self.post("/api/users", {"username": "auditor1", "password": "Auditor-parol-2026!", "role": "auditor"}).status_code, 200)
        self.post("/api/logout", {})
        self.assertEqual(self.client.get("/api/diagnostics").status_code, 401)
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        self.csrf = self.post("/api/login", {"username": "auditor1", "password": "Auditor-parol-2026!"}).json()["csrf"]
        self.assertEqual(self.client.get("/api/diagnostics").status_code, 403)

    def test_a_broken_journal_is_shown_in_the_bundle_not_hidden(self):
        with self.arkon.store._lock, self.arkon.store._db:
            self.arkon.store._db.execute("UPDATE events SET digest=? WHERE seq=(SELECT MAX(seq) FROM events)", ("0" * 64,))
        journal = self.fetch().json()["journal"]
        self.assertFalse(journal["valid"])
        self.assertEqual(journal["reason"], "digest")

    def test_the_licence_section_carries_state_not_the_licence(self):
        text = self.fetch().text
        licence = json.loads(text)["licence"]
        self.assertEqual(set(licence) - set(diagnostics.LICENCE_FACTS), set())
        self.assertNotIn("holder", licence)
        self.assertNotIn("sha256", licence)


class SweepTests(DiagnosticsBase):
    """One sweep over every channel that carries text out of the application: the journal, the journal archive, the diagnostics bundle, every report format, the
    answers to wrong requests, and the files on disk."""

    def test_no_planted_secret_leaves_the_application_or_sits_in_a_file(self):
        self.plant()
        outputs = {"logs": self.client.get("/api/logs").text, "diagnostics": self.client.get("/api/diagnostics").text, "vault list": self.client.get("/api/vault").text,
                   "audit": json.dumps(self.client.get("/api/audits/AUD-DIAG").json())}
        for fmt in ("json", "html", "csv"):
            report = self.client.get(f"/api/audits/AUD-DIAG/report?format={fmt}")
            self.assertEqual(report.status_code, 200, fmt)
            outputs["report " + fmt] = report.text
        for fmt in ("xlsx", "docx", "pdf"):
            report = self.client.get(f"/api/audits/AUD-DIAG/report?format={fmt}")
            self.assertEqual(report.status_code, 200, fmt)
            self.assertTrue(report.content, fmt)
            outputs["report " + fmt] = report.content.decode("latin-1")
            if fmt == "pdf":
                outputs["report pdf text"] = pdf_text(report.content)
            else:
                with zipfile.ZipFile(io.BytesIO(report.content)) as package:
                    outputs[f"report {fmt} parts"] = "\n".join(package.read(name).decode("utf-8", "replace") for name in package.namelist())
        outputs["wrong json"] = self.client.post("/api/vault", content=f'{{"password": "{SECRETS["vault password"]}"', headers={"X-CSRF-Token": self.csrf, "Content-Type": "application/json"}).text
        outputs["bad kind"] = self.post("/api/vault", {"kind": "nope", "scope": "127.0.0.1", "password": SECRETS["vault password"]}).text
        outputs["bad test"] = self.post("/api/vault/cred-linux/test", {"target": "127.0.0.1", "confirmed": True, "password": SECRETS["vault password"]}).text
        blob, _, _ = self.arkon.store.log_archive(1, now=datetime.now(timezone.utc) + timedelta(days=3650))
        outputs["log archive"] = blob.decode("utf-8", "replace")
        for channel, text in outputs.items():
            if channel.startswith("report ") and not channel.endswith(("xlsx", "docx", "pdf")):
                self.assertIn("10.77.66.55", text, channel + " is empty of ordinary content, so the sweep would prove nothing")
            for label, secret in SECRETS.items():
                if label in {"report note"} and channel in {"audit"}:
                    continue
                self.assertNotIn(secret, text, f"{label} leaked into {channel}")
        self.assertTrue(self.arkon.reports.wait(30), "the automatic report set did not finish")  # a background thread may still hold a statement open
        with self.arkon.store._lock:
            self.arkon.store._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        for path in Path(self.temp.name).rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                for label, secret in SECRETS.items():
                    self.assertNotIn(secret.encode(), data, f"{label} in file {path.name}")


if __name__ == "__main__":
    unittest.main()
