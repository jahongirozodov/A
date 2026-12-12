"""Domain Admin credential (TZ 8.1): by default the password is not stored permanently; saving it is an explicit opt-in.

Network use is limited to 127.0.0.1 (the AD collector is refused by a closed loopback port)."""
import json
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from arkon import storage
from arkon.api import create_app
from arkon.storage import Store

SECRET = "Domain-Admin-Parol-Faqat-Xotirada-91!"
DATA_PASSWORD = "Sinov-parol-2026!"


class SessionOnlyStoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.store = Store(self.directory.name)

    def tearDown(self):
        self.store.close()
        self.directory.cleanup()

    def record(self, ident):
        return self.store._get("vault", ident)

    def test_default_domain_admin_password_is_memory_only(self):
        saved = self.store.vault_put({"kind": "ad", "scope": "192.0.2.5", "username": "da@example.local", "password": SECRET, "domainAdmin": True})
        self.assertNotIn("password", saved)
        self.assertTrue(saved["hasPassword"])
        self.assertEqual(saved["passwordStorage"], "session")
        self.assertIs(saved["savePassword"], False)
        # the encrypted vault record has every non-secret field and no password at all
        stored = self.record(saved["id"])
        self.assertNotIn("password", stored)
        self.assertEqual(stored["username"], "da@example.local")
        # the engine-side lookup still gets the password, from memory
        self.assertEqual(self.store.vault_get(saved["id"])["password"], SECRET)
        listed = self.store.vault_list()[0]
        self.assertTrue(listed["hasPassword"])
        self.assertEqual(listed["passwordStorage"], "session")
        self.assertNotIn(SECRET, json.dumps(listed))
        # nothing on disk or in the audit log carries it
        self.store._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        for path in Path(self.directory.name).rglob("*"):
            if path.is_file():
                self.assertNotIn(SECRET.encode(), path.read_bytes())
        logged = self.store._db.execute("SELECT * FROM events").fetchall()
        self.assertNotIn(SECRET, json.dumps([list(map(str, row)) for row in logged]))

    def test_password_is_forgotten_after_restart_release_and_expiry(self):
        saved = self.store.vault_put({"kind": "ad", "scope": "192.0.2.5", "username": "da", "password": SECRET, "domainAdmin": True})
        self.store.vault_release_session([saved["id"]])
        self.assertNotIn("password", self.store.vault_get(saved["id"]))
        self.assertFalse(self.store.vault_list()[0]["hasPassword"])
        self.store.vault_put({"id": saved["id"], "kind": "ad", "scope": "192.0.2.5", "username": "da", "password": SECRET, "domainAdmin": True})
        with patch.object(storage.time, "monotonic", return_value=time.monotonic() + storage.SESSION_SECRET_SECONDS + 5):
            self.assertNotIn("password", self.store.vault_get(saved["id"]))
        self.store.vault_put({"id": saved["id"], "kind": "ad", "scope": "192.0.2.5", "username": "da", "password": SECRET, "domainAdmin": True})
        self.store.close()
        self.store = Store(self.directory.name)  # restart: the in-memory password does not exist any more
        self.assertNotIn("password", self.store.vault_get(saved["id"]))
        self.assertFalse(self.store.vault_list()[0]["hasPassword"])

    def test_renaming_a_session_profile_keeps_its_memory_password_and_delete_drops_it(self):
        saved = self.store.vault_put({"kind": "ad", "scope": "192.0.2.5", "username": "da", "password": SECRET, "domainAdmin": True})
        self.store.vault_put({"id": saved["id"], "kind": "ad", "scope": "192.0.2.5", "name": "Yangi nom", "domainAdmin": True})
        self.assertEqual(self.store.vault_get(saved["id"])["password"], SECRET)
        self.assertTrue(self.store.vault_delete(saved["id"]))
        self.assertIsNone(self.store.vault_get(saved["id"]))
        self.assertNotIn(saved["id"], self.store._session_secrets)

    def test_explicit_opt_in_stores_the_password_encrypted(self):
        saved = self.store.vault_put({"kind": "ad", "scope": "192.0.2.5", "username": "da", "password": SECRET, "domainAdmin": True, "savePassword": True})
        self.assertEqual(saved["passwordStorage"], "vault")
        self.assertTrue(saved["hasPassword"])
        self.assertNotIn("password", saved)
        self.assertEqual(self.record(saved["id"])["password"], SECRET)  # decrypted record: stored in the vault
        self.store._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.assertNotIn(SECRET.encode(), (Path(self.directory.name) / "arkon.sqlite3").read_bytes())  # but encrypted on disk
        self.store.vault_release_session([saved["id"]])
        self.assertEqual(self.store.vault_get(saved["id"])["password"], SECRET)  # a release never touches a saved password
        self.assertNotIn(saved["id"], self.store._session_secrets)

    def test_opt_in_needs_a_password_and_is_for_domain_admin_only(self):
        with self.assertRaises(ValueError):
            self.store.vault_put({"kind": "ad", "scope": "192.0.2.5", "username": "da", "domainAdmin": True, "savePassword": True})
        with self.assertRaises(ValueError):
            self.store.vault_put({"kind": "ad", "scope": "192.0.2.5", "username": "reader", "password": "x", "savePassword": True})
        with self.assertRaises(ValueError):
            self.store.vault_put({"kind": "ad", "scope": "192.0.2.5", "username": "da", "password": "x", "domainAdmin": True, "savePassword": "yes"})

    def test_switching_between_the_two_modes_moves_the_password(self):
        saved = self.store.vault_put({"kind": "ad", "scope": "192.0.2.5", "username": "da", "password": SECRET, "domainAdmin": True, "savePassword": True})
        ident = saved["id"]
        again = self.store.vault_put({"id": ident, "kind": "ad", "scope": "192.0.2.5", "domainAdmin": True, "savePassword": False})
        self.assertEqual(again["passwordStorage"], "session")
        self.assertNotIn("password", self.record(ident))  # the saved password is dropped from the vault
        self.assertFalse(again["hasPassword"])
        self.store.vault_put({"id": ident, "kind": "ad", "scope": "192.0.2.5", "domainAdmin": True, "password": SECRET})
        self.assertEqual(self.store.vault_get(ident)["password"], SECRET)
        with self.assertRaises(ValueError):  # back to the vault needs the password in the same request
            self.store.vault_put({"id": ident, "kind": "ad", "scope": "192.0.2.5", "domainAdmin": True, "savePassword": True})
        back = self.store.vault_put({"id": ident, "kind": "ad", "scope": "192.0.2.5", "domainAdmin": True, "savePassword": True, "password": SECRET})
        self.assertEqual(back["passwordStorage"], "vault")
        self.assertNotIn(ident, self.store._session_secrets)

    def legacy(self, ident="cred-legacy", **extra):
        """A Domain Admin record as written before the opt-in existed: no ``savePassword`` key, the password in the encrypted vault."""
        record = {"id": ident, "kind": "ad", "scope": "192.0.2.5", "username": "da@example.local", "name": "Eski Domain Admin", "domainAdmin": True, "password": SECRET,
                  "createdAt": "2026-01-01T00:00:00+00:00", "updatedAt": "2026-01-01T00:00:00+00:00", **extra}
        with self.store._lock, self.store._db:
            self.store._put("vault", ident, record)
        return ident

    def test_a_legacy_record_with_a_saved_password_is_still_a_saved_password(self):
        ident = self.legacy()
        self.assertEqual(self.store.vault_get(ident)["password"], SECRET)  # the engine still gets it
        listed = self.store.vault_list()[0]
        self.assertEqual((listed["hasPassword"], listed["passwordStorage"]), (True, "vault"))
        self.assertNotIn("password", listed)
        self.assertNotIn(SECRET, json.dumps(listed))
        self.assertNotIn(ident, self.store._session_secrets)
        self.store.vault_release_session([ident])  # a release never touches a vault password
        self.assertEqual(self.store.vault_get(ident)["password"], SECRET)

    def test_editing_a_legacy_record_without_a_password_keeps_the_stored_password(self):
        ident = self.legacy()
        saved = self.store.vault_put({"id": ident, "kind": "ad", "scope": "192.0.2.5", "name": "Yangi nom", "domainAdmin": True}, actor="admin")
        self.assertEqual((saved["passwordStorage"], saved["hasPassword"], saved["savePassword"]), ("vault", True, True))
        self.assertEqual(self.record(ident)["password"], SECRET)
        self.assertEqual(self.store.vault_get(ident)["password"], SECRET)
        self.assertEqual(self.store.vault_get(ident)["name"], "Yangi nom")
        updated = [event for event in self.store.list_events() if event.get("action") == "credential.updated"]
        self.assertEqual(len(updated), 1)
        details = updated[0].get("details") or {}
        self.assertEqual((details.get("legacySavedPassword"), details.get("passwordStorage")), (True, "vault"))
        self.assertNotIn(SECRET, json.dumps(updated))

    def test_editing_a_legacy_record_with_a_new_password_replaces_it_in_the_vault(self):
        ident = self.legacy()
        saved = self.store.vault_put({"id": ident, "kind": "ad", "scope": "192.0.2.5", "domainAdmin": True, "password": SECRET + "-yangi"})
        self.assertEqual(saved["passwordStorage"], "vault")
        self.assertEqual(self.store.vault_get(ident)["password"], SECRET + "-yangi")
        self.assertNotIn(ident, self.store._session_secrets)

    def test_a_legacy_record_moves_to_memory_only_by_an_explicit_choice(self):
        ident = self.legacy()
        saved = self.store.vault_put({"id": ident, "kind": "ad", "scope": "192.0.2.5", "domainAdmin": True, "savePassword": False})
        self.assertEqual((saved["passwordStorage"], saved["hasPassword"]), ("session", False))
        self.assertNotIn("password", self.record(ident))
        self.assertNotIn("password", self.store.vault_get(ident))

    def test_a_legacy_record_without_any_password_follows_the_new_default(self):
        ident = self.legacy("cred-legacy-empty", password=None)
        self.assertNotIn("password", self.store.vault_get(ident) or {})
        self.assertEqual(self.store.vault_list()[0]["passwordStorage"], "session")
        saved = self.store.vault_put({"id": ident, "kind": "ad", "scope": "192.0.2.5", "domainAdmin": True, "password": SECRET})
        self.assertEqual(saved["passwordStorage"], "session")
        self.assertNotIn("password", self.record(ident))
        self.assertEqual(self.store.vault_get(ident)["password"], SECRET)

    def test_an_ordinary_credential_made_domain_admin_follows_the_new_default(self):
        saved = self.store.vault_put({"kind": "ad", "scope": "192.0.2.5", "username": "reader", "password": "Oddiy-parol-1!"})
        upgraded = self.store.vault_put({"id": saved["id"], "kind": "ad", "scope": "192.0.2.5", "domainAdmin": True})
        self.assertEqual(upgraded["passwordStorage"], "session")
        self.assertNotIn("password", self.record(saved["id"]))

    def test_ordinary_credentials_are_unchanged(self):
        saved = self.store.vault_put({"kind": "ad", "scope": "192.0.2.5", "username": "reader", "password": "Oddiy-parol-1!"})
        self.assertEqual(saved["passwordStorage"], "vault")
        self.assertNotIn("savePassword", saved)
        self.assertEqual(self.record(saved["id"])["password"], "Oddiy-parol-1!")
        windows = self.store.vault_put({"kind": "windows", "scope": "192.0.2.6", "username": "reader", "password": "Oddiy-parol-2!"})
        self.assertEqual(windows["passwordStorage"], "vault")


class SessionOnlyAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.client = TestClient(create_app(self.tmp.name, allow_test_host=True))
        self.client.__enter__()
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        response = self.post("/api/setup", {"username": "admin", "password": DATA_PASSWORD})
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = response.json()["csrf"]

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.tmp.cleanup()

    def post(self, path, value):
        return self.client.post(path, json=value, headers={"X-CSRF-Token": self.csrf})

    def run_audit(self, credential_id):
        expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        # SEC-08: a Domain Admin profile is only used after the operator typed their own password again
        response = self.post("/api/audits", {"scope": "127.0.0.1", "ports": [1], "timeoutMs": 200, "concurrency": 1, "collectorTimeoutMs": 2000,
                                             "credentialIds": [credential_id], "authorization": {"confirmed": True, "expiresAt": expires},
                                             "reauthentication": {"password": DATA_PASSWORD}})
        self.assertEqual(response.status_code, 200, response.text)
        ident = response.json()["auditId"]
        end = time.monotonic() + 20
        run = {}
        while time.monotonic() < end:
            run = self.client.get("/api/audits/" + ident).json()
            if run.get("complete"):
                break
            time.sleep(.05)
        self.assertTrue(run.get("complete"), run)
        return ident, run

    def test_session_only_password_reaches_neither_disk_snapshot_nor_exports_and_is_released(self):
        created = self.post("/api/vault", {"kind": "ad", "scope": "127.0.0.1", "username": "da@example.local", "password": SECRET, "domainAdmin": True,
                                           "expectedHostname": "dc.example.local"})
        self.assertEqual(created.status_code, 200, created.text)
        self.assertEqual(created.json()["passwordStorage"], "session")
        self.assertNotIn(SECRET, created.text)
        ident = created.json()["id"]
        listed = self.client.get("/api/vault")
        self.assertNotIn(SECRET, listed.text)
        audit_id, run = self.run_audit(ident)
        self.assertNotIn(SECRET, json.dumps(run))
        for fmt in ("html", "json", "csv"):
            report = self.client.get(f"/api/audits/{audit_id}/report?format={fmt}")
            self.assertEqual(report.status_code, 200, fmt)
            self.assertNotIn(SECRET, report.text, fmt)
        self.assertNotIn(SECRET, self.client.get("/api/logs").text)
        # the audit that used the profile has ended: the password is forgotten, the profile stays, the next audit needs the password again
        after = self.client.get("/api/vault").json()["items"][0]
        self.assertFalse(after["hasPassword"])
        self.assertEqual(after["passwordStorage"], "session")
        second_id, second = self.run_audit(ident)
        warnings = [event["message"] for event in second.get("events", []) if event.get("type") == "warning"]
        self.assertTrue(any("Domain Admin" in text and "sessiyada yo‘q" in text for text in warnings), warnings)
        for path in Path(self.tmp.name).rglob("*"):
            if path.is_file():
                self.assertNotIn(SECRET.encode(), path.read_bytes())

    def test_opt_in_password_stays_available_for_later_audits(self):
        created = self.post("/api/vault", {"kind": "ad", "scope": "127.0.0.1", "username": "da@example.local", "password": SECRET, "domainAdmin": True,
                                           "savePassword": True, "expectedHostname": "dc.example.local"})
        self.assertEqual(created.status_code, 200, created.text)
        self.assertEqual(created.json()["passwordStorage"], "vault")
        audit_id, run = self.run_audit(created.json()["id"])
        self.assertNotIn(SECRET, json.dumps(run))
        self.assertNotIn(SECRET, self.client.get(f"/api/audits/{audit_id}/report?format=json").text)
        after = self.client.get("/api/vault").json()["items"][0]
        self.assertTrue(after["hasPassword"])
        self.assertEqual(after["passwordStorage"], "vault")
        for path in Path(self.tmp.name).rglob("*"):
            if path.is_file():
                self.assertNotIn(SECRET.encode(), path.read_bytes())


if __name__ == "__main__":
    unittest.main()
