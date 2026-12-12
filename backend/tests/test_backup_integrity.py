"""SEC-05: the local database and the backups are encrypted, and a restore proves the backup is whole before touching live data.

The tests read the real files on disk (database, write-ahead log, key file, backup blob) looking for plaintext secrets and evidence."""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import hashlib
import secrets

from arkon import storage
from arkon.storage import BACKUP_MAGIC, Store, backup_manifest, canonical

PASSWORD = "Testing-only-long-password-27"
BACKUP_PASSWORD = "Zaxira-uchun-uzun-parol-55"
MARK_PASSWORD = "MARK-VAULT-PASSWORD-7f3a91"
MARK_KEY = "MARK-PRIVATE-KEY-BODY-c04d52"
MARK_EVIDENCE = "MARK-EVIDENCE-TEXT-91be07"
MARK_EVENT = "MARK-EVENT-DETAIL-5d2210"
MARK_ORG = "MARK-ORGANIZATION-NAME-3e8a44"
MARKS = (MARK_PASSWORD, MARK_KEY, MARK_EVIDENCE, MARK_EVENT, MARK_ORG)


def snapshot(ident="audit-1"):
    return {"schemaVersion": "2.0", "auditId": ident, "source": "network", "demo": False, "scope": "192.0.2.0/24",
            "startedAt": "2026-01-01T00:00:00Z", "finishedAt": "2026-01-01T00:00:01Z", "resultStatus": "complete", "complete": True, "partial": False,
            "devices": [{"id": "host-1", "ip": "192.0.2.4", "name": "server", "type": "Server", "status": "checked", "source": "network",
                         "services": [{"port": 443, "protocol": "tcp", "name": "https"}], "checks": [], "findings": []}],
            "findings": [{"id": "finding-1", "ip": "192.0.2.4", "title": "TLS", "severity": "medium", "outcome": "finding",
                          "evidence": MARK_EVIDENCE, "recommendation": "Sertifikatni tekshiring"}],
            "coverage": {"planned": 1, "discovered": 1, "checked": 1, "limited": 0, "unreachable": 0, "pending": 0}}


def seal(data, password):
    """The same envelope Store.backup writes, for building deliberately damaged or old-format backups."""
    raw = canonical(data)
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, storage.PBKDF_ROUNDS)
    return BACKUP_MAGIC + salt + nonce + AESGCM(key).encrypt(nonce, raw, BACKUP_MAGIC + salt)


def unseal(blob, password):
    offset = len(BACKUP_MAGIC)
    salt, nonce = blob[offset:offset + 16], blob[offset + 16:offset + 28]
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, storage.PBKDF_ROUNDS)
    return json.loads(AESGCM(key).decrypt(nonce, blob[offset + 28:], BACKUP_MAGIC + salt))


class FilledStoreCase(unittest.TestCase):
    def setUp(self):
        self.patch = patch.object(storage, "PBKDF_ROUNDS", 2000)  # same value for sealing and opening; the real 600 000 is covered by test_storage_reports
        self.patch.start()
        self.directory = tempfile.TemporaryDirectory()
        self.store = Store(self.directory.name)
        self.store.setup("admin", PASSWORD)
        self.store.save_settings({"organization": MARK_ORG})
        self.store.vault_put({"kind": "windows", "scope": "192.0.2.6", "username": "reader", "password": MARK_PASSWORD})
        self.store.vault_put({"kind": "ssh", "scope": "192.0.2.7", "username": "ops", "privateKey": MARK_KEY})
        self.store.save_run(snapshot())
        self.store.log_event("admin", "test.event", "ref", {"note": MARK_EVENT})

    def tearDown(self):
        self.store.close()
        self.directory.cleanup()
        self.patch.stop()

    def disk_bytes(self):
        return {path.name: path.read_bytes() for path in Path(self.directory.name).rglob("*") if path.is_file()}


class EncryptionAtRestTests(FilledStoreCase):
    def assert_no_marks(self, name, data):
        for mark in MARKS:
            self.assertNotIn(mark.encode(), data, f"{name} holds the plaintext {mark}")

    def test_database_wal_and_shared_memory_files_hold_no_plaintext_even_before_a_checkpoint(self):
        files = self.disk_bytes()
        self.assertIn("arkon.sqlite3", files)
        for name, data in files.items():
            self.assert_no_marks(name, data)

    def test_database_after_checkpoint_and_the_key_file_hold_no_plaintext(self):
        self.store._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        files = self.disk_bytes()
        for name, data in files.items():
            self.assert_no_marks(name, data)
        self.assertIn("master.key", files)

    def test_every_stored_body_is_ciphertext_not_json(self):
        self.store._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        raw = sqlite3.connect(str(Path(self.directory.name) / "arkon.sqlite3"))
        try:
            bodies = [row[0] for row in raw.execute("SELECT payload FROM records")] + [row[0] for row in raw.execute("SELECT payload FROM events")]
        finally:
            raw.close()
        self.assertGreater(len(bodies), 5)
        for body in bodies:
            self.assertIsInstance(body, bytes)
            with self.assertRaises(ValueError):
                json.loads(body)

    def test_a_copy_of_the_database_without_the_key_cannot_be_opened(self):
        self.store._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        with tempfile.TemporaryDirectory() as stolen:
            (Path(stolen) / "arkon.sqlite3").write_bytes((Path(self.directory.name) / "arkon.sqlite3").read_bytes())
            with self.assertRaises(RuntimeError):
                Store(stolen)
            # with another key the database refuses to open: the bodies fail authentication instead of decrypting to garbage
            if os.name != "nt":
                (Path(stolen) / "master.key").write_bytes(b"POSIX1\n" + secrets.token_bytes(32))
                with self.assertRaises(RuntimeError):
                    Store(stolen)

    def test_a_body_moved_to_another_record_is_refused(self):
        rows = dict(self.store._db.execute("SELECT id,payload FROM records WHERE collection='runs'").fetchall())
        self.assertIn("audit-1", rows)
        with self.store._db:
            self.store._db.execute("INSERT INTO records(collection,id,payload,updated_at) VALUES('runs','audit-2',?,'2026-01-01')", (rows["audit-1"],))
        with self.assertRaises(RuntimeError):
            self.store.get_run("audit-2")

    @unittest.skipIf(os.name == "nt", "the 0600 file key is the Linux development variant")
    def test_linux_development_key_file_is_owner_only_and_marked_as_such(self):
        key_path = Path(self.directory.name) / "master.key"
        self.assertEqual(key_path.read_bytes()[:7], b"POSIX1\n")
        self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(Path(self.directory.name).stat().st_mode & 0o777, 0o700)

    @unittest.skipUnless(os.name == "nt", "DPAPI exists on Windows only")
    def test_windows_key_file_is_wrapped_by_dpapi(self):
        packed = (Path(self.directory.name) / "master.key").read_bytes()
        self.assertEqual(packed[:7], b"DPAPI1\n")
        self.assertNotIn(self.store._key, packed)


class BackupTests(FilledStoreCase):
    def test_backup_file_holds_no_plaintext_and_needs_its_password(self):
        blob = self.store.backup(BACKUP_PASSWORD)
        self.assertTrue(blob.startswith(BACKUP_MAGIC))
        for mark in MARKS:
            self.assertNotIn(mark.encode(), blob)
        self.assertNotIn(b"192.0.2.4", blob)
        self.assertNotIn(b"audit-1", blob)
        with self.assertRaises(InvalidTag):
            unseal(blob, "Boshqa-parol-uzun-55555")
        with tempfile.TemporaryDirectory() as other_directory:
            other = Store(other_directory)
            try:
                with self.assertRaises(ValueError):
                    other.restore("Boshqa-parol-uzun-55555", blob)
            finally:
                other.close()
        inner = unseal(blob, BACKUP_PASSWORD)
        # the plaintext exists only inside the envelope that the password opens, and it never carries the installation key
        self.assertNotIn(self.store._key.hex(), json.dumps(inner))
        self.assertIn("manifest", inner)

    def test_manifest_describes_the_content_and_a_good_restore_reports_it_verified(self):
        blob = self.store.backup(BACKUP_PASSWORD)
        inner = unseal(blob, BACKUP_PASSWORD)
        manifest = inner["manifest"]
        self.assertEqual(manifest["records"], len(inner["records"]))
        self.assertEqual(manifest["events"], len(inner["events"]))
        self.assertEqual(manifest, backup_manifest(inner["records"], inner["events"], inner["files"]))
        with tempfile.TemporaryDirectory() as other_directory:
            other = Store(other_directory)
            try:
                result = other.restore(BACKUP_PASSWORD, blob)
                self.assertTrue(result["manifestVerified"])
                self.assertEqual(result["events"], manifest["events"])
                self.assertTrue(other.verify_log()["valid"])
                self.assertEqual(other.get_run("audit-1")["findings"][0]["evidence"], MARK_EVIDENCE)
            finally:
                other.close()

    def corrupt_cases(self):
        inner = unseal(self.store.backup(BACKUP_PASSWORD), BACKUP_PASSWORD)
        def with_change(change):
            value = json.loads(json.dumps(inner))
            change(value)
            return value
        yield "a record removed", with_change(lambda v: v["records"].pop())
        yield "an event removed", with_change(lambda v: v["events"].pop())
        yield "an event altered", with_change(lambda v: v["events"][0].update(actor="someone-else"))
        yield "a record altered", with_change(lambda v: next(r for r in v["records"] if r["collection"] == "settings")["value"].update(organization="changed"))
        yield "the manifest count altered", with_change(lambda v: v["manifest"].update(records=v["manifest"]["records"] + 1))
        yield "the manifest hash altered", with_change(lambda v: v["manifest"].update(recordsSha256="0" * 64))
        yield "the manifest dropped to a non-object", with_change(lambda v: v.update(manifest="ok"))

    def test_a_backup_whose_manifest_disagrees_with_its_content_is_refused_and_changes_nothing(self):
        with tempfile.TemporaryDirectory() as other_directory:
            other = Store(other_directory)
            try:
                other.setup("existing", PASSWORD)
                other.save_settings({"organization": "Live data"})
                before = (other.verify_log()["count"], other.get_settings()["organization"])
                for label, data in self.corrupt_cases():
                    with self.subTest(label):
                        with self.assertRaises(ValueError) as caught:
                            other.restore(BACKUP_PASSWORD, seal(data, BACKUP_PASSWORD))
                        self.assertIn("yaxlitligi", str(caught.exception))
                        self.assertEqual((other.verify_log()["count"], other.get_settings()["organization"]), before)
                self.assertTrue(other.authenticate("existing", PASSWORD))
            finally:
                other.close()

    def test_an_older_backup_without_a_manifest_still_restores_but_is_not_called_verified(self):
        inner = unseal(self.store.backup(BACKUP_PASSWORD), BACKUP_PASSWORD)
        del inner["manifest"]
        with tempfile.TemporaryDirectory() as other_directory:
            other = Store(other_directory)
            try:
                result = other.restore(BACKUP_PASSWORD, seal(inner, BACKUP_PASSWORD))
                self.assertIs(result["manifestVerified"], False)
                self.assertTrue(other.verify_log()["valid"])
            finally:
                other.close()

    def test_truncated_flipped_and_foreign_files_are_refused(self):
        blob = self.store.backup(BACKUP_PASSWORD)
        with tempfile.TemporaryDirectory() as other_directory:
            other = Store(other_directory)
            try:
                for label, damaged in (("cut", blob[:-20]), ("flipped", blob[:60] + bytes([blob[60] ^ 1]) + blob[61:]), ("no magic", b"x" * 200),
                                       ("empty", b""), ("header only", blob[:len(BACKUP_MAGIC) + 20])):
                    with self.subTest(label):
                        with self.assertRaises(ValueError):
                            other.restore(BACKUP_PASSWORD, damaged)
                self.assertFalse(other.has_users(), "nothing was restored")
            finally:
                other.close()

    def test_a_failure_in_the_middle_of_a_restore_rolls_everything_back(self):
        blob = self.store.backup(BACKUP_PASSWORD)
        with tempfile.TemporaryDirectory() as other_directory:
            other = Store(other_directory)
            try:
                other.setup("existing", PASSWORD)
                other.save_settings({"organization": "Live data"})
                before = (other.verify_log()["count"], other.get_settings()["organization"])
                real_put = other._put
                calls = []
                def failing(collection, ident, value):
                    calls.append(ident)
                    if len(calls) == 4:
                        raise OSError("disk full (simulated)")
                    return real_put(collection, ident, value)
                with patch.object(other, "_put", side_effect=failing):
                    with self.assertRaises(OSError):
                        other.restore(BACKUP_PASSWORD, blob)
                self.assertEqual((other.verify_log()["count"], other.get_settings()["organization"]), before)
                self.assertTrue(other.verify_log()["valid"])
                self.assertTrue(other.authenticate("existing", PASSWORD))
            finally:
                other.close()

    def test_a_broken_journal_refuses_to_make_a_backup(self):
        with self.store._db:
            self.store._db.execute("UPDATE events SET digest=? WHERE seq=1", ("0" * 64,))
        with self.assertRaises(RuntimeError):
            self.store.backup(BACKUP_PASSWORD)

    def test_short_backup_password_is_refused(self):
        with self.assertRaises(ValueError):
            self.store.backup("short")


if __name__ == "__main__":
    unittest.main()
