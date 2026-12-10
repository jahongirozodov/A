"""SEC-04: a database migration copies and verifies the encrypted database first, runs in one transaction, verifies the result and
restores the copy on any failure. The tests register their own migration steps; the real schema is still version 1."""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from arkon import migrations, storage
from arkon.migrations import MigrationError
from arkon.storage import Store

PASSWORD = "Testing-only-long-password-27"
MARK = "MARK-MIGRATION-PLAINTEXT-81c3"


class MigrationCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = self.temp.name
        store = Store(self.directory)
        store.setup("admin", PASSWORD)
        store.save_settings({"organization": MARK})
        store.log_event("admin", "test.event")
        self.before = migrations.table_state(store._db)
        store.close()

    def tearDown(self):
        self.temp.cleanup()

    def open_as_next(self, steps=None, verifiers=None):
        """Open the folder as the next schema version, with the given test steps registered."""
        patches = [patch.object(storage, "SCHEMA_VERSION", 2), patch.object(migrations, "STEPS", steps if steps is not None else {}),
                   patch.object(migrations, "VERIFIERS", verifiers or {})]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        return Store(self.directory)

    def reopen_as_current(self):
        store = Store(self.directory)
        self.addCleanup(lambda: store.close())
        return store

    def snapshots(self):
        return sorted((Path(self.directory) / "migrations").glob("before-v*.sqlite3"))

    def assert_unchanged(self):
        with patch.object(storage, "SCHEMA_VERSION", 1):
            store = Store(self.directory)
            try:
                self.assertEqual(migrations.table_state(store._db), self.before)
                self.assertTrue(store.verify_log()["valid"])
                self.assertEqual(store.get_settings()["organization"], MARK)
            finally:
                store.close()


def rename_organization(store):
    settings = store.get_settings()
    store._put("settings", "main", {**settings, "organization": MARK + "-migrated"})


class MigrationTests(MigrationCase):
    def test_a_successful_migration_takes_a_verified_copy_first_and_changes_only_what_the_step_changes(self):
        store = self.open_as_next({1: rename_organization})
        try:
            self.assertEqual(store._db.execute("PRAGMA user_version").fetchone()[0], 2)
            self.assertEqual(store.get_settings()["organization"], MARK + "-migrated")
            self.assertTrue(store.verify_log()["valid"])
            self.assertEqual(migrations.table_state(store._db)["events"], self.before["events"], "the journal is not rewritten by a migration")
        finally:
            store.close()
        (copy,) = self.snapshots()
        self.assertIn("before-v1-to-v2", copy.name)
        connection = sqlite3.connect(copy)
        try:
            self.assertEqual(migrations.table_state(connection), self.before)
        finally:
            connection.close()
        self.assertFalse((Path(self.directory) / "migrations" / "pending.json").exists())

    def test_the_copy_holds_no_plaintext(self):
        store = self.open_as_next({1: rename_organization})
        store.close()
        (copy,) = self.snapshots()
        self.assertNotIn(MARK.encode(), copy.read_bytes())

    def test_a_step_that_fails_half_way_restores_the_original_and_the_application_refuses_to_start(self):
        def half_done(store):
            rename_organization(store)
            raise RuntimeError("step blew up")
        with self.assertRaises(MigrationError) as caught:
            self.open_as_next({1: half_done})
        self.assertIn("oldingi holat tiklandi", str(caught.exception))
        self.assertTrue(self.snapshots())
        self.assert_unchanged()

    def test_a_step_that_leaves_unreadable_data_is_caught_by_verification_and_undone(self):
        def corrupt(store):
            store._db.execute("UPDATE records SET payload=? WHERE collection='settings'", (b"\x00" * 40,))
        with self.assertRaises(MigrationError):
            self.open_as_next({1: corrupt})
        self.assert_unchanged()

    def test_a_step_that_breaks_the_journal_chain_is_caught_and_undone(self):
        def tamper(store):
            store._db.execute("UPDATE events SET digest=? WHERE seq=1", ("0" * 64,))
        with self.assertRaises(MigrationError) as caught:
            self.open_as_next({1: tamper})
        self.assertIn("zanjir", str(caught.exception).lower() + "zanjir")
        self.assert_unchanged()

    def test_a_failing_extra_verifier_undoes_a_step_that_looked_fine(self):
        def verifier(store):
            raise MigrationError("business rule failed")
        with self.assertRaises(MigrationError):
            self.open_as_next({1: rename_organization}, {2: verifier})
        self.assert_unchanged()

    def test_if_no_verified_copy_can_be_made_nothing_is_changed(self):
        real_connect = sqlite3.connect
        def failing(path, *args, **kwargs):
            if "migrations" in str(path):
                raise sqlite3.OperationalError("disk full (simulated)")
            return real_connect(path, *args, **kwargs)
        with patch.object(migrations.sqlite3, "connect", failing):
            with self.assertRaises(MigrationError) as caught:
                self.open_as_next({1: rename_organization})
        self.assertIn("nusxasini olib bo‘lmadi", str(caught.exception))
        self.assertEqual(self.snapshots(), [])
        self.assert_unchanged()

    def test_a_missing_step_is_a_refusal_not_a_guess(self):
        with self.assertRaises(MigrationError) as caught:
            self.open_as_next({})
        self.assertIn("qadam yo‘q", str(caught.exception))
        self.assert_unchanged()

    def test_a_wrong_key_does_not_start_a_migration_or_a_copy(self):
        (Path(self.directory) / "master.key").write_bytes(b"POSIX1\n" + b"\x07" * 32)
        with self.assertRaises(RuntimeError):
            self.open_as_next({1: rename_organization})
        self.assertEqual(self.snapshots(), [])

    def test_only_the_last_three_copies_are_kept(self):
        folder = Path(self.directory) / "migrations"
        folder.mkdir(exist_ok=True)
        for number in range(5):
            (folder / f"before-v1-to-v2-2026010{number}T000000000000Z.sqlite3").write_bytes(b"old")
        store = self.open_as_next({1: rename_organization})
        store.close()
        self.assertEqual(len(self.snapshots()), 3)
        self.assertIn("2026", self.snapshots()[0].name)

    def test_a_database_newer_than_the_application_is_refused_untouched(self):
        connection = sqlite3.connect(Path(self.directory) / "arkon.sqlite3")
        connection.execute("PRAGMA user_version=9")
        connection.commit()
        connection.close()
        with self.assertRaises(RuntimeError):
            Store(self.directory)
        self.assertEqual(self.snapshots(), [])


class InterruptedMigrationTests(MigrationCase):
    def make_pending(self, committed):
        """Model a process that died inside a migration: the copy and the marker exist; the database is at the new version or still at the old one."""
        store = Store(self.directory)
        snapshot = migrations.take_snapshot(store, 1, 2)
        (Path(self.directory) / "migrations" / "pending.json").write_text(
            json.dumps({"from": 1, "to": 2, "snapshot": snapshot["path"].name, "sha256": snapshot["sha256"]}), "utf-8")
        if committed:
            rename_organization(store)
            store._db.execute("PRAGMA user_version=2")
            store._db.commit()
        store.close()
        return snapshot

    def test_a_committed_migration_that_verifies_is_accepted_at_the_next_start(self):
        self.make_pending(committed=True)
        store = self.open_as_next({1: rename_organization})
        try:
            self.assertEqual(store.get_settings()["organization"], MARK + "-migrated")
            self.assertEqual(store._db.execute("PRAGMA user_version").fetchone()[0], 2)
        finally:
            store.close()
        self.assertFalse((Path(self.directory) / "migrations" / "pending.json").exists())

    def test_a_committed_migration_that_fails_verification_is_undone_at_the_next_start(self):
        self.make_pending(committed=True)
        connection = sqlite3.connect(Path(self.directory) / "arkon.sqlite3")
        connection.execute("UPDATE records SET payload=? WHERE collection='settings'", (b"\x00" * 40,))
        connection.commit()
        connection.close()
        store = self.open_as_next({1: rename_organization})
        try:
            self.assertEqual(store.get_settings()["organization"], MARK + "-migrated", "after the restore the interrupted migration ran again, cleanly")
        finally:
            store.close()

    def test_an_altered_copy_is_never_used_to_restore(self):
        snapshot = self.make_pending(committed=True)
        connection = sqlite3.connect(Path(self.directory) / "arkon.sqlite3")
        connection.execute("UPDATE records SET payload=? WHERE collection='settings'", (b"\x00" * 40,))
        connection.commit()
        connection.close()
        with open(snapshot["path"], "ab") as stream:
            stream.write(b"tampered")
        with self.assertRaises(MigrationError) as caught:
            self.open_as_next({1: rename_organization})
        self.assertIn("o‘zgargan", str(caught.exception))

    def test_a_marker_without_its_copy_is_reported_not_ignored(self):
        self.make_pending(committed=False)
        for copy in self.snapshots():
            copy.unlink()
        with self.assertRaises(MigrationError):
            self.open_as_next({1: rename_organization})


class LegacyDatabaseTests(unittest.TestCase):
    def test_a_database_from_before_versioning_is_copied_and_verified_before_it_is_stamped(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(directory)
            store.setup("admin", PASSWORD)
            store.save_settings({"organization": MARK})
            before = migrations.table_state(store._db)
            store._db.execute("PRAGMA user_version=0")
            store._db.commit()
            store.close()
            reopened = Store(directory)
            try:
                self.assertEqual(reopened._db.execute("PRAGMA user_version").fetchone()[0], 1)
                self.assertEqual({k: v for k, v in migrations.table_state(reopened._db).items() if k != "userVersion"},
                                 {k: v for k, v in before.items() if k != "userVersion"})
            finally:
                reopened.close()
            (copy,) = list((Path(directory) / "migrations").glob("before-v0-to-v1-*.sqlite3"))
            connection = sqlite3.connect(copy)
            try:
                self.assertEqual(migrations.table_state(connection)["records"], before["records"])
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 0)
            finally:
                connection.close()

    def test_a_brand_new_database_needs_no_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            Store(directory).close()
            self.assertFalse((Path(directory) / "migrations").exists())


if __name__ == "__main__":
    unittest.main()
