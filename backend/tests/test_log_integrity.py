"""SEC-15: the audit journal is tamper-evident. Chain verification, sealed checkpoints, truncation detection, no silent repair."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from arkon.api import create_app
from arkon.storage import CHECKPOINT_SCHEMA, Store

DATA_PASSWORD = "Sinov-parol-2026!"


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.store = Store(self.directory.name)
        for number in range(6):
            self.store.log_event("admin", "test.event", f"ref-{number}", {"n": number})

    def tearDown(self):
        self.store.close()
        self.directory.cleanup()

    def rows(self):
        return self.store._db.execute("SELECT seq,previous,digest FROM events ORDER BY seq").fetchall()

    def test_intact_chain_is_valid_and_states_its_limit(self):
        state = self.store.verify_log()
        self.assertTrue(state["valid"])
        self.assertTrue(state["chainValid"])
        self.assertEqual(state["count"], 6)
        self.assertNotIn("checkpoint", state)
        self.assertIn("nazorat nuqtasi", state["limitation"])

    def test_altered_middle_event_is_found_at_its_position_and_not_repaired(self):
        before = self.rows()
        with self.store._db:
            self.store._db.execute("UPDATE events SET digest=? WHERE seq=3", ("f" * 64,))
        state = self.store.verify_log()
        self.assertFalse(state["valid"])
        self.assertEqual((state["brokenIndex"], state["reason"], state["count"]), (3, "digest", 2))
        # asking again changes nothing: verification never rewrites the journal
        self.assertEqual(self.store.verify_log()["brokenIndex"], 3)
        changed = [row for row in self.rows() if row not in before]
        self.assertEqual([row[0] for row in changed], [3])

    def test_replaced_payload_and_broken_link_and_missing_row_are_each_detected(self):
        with self.store._db:
            self.store._db.execute("UPDATE events SET payload=? WHERE seq=2", (b"x" * 40,))
        state = self.store.verify_log()
        self.assertEqual((state["valid"], state["brokenIndex"], state["reason"]), (False, 2, "payload"))
        self.tearDown()
        self.setUp()
        with self.store._db:
            self.store._db.execute("UPDATE events SET previous=? WHERE seq=4", ("a" * 64,))
        state = self.store.verify_log()
        self.assertEqual((state["valid"], state["brokenIndex"], state["reason"]), (False, 4, "previous"))
        self.tearDown()
        self.setUp()
        with self.store._db:
            self.store._db.execute("DELETE FROM events WHERE seq=3")
        state = self.store.verify_log()
        self.assertEqual((state["valid"], state["brokenIndex"], state["reason"]), (False, 3, "gap"))

    def test_tail_removal_is_invisible_without_a_checkpoint_and_found_with_one(self):
        checkpoint = self.store.log_checkpoint("admin")
        self.assertEqual(checkpoint["schema"], CHECKPOINT_SCHEMA)
        total = self.store.verify_log()["count"]
        self.assertEqual(checkpoint["count"], total)
        with self.store._db:
            self.store._db.execute("DELETE FROM events WHERE seq>?", (total - 3,))
        plain = self.store.verify_log()
        self.assertTrue(plain["valid"], "a shorter honest-looking chain cannot be told apart without a checkpoint (documented limit)")
        checked = self.store.verify_log(checkpoint)
        self.assertFalse(checked["valid"])
        self.assertTrue(checked["chainValid"])
        self.assertEqual(checked["checkpoint"]["status"], "truncated")
        self.assertEqual(checked["checkpoint"]["checkpointCount"], total)

    def test_checkpoint_matches_then_extends_when_the_journal_grows_honestly(self):
        checkpoint = self.store.log_checkpoint("admin")
        first = self.store.verify_log(checkpoint)
        self.assertTrue(first["valid"])
        self.assertEqual(first["checkpoint"]["status"], "match")
        self.store.log_event("admin", "test.later")
        second = self.store.verify_log(checkpoint)
        self.assertTrue(second["valid"])
        self.assertEqual(second["checkpoint"]["status"], "extended")

    def test_rewritten_past_is_found_even_when_the_chain_is_recomputed_up_to_the_end(self):
        checkpoint = self.store.log_checkpoint("admin")
        import hashlib
        import hmac
        from arkon.storage import canonical
        # An attacker without the key cannot recompute the HMAC chain. Simulate the worst case anyway: someone who can (the key leaked)
        # rewrites an early event and recomputes every later digest; the checkpoint head still no longer matches.
        store = self.store
        with store._db:
            previous = "0" * 64
            for seq, payload in store._db.execute("SELECT seq,payload FROM events ORDER BY seq").fetchall():
                record = store._decode("events", str(seq), payload)
                if seq == 2:
                    record["reference"] = "rewritten"
                digest = hmac.new(store._key, previous.encode() + canonical(record), hashlib.sha256).hexdigest()
                store._db.execute("UPDATE events SET payload=?,previous=?,digest=? WHERE seq=?", (store._encode("events", str(seq), record), previous, digest, seq))
                previous = digest
        plain = store.verify_log()
        self.assertTrue(plain["valid"], "the recomputed chain is internally consistent")
        checked = store.verify_log(checkpoint)
        self.assertFalse(checked["valid"])
        self.assertEqual(checked["checkpoint"]["status"], "rewritten")

    def test_checkpoint_of_another_installation_or_with_a_forged_seal_is_not_trusted(self):
        checkpoint = self.store.log_checkpoint("admin")
        with tempfile.TemporaryDirectory() as other_directory:
            other = Store(other_directory)
            try:
                self.assertEqual(other.verify_log(checkpoint)["checkpoint"]["status"], "foreign")
                self.assertFalse(other.verify_log(checkpoint)["valid"])
            finally:
                other.close()
        forged = {**checkpoint, "count": checkpoint["count"] + 100}
        state = self.store.verify_log(forged)
        self.assertEqual(state["checkpoint"]["status"], "invalid")
        self.assertFalse(state["valid"])

    def test_malformed_checkpoints_are_invalid_never_a_pass(self):
        for bad in ({}, {"schema": "x"}, {**self.store.log_checkpoint("admin"), "head": "short"},
                    {**self.store.log_checkpoint("admin"), "count": "7"}, {**self.store.log_checkpoint("admin"), "count": True},
                    {**self.store.log_checkpoint("admin"), "seal": 5}, {**self.store.log_checkpoint("admin"), "schema": "arkon-log-checkpoint-9"}):
            state = self.store.verify_log(bad)
            self.assertFalse(state["valid"], bad)
            self.assertEqual(state["checkpoint"]["status"], "invalid", bad)

    def test_a_checkpoint_with_text_the_seal_cannot_hold_is_invalid_and_never_an_error(self):
        honest = self.store.log_checkpoint("admin")
        damaged = {"non-ASCII installation": {"installation": "é"}, "non-ASCII seal": {"seal": "é" * 64}, "non-ASCII head": {"head": "é" * 64},
                   "lone surrogate in the seal": {"seal": "\ud800" * 64}, "lone surrogate in the installation": {"installation": "\ud800" * 16},
                   "lone surrogate in createdAt": {"createdAt": "\ud800"}, "NaN createdAt": {"createdAt": float("nan")}, "infinite createdAt": {"createdAt": float("inf")},
                   "object createdAt": {"createdAt": {"a": [1]}}, "number algorithm": {"algorithm": 7}, "bytes seal": {"seal": b"abc"},
                   "upper-case seal": {"seal": honest["seal"].upper()}, "short installation": {"installation": honest["installation"][:8]},
                   "huge count": {"count": 10 ** 5000}, "changed algorithm": {"algorithm": "x"}}
        for name, change in damaged.items():
            state = self.store.verify_log({**honest, **change})
            self.assertFalse(state["valid"], name)
            self.assertEqual(state["checkpoint"]["status"], "invalid", name)
            self.assertTrue(state["chainValid"], name + ": the chain itself is intact, only the file is damaged")
        self.assertTrue(self.store.verify_log(honest)["valid"], "the honest file is still accepted")

    def test_a_journal_row_with_non_text_in_its_digest_is_a_broken_chain_not_an_error(self):
        for damaged in ("é" * 64, 7, b"\xff\xfe"):
            with self.store._db:
                self.store._db.execute("UPDATE events SET digest=? WHERE seq=3", (damaged,))
            state = self.store.verify_log()
            self.assertFalse(state["valid"], repr(damaged))
            self.assertEqual((state["brokenIndex"], state["reason"]), (3, "digest"), repr(damaged))

    def test_a_broken_journal_refuses_to_issue_a_checkpoint_and_to_back_up(self):
        with self.store._db:
            self.store._db.execute("UPDATE events SET digest=? WHERE seq=2", ("0" * 64,))
        with self.assertRaises(RuntimeError):
            self.store.log_checkpoint("admin")
        self.store.create_user("admin", DATA_PASSWORD, "admin", "test")
        with self.assertRaises(RuntimeError):
            self.store.backup("Zaxira-parol-2026!")
        self.assertFalse(self.store.verify_log()["valid"], "still broken: nothing repaired it")

    def test_checkpoint_carries_no_journal_content_and_no_key(self):
        self.store.log_event("admin", "test.secret", "token=abcdefghijklmnop")
        checkpoint = self.store.log_checkpoint("admin")
        text = json.dumps(checkpoint)
        self.assertNotIn("abcdefghijklmnop", text)
        self.assertNotIn(self.store._key.hex(), text)
        self.assertEqual(set(checkpoint), {"schema", "createdAt", "count", "head", "algorithm", "installation", "seal"})


class JournalApiTests(unittest.TestCase):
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

    def test_verify_endpoint_reports_chain_and_checkpoint_and_needs_a_session_and_csrf(self):
        plain = self.post("/api/logs/verify", {})
        self.assertEqual(plain.status_code, 200, plain.text)
        self.assertTrue(plain.json()["valid"])
        self.assertEqual(self.client.post("/api/logs/verify", json={}).status_code, 403)
        saved = self.post("/api/logs/checkpoint", {})
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertIn("attachment", saved.headers["content-disposition"])
        checkpoint = saved.json()
        self.assertEqual(checkpoint["schema"], CHECKPOINT_SCHEMA)
        checked = self.post("/api/logs/verify", {"checkpoint": checkpoint})
        self.assertEqual(checked.json()["checkpoint"]["status"], "match")
        self.assertTrue(checked.json()["valid"])
        self.assertEqual(self.post("/api/logs/verify", {"checkpoint": "x"}).status_code, 400)

    def test_a_damaged_checkpoint_file_is_answered_as_invalid_not_as_an_internal_error(self):
        checkpoint = self.post("/api/logs/checkpoint", {}).json()
        for change in ({"installation": "é"}, {"seal": "é" * 64}, {"head": "é" * 64}, {"algorithm": ["x"]}):
            response = self.post("/api/logs/verify", {"checkpoint": {**checkpoint, **change}})
            self.assertEqual(response.status_code, 200, (change, response.text))
            self.assertFalse(response.json()["valid"], change)
            self.assertEqual(response.json()["checkpoint"]["status"], "invalid", change)
            self.assertTrue(response.json()["chainValid"], change)
        # A file can carry text that is valid JSON but not valid Unicode (a lone surrogate escape) or a number strict parsers refuse (NaN): the same verdict.
        for fragment in ('"createdAt": "\\ud800"', '"seal": "\\ud800\\ud800"', '"installation": "\\ud800"', '"createdAt": NaN', '"createdAt": Infinity'):
            raw = json.dumps({"checkpoint": {**checkpoint, "@@": 0}}).replace('"@@": 0', fragment)
            response = self.client.post("/api/logs/verify", content=raw.encode("ascii"), headers={"X-CSRF-Token": self.csrf, "Content-Type": "application/json"})
            self.assertEqual(response.status_code, 200, (fragment, response.text))
            self.assertEqual(response.json()["checkpoint"]["status"], "invalid", fragment)
            self.assertFalse(response.json()["valid"], fragment)
        self.assertTrue(self.post("/api/logs/verify", {"checkpoint": checkpoint}).json()["valid"])

    def test_journal_shows_a_broken_chain_and_the_api_does_not_repair_it(self):
        self.assertTrue(self.client.get("/api/logs").json()["integrity"]["valid"])
        store = self.client.app.state.arkon.store
        with store._db:
            store._db.execute("UPDATE events SET digest=? WHERE seq=1", ("e" * 64,))
        first = self.client.get("/api/logs").json()["integrity"]
        self.assertFalse(first["valid"])
        self.assertEqual(first["brokenIndex"], 1)
        again = self.post("/api/logs/verify", {}).json()
        self.assertFalse(again["valid"])
        self.assertEqual(self.post("/api/logs/checkpoint", {}).status_code, 409)
        self.assertFalse(self.client.get("/api/logs").json()["integrity"]["valid"])

    def test_checkpoint_endpoint_is_for_administrators_only(self):
        self.assertEqual(self.client.post("/api/logs/checkpoint", json={}).status_code, 403)
        created = self.post("/api/users", {"username": "viewer1", "password": "Korish-parol-2026!", "role": "viewer"})
        self.assertEqual(created.status_code, 200, created.text)
        with TestClient(self.client.app) as other:
            csrf = other.get("/api/bootstrap").json()["csrf"]
            login = other.post("/api/login", json={"username": "viewer1", "password": "Korish-parol-2026!"}, headers={"X-CSRF-Token": csrf})
            self.assertEqual(login.status_code, 200, login.text)
            csrf = login.json()["csrf"]
            self.assertEqual(other.post("/api/logs/checkpoint", json={}, headers={"X-CSRF-Token": csrf}).status_code, 403)
            self.assertEqual(other.post("/api/logs/verify", json={}, headers={"X-CSRF-Token": csrf}).status_code, 403)


if __name__ == "__main__":
    unittest.main()
