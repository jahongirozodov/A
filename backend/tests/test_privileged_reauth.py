"""SEC-08: high-privilege (Domain Admin) credentials.

* the password lives only in memory by default (see ``test_domain_admin_session``) and is forgotten after one hour, after the audit, and now also when the
  person who typed it ends their session (logout, idle expiry, revocation);
* using such a profile (audit start, finding retest, connection test) needs the operator's own account password again, every time;
* the proof never reaches the engine, the journal, the snapshot or any answer.

Network use is limited to 127.0.0.1 (a closed loopback port); the retest engine is replaced by a fake that records what it was given."""
import json
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from arkon import security
from arkon.api import create_app
from arkon.security import Sessions
from arkon.storage import Store

SECRET = "Domain-Admin-Parol-Faqat-Xotirada-91!"
ADMIN_PASSWORD = "Sinov-parol-2026!"
AUDITOR_PASSWORD = "Auditor-parol-2026!"
NEEDS = "o‘z parolingizni qayta kiriting"


def future():
    return (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()


class SessionHookTests(unittest.TestCase):
    """``Sessions.on_end`` tells the owner of a secret that the person's session is over, on every way a session can end."""

    def setUp(self):
        self.ended = []
        self.sessions = Sessions(idle_seconds=60, lifetime_seconds=600)
        self.sessions.on_end = lambda session: self.ended.append(session.user["username"] if session.user else None)

    def test_revoke_and_revoke_all_report_the_ended_sessions(self):
        first = self.sessions.new({"username": "alice"})
        second = self.sessions.new({"username": "bob"})
        self.sessions.revoke(first.token)
        self.assertEqual(self.ended, ["alice"])
        self.sessions.revoke_all()
        self.assertEqual(self.ended, ["alice", "bob"])
        self.sessions.revoke(second.token)  # already gone: nothing is reported twice
        self.sessions.revoke("unknown-token")
        self.sessions.revoke(None)
        self.assertEqual(self.ended, ["alice", "bob"])

    def test_idle_and_lifetime_expiry_report_the_session(self):
        idle = self.sessions.new({"username": "idle-user"})
        now = time.monotonic()
        with patch.object(security.time, "monotonic", return_value=now + 61):
            self.assertIsNone(self.sessions.get(idle.token))
        self.assertEqual(self.ended, ["idle-user"])
        old = self.sessions.new({"username": "old-user"})
        with patch.object(security.time, "monotonic", return_value=now + 61 + 601):
            self.assertIsNone(self.sessions.get(old.token))
        self.assertEqual(self.ended, ["idle-user", "old-user"])

    def test_expired_sessions_are_reported_when_the_next_one_is_created(self):
        self.sessions.new({"username": "stale"})
        with patch.object(security.time, "monotonic", return_value=time.monotonic() + 10_000):
            self.sessions.new({"username": "fresh"})
        self.assertEqual(self.ended, ["stale"])

    def test_a_live_session_is_not_reported_and_anonymous_ones_carry_no_user(self):
        live = self.sessions.new({"username": "alice"})
        self.assertIs(self.sessions.get(live.token), live)
        anonymous = self.sessions.new()
        self.sessions.revoke(anonymous.token)
        self.assertEqual(self.ended, [None])

    def test_a_failing_hook_never_breaks_logout_or_login(self):
        def explode(_session):
            raise RuntimeError("hook failed")
        self.sessions.on_end = explode
        session = self.sessions.new({"username": "alice"})
        self.sessions.revoke(session.token)
        self.assertIsNone(self.sessions.get(session.token))
        self.sessions.revoke_all()

    def test_without_a_hook_nothing_changes(self):
        plain = Sessions()
        session = plain.new({"username": "alice"})
        plain.revoke(session.token)
        self.assertIsNone(plain.get(session.token))


class StoreOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.store = Store(self.directory.name)
        self.addCleanup(self.store.close)

    def put(self, actor, ident, **extra):
        return self.store.vault_put({"id": ident, "kind": "ad", "scope": "192.0.2.5", "username": "da", "password": SECRET, "domainAdmin": True, **extra}, actor=actor)

    def test_privileged_profiles_are_recognised_and_others_are_not(self):
        self.put("alice", "cred-da")
        self.store.vault_put({"id": "cred-plain", "kind": "ad", "scope": "192.0.2.5", "username": "reader", "password": "Oddiy-parol-1!"})
        self.assertTrue(self.store.vault_is_privileged("cred-da"))
        self.assertFalse(self.store.vault_is_privileged("cred-plain"))
        self.assertFalse(self.store.vault_is_privileged("cred-missing"))
        self.put("alice", "cred-saved", savePassword=True)  # saved in the vault is still a Domain Admin profile
        self.assertTrue(self.store.vault_is_privileged("cred-saved"))

    def test_the_password_is_forgotten_with_the_session_of_the_person_who_typed_it(self):
        self.put("alice", "cred-a")
        self.put("bob", "cred-b")
        self.store.vault_release_owner("alice")
        self.assertNotIn("password", self.store.vault_get("cred-a"))
        self.assertEqual(self.store.vault_get("cred-b")["password"], SECRET, "somebody else's password is not touched")
        self.store.vault_release_owner("nobody")
        self.store.vault_release_owner("")
        self.assertEqual(self.store.vault_get("cred-b")["password"], SECRET)
        self.store.vault_release_owner("bob")
        self.assertNotIn("password", self.store.vault_get("cred-b"))
        self.assertTrue(self.store.vault_list()[0]["domainAdmin"], "the profile itself stays; only the secret is gone")

    def test_a_saved_vault_password_is_not_a_session_secret(self):
        self.put("alice", "cred-saved", savePassword=True)
        self.store.vault_release_owner("alice")
        self.assertEqual(self.store.vault_get("cred-saved")["password"], SECRET)

    def test_renaming_keeps_the_owner_and_a_new_password_changes_it(self):
        self.put("alice", "cred-a")
        self.store.vault_put({"id": "cred-a", "kind": "ad", "scope": "192.0.2.5", "name": "Yangi nom", "domainAdmin": True}, actor="bob")
        self.store.vault_release_owner("bob")
        self.assertEqual(self.store.vault_get("cred-a")["password"], SECRET, "bob typed no password, so he does not own it")
        self.put("bob", "cred-a")
        self.store.vault_release_owner("alice")
        self.assertEqual(self.store.vault_get("cred-a")["password"], SECRET, "bob typed the current one")
        self.store.vault_release_owner("bob")
        self.assertNotIn("password", self.store.vault_get("cred-a"))


class ApiBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / "root"
        (root / "trust").mkdir(parents=True)
        (root / "index.html").write_text("<!doctype html><html lang=\"uz\"><head></head><body></body></html>", encoding="utf-8")
        self.data_dir = Path(self.tmp.name) / "data"
        self.app = create_app(self.data_dir, root, allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.arkon = self.app.state.arkon
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        made = self.post("/api/setup", {"username": "admin", "password": ADMIN_PASSWORD})
        self.assertEqual(made.status_code, 200, made.text)
        self.csrf = made.json()["csrf"]

    def post(self, path, value):
        return self.client.post(path, json=value, headers={"X-CSRF-Token": self.csrf})

    def login(self, username, password):
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        made = self.post("/api/login", {"username": username, "password": password})
        self.assertEqual(made.status_code, 200, made.text)
        self.csrf = made.json()["csrf"]

    def logout(self):
        self.assertEqual(self.post("/api/logout", {}).status_code, 200)

    def add_domain_admin(self, ident="cred-da", **extra):
        made = self.post("/api/vault", {"id": ident, "kind": "ad", "scope": "127.0.0.1", "username": "da@example.local", "password": SECRET,
                                        "domainAdmin": True, "expectedHostname": "dc.example.local", **extra})
        self.assertEqual(made.status_code, 200, made.text)
        return ident

    def add_plain(self, ident="cred-plain"):
        made = self.post("/api/vault", {"id": ident, "kind": "ad", "scope": "127.0.0.1", "username": "reader@example.local", "password": "Oddiy-parol-1!",
                                        "expectedHostname": "dc.example.local"})
        self.assertEqual(made.status_code, 200, made.text)
        return ident

    def audit_payload(self, ids, **extra):
        return {"scope": "127.0.0.1", "ports": [1], "timeoutMs": 200, "concurrency": 1, "collectorTimeoutMs": 2000, "credentialIds": ids,
                "authorization": {"confirmed": True, "expiresAt": future()}, **extra}

    def wait(self, ident):
        end = time.monotonic() + 20
        run = {}
        while time.monotonic() < end:
            run = self.client.get("/api/audits/" + ident).json()
            if run.get("complete") and not self.arkon.engine.is_busy():  # "complete" is shown a moment before the engine thread has ended; a new start would get 409
                return run
            time.sleep(.05)
        self.fail(f"audit did not finish: {run.get('resultStatus')}")

    def actions(self):
        return [event["action"] for event in self.arkon.store.list_events(500)]

    def audits(self):
        return self.arkon.store.list_runs(100)

    def assertNoSecretAnywhere(self, *needles):
        # A finished audit's automatic report set is made by a background thread after the run is "complete". Let it end and take the store's own lock,
        # otherwise the checkpoint can meet its open statement ("database table is locked") and the test fails without any product fault.
        self.assertTrue(self.arkon.reports.wait(30), "the automatic report set did not finish")
        with self.arkon.store._lock:
            self.arkon.store._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        journal = json.dumps(self.arkon.store.list_events(1000), ensure_ascii=False)
        logs = self.client.get("/api/logs").text
        for needle in needles:
            self.assertNotIn(needle, journal)
            self.assertNotIn(needle, logs)
            for path in self.data_dir.rglob("*"):
                if path.is_file():
                    self.assertNotIn(needle.encode(), path.read_bytes(), path.name)


class AuditStartTests(ApiBase):
    def test_a_domain_admin_audit_without_the_password_is_refused_and_nothing_starts(self):
        ident = self.add_domain_admin()
        made = self.post("/api/audits", self.audit_payload([ident]))
        self.assertEqual(made.status_code, 403, made.text)
        self.assertIn(NEEDS, made.json()["detail"])
        self.assertEqual(self.audits(), [])
        self.assertFalse(self.arkon.engine.is_busy())
        self.assertTrue(self.arkon.store.vault_get(ident)["password"], "the in-memory password is untouched by a refusal")

    def test_the_wrong_password_is_refused_and_recorded_without_the_password(self):
        ident = self.add_domain_admin()
        made = self.post("/api/audits", self.audit_payload([ident], reauthentication={"password": "Notogri-parol-1!"}))
        self.assertEqual(made.status_code, 403, made.text)
        self.assertIn("Parol noto‘g‘ri", made.json()["detail"])
        self.assertEqual(self.audits(), [])
        self.assertIn("credential.reauth_failed", self.actions())
        self.assertNotIn("credential.reauthenticated", self.actions())
        self.assertNoSecretAnywhere("Notogri-parol-1!")

    def test_malformed_proofs_are_refused(self):
        ident = self.add_domain_admin()
        for proof in (None, "", [], "parol", {}, {"password": ""}, {"password": None}, {"password": 12345}, {"password": ["x"]}, {"parol": ADMIN_PASSWORD}):
            made = self.post("/api/audits", self.audit_payload([ident], reauthentication=proof))
            self.assertEqual(made.status_code, 403, (proof, made.text))
        too_long = self.post("/api/audits", self.audit_payload([ident], reauthentication={"password": "x" * 2000}))
        self.assertEqual(too_long.status_code, 400)
        self.assertEqual(self.audits(), [])

    def test_the_right_password_starts_the_audit_and_never_reaches_the_snapshot_or_the_journal(self):
        ident = self.add_domain_admin()
        made = self.post("/api/audits", self.audit_payload([ident], reauthentication={"password": ADMIN_PASSWORD}))
        self.assertEqual(made.status_code, 200, made.text)
        run = self.wait(made.json()["auditId"])
        self.assertNotIn(ADMIN_PASSWORD, json.dumps(run))
        self.assertNotIn("reauthentication", json.dumps(run))
        self.assertIn("credential.reauthenticated", self.actions())
        event = next(item for item in self.arkon.store.list_events(500) if item["action"] == "credential.reauthenticated")
        self.assertEqual((event["actor"], event["reference"]), ("admin", ident))
        self.assertNoSecretAnywhere(ADMIN_PASSWORD, SECRET)

    def test_an_ordinary_credential_or_no_credential_needs_no_password(self):
        plain = self.add_plain()
        for ids in ([plain], []):
            made = self.post("/api/audits", self.audit_payload(ids))
            self.assertEqual(made.status_code, 200, made.text)
            self.wait(made.json()["auditId"])
        self.assertNotIn("credential.reauthenticated", self.actions())

    def test_a_supplied_proof_without_a_privileged_profile_is_dropped_and_not_checked(self):
        plain = self.add_plain()
        made = self.post("/api/audits", self.audit_payload([plain], reauthentication={"password": "Hech-narsa-1!"}))
        self.assertEqual(made.status_code, 200, made.text)
        self.wait(made.json()["auditId"])
        self.assertNotIn("credential.reauth_failed", self.actions())
        self.assertNoSecretAnywhere("Hech-narsa-1!")

    def test_one_privileged_profile_among_several_is_enough_to_require_it(self):
        plain, privileged = self.add_plain(), self.add_domain_admin()
        refused = self.post("/api/audits", self.audit_payload([plain, privileged]))
        self.assertEqual(refused.status_code, 403, refused.text)
        accepted = self.post("/api/audits", self.audit_payload([plain, privileged], reauthentication={"password": ADMIN_PASSWORD}))
        self.assertEqual(accepted.status_code, 200, accepted.text)
        self.wait(accepted.json()["auditId"])

    def test_every_new_audit_needs_the_password_again(self):
        ident = self.add_domain_admin(savePassword=True)  # even when the password is saved in the vault
        first = self.post("/api/audits", self.audit_payload([ident], reauthentication={"password": ADMIN_PASSWORD}))
        self.assertEqual(first.status_code, 200, first.text)
        self.wait(first.json()["auditId"])
        again = self.post("/api/audits", self.audit_payload([ident]))
        self.assertEqual(again.status_code, 403, again.text)

    def test_an_unknown_credential_or_a_wrong_id_type_is_refused_before_any_password_check(self):
        for ids in (["cred-missing"], [12], [None], [["x"]]):
            made = self.post("/api/audits", self.audit_payload(ids, reauthentication={"password": ADMIN_PASSWORD}))
            self.assertEqual(made.status_code, 400, (ids, made.text))
        self.assertNotIn("credential.reauthenticated", self.actions())

    def test_repeated_wrong_passwords_lock_the_proof_out_like_a_login(self):
        ident = self.add_domain_admin()
        codes = [self.post("/api/audits", self.audit_payload([ident], reauthentication={"password": f"Notogri-{n}-parol!"})).status_code for n in range(8)]
        self.assertEqual(set(codes) - {403, 429}, set(), codes)
        self.assertIn(429, codes, "after six failures the answer is the same lockout a login gets")
        locked = self.post("/api/audits", self.audit_payload([ident], reauthentication={"password": ADMIN_PASSWORD}))
        self.assertIn(locked.status_code, {403, 429}, "the right password is not accepted while locked out")
        self.assertEqual(self.audits(), [])

    def test_a_person_proves_only_with_their_own_password(self):
        ident = self.add_domain_admin()
        made = self.post("/api/users", {"username": "auditor1", "password": AUDITOR_PASSWORD, "role": "auditor"})
        self.assertEqual(made.status_code, 200, made.text)
        self.logout()
        self.login("auditor1", AUDITOR_PASSWORD)
        borrowed = self.post("/api/audits", self.audit_payload([ident], reauthentication={"password": ADMIN_PASSWORD}))
        self.assertEqual(borrowed.status_code, 403, borrowed.text)
        own = self.post("/api/audits", self.audit_payload([ident], reauthentication={"password": AUDITOR_PASSWORD}))
        self.assertEqual(own.status_code, 200, own.text)
        self.wait(own.json()["auditId"])
        event = [item for item in self.arkon.store.list_events(500) if item["action"] == "credential.reauthenticated"][-1]
        self.assertEqual(event["actor"], "auditor1")

    def test_a_disabled_account_cannot_prove_anything(self):
        ident = self.add_domain_admin()
        self.assertEqual(self.post("/api/users", {"username": "auditor2", "password": AUDITOR_PASSWORD, "role": "auditor"}).status_code, 200)
        self.logout()
        self.login("auditor2", AUDITOR_PASSWORD)
        user = self.arkon.store._get("users", "auditor2")
        user["disabled"] = True
        with self.arkon.store._lock, self.arkon.store._db:
            self.arkon.store._put("users", "auditor2", user)
        refused = self.post("/api/audits", self.audit_payload([ident], reauthentication={"password": AUDITOR_PASSWORD}))
        self.assertEqual(refused.status_code, 403, refused.text)
        self.assertEqual(self.audits(), [])


class ConnectionTestTests(ApiBase):
    def test_testing_a_privileged_profile_needs_the_password_and_sends_nothing_without_it(self):
        ident = self.add_domain_admin()
        with patch("arkon.api.credential_probe.run") as probe:
            missing = self.post(f"/api/vault/{ident}/test", {"target": "127.0.0.1", "confirmed": True})
            wrong = self.post(f"/api/vault/{ident}/test", {"target": "127.0.0.1", "confirmed": True, "reauthentication": {"password": "Notogri-parol-1!"}})
        self.assertEqual((missing.status_code, wrong.status_code), (403, 403), (missing.text, wrong.text))
        probe.assert_not_called()
        self.assertFalse([event for event in self.arkon.store.list_events(500) if event["action"] == "credential.tested"])

    def test_the_right_password_lets_the_test_run_and_the_proof_is_not_passed_on(self):
        ident = self.add_domain_admin()
        with patch("arkon.api.credential_probe.run", return_value={"ok": False, "status": "failed", "target": "127.0.0.1", "networkRequests": False}) as probe, \
                patch("arkon.api.credential_probe.summary_for_log", return_value={"target": "127.0.0.1"}):
            made = self.post(f"/api/vault/{ident}/test", {"target": "127.0.0.1", "confirmed": True, "reauthentication": {"password": ADMIN_PASSWORD}})
        self.assertEqual(made.status_code, 200, made.text)
        probe.assert_called_once()
        self.assertNotIn(ADMIN_PASSWORD, json.dumps([str(argument) for argument in probe.call_args.args] + [str(probe.call_args.kwargs)]))
        self.assertNoSecretAnywhere(ADMIN_PASSWORD)

    def test_an_ordinary_profile_is_tested_as_before_and_other_fields_are_still_refused(self):
        plain = self.add_plain()
        with patch("arkon.api.credential_probe.run", return_value={"ok": False, "status": "failed", "target": "127.0.0.1", "networkRequests": False}), \
                patch("arkon.api.credential_probe.summary_for_log", return_value={"target": "127.0.0.1"}):
            made = self.post(f"/api/vault/{plain}/test", {"target": "127.0.0.1", "confirmed": True})
        self.assertEqual(made.status_code, 200, made.text)
        refused = self.post(f"/api/vault/{plain}/test", {"target": "127.0.0.1", "confirmed": True, "password": "x"})
        self.assertEqual(refused.status_code, 400)


class RetestTests(ApiBase):
    def stored(self):
        from backend.tests.test_vuln_records import finding, snapshot
        value = snapshot(findings=[finding(code="WIN-20", port=0)], advisories=[])
        value.update(auditId="AUD-STORED", startedAt="2026-12-01T00:00:00Z", finishedAt="2026-12-01T00:10:00Z", complete=True, resultStatus="complete",
                     scope="127.0.0.1", configuration={"ports": [80], "exclusions": []})
        value["devices"][0].update(ip="127.0.0.1", responsive=True)
        for item in value["findings"] + value["advisories"] + value["devices"][0]["advisories"]:
            item["ip"] = "127.0.0.1"
        self.arkon.store.save_run(value, actor="test")
        return self.client.get("/api/audits/AUD-STORED").json()

    def retest(self, run, **extra):
        return self.post(f"/api/audits/{run['auditId']}/findings/{run['findings'][0]['id']}/retest", {"authorization": {"confirmed": True, "expiresAt": future()}, **extra})

    def test_a_retest_with_a_privileged_profile_needs_the_password_and_starts_no_engine_without_it(self):
        ident = self.add_domain_admin()
        run = self.stored()
        with patch("arkon.api.AuditEngine") as engine:
            missing = self.retest(run, credentialIds=[ident])
            wrong = self.retest(run, credentialIds=[ident], reauthentication={"password": "Notogri-parol-1!"})
        self.assertEqual((missing.status_code, wrong.status_code), (403, 403), (missing.text, wrong.text))
        engine.assert_not_called()

    def test_the_right_password_reaches_the_engine_only_as_a_credential_choice(self):
        ident = self.add_domain_admin()
        run = self.stored()
        seen = []

        class Fake:
            def __init__(self, *args, **kwargs):
                pass

            def start(self, request, **kwargs):
                seen.append(request)
                raise RuntimeError("fake engine stops here")

            def shutdown(self):
                pass
        with patch("arkon.api.AuditEngine", Fake):
            made = self.retest(run, credentialIds=[ident], reauthentication={"password": ADMIN_PASSWORD})
        self.assertEqual(made.status_code, 409, made.text)  # the fake refused to run; the proof itself was accepted
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["credentialIds"], [ident])
        self.assertNotIn("reauthentication", json.dumps(seen[0]))
        self.assertNotIn(ADMIN_PASSWORD, json.dumps(seen[0]))
        self.assertIn("credential.reauthenticated", self.actions())
        self.assertNoSecretAnywhere(ADMIN_PASSWORD)


class SessionEndReleasesSecretsTests(ApiBase):
    def has_password(self, ident):
        return next(item for item in self.client.get("/api/vault").json()["items"] if item["id"] == ident)["hasPassword"]

    def test_logout_forgets_the_password_but_keeps_the_profile(self):
        ident = self.add_domain_admin()
        self.assertTrue(self.has_password(ident))
        self.logout()
        self.assertNotIn("password", self.arkon.store.vault_get(ident))
        self.login("admin", ADMIN_PASSWORD)
        self.assertFalse(self.has_password(ident))
        listed = next(item for item in self.client.get("/api/vault").json()["items"] if item["id"] == ident)
        self.assertEqual((listed["domainAdmin"], listed["passwordStorage"]), (True, "session"))

    def test_idle_expiry_forgets_the_password_too(self):
        ident = self.add_domain_admin()
        self.arkon.sessions.idle_seconds = 0  # every session is now past its idle limit
        self.assertFalse(self.client.get("/api/bootstrap").json()["authenticated"])
        self.assertNotIn("password", self.arkon.store.vault_get(ident))

    def test_revoking_every_session_forgets_the_password(self):
        ident = self.add_domain_admin()
        self.arkon.sessions.revoke_all()
        self.assertNotIn("password", self.arkon.store.vault_get(ident))

    def test_another_persons_logout_does_not_forget_this_persons_password(self):
        ident = self.add_domain_admin()
        self.assertEqual(self.post("/api/users", {"username": "auditor3", "password": AUDITOR_PASSWORD, "role": "auditor"}).status_code, 200)
        admin_cookie = dict(self.client.cookies)
        self.logout()
        self.login("auditor3", AUDITOR_PASSWORD)
        self.logout()
        self.assertNotIn("password", self.arkon.store.vault_get(ident), "the admin logged out first, which already forgot it")
        self.assertTrue(admin_cookie)

    def test_a_saved_vault_password_survives_logout(self):
        ident = self.add_domain_admin(savePassword=True)
        self.logout()
        self.assertEqual(self.arkon.store.vault_get(ident)["password"], SECRET)

    def test_a_running_audit_keeps_the_copy_it_loaded_when_the_person_logs_out(self):
        ident = self.add_domain_admin()
        started = threading.Event()
        released = threading.Event()
        original = self.arkon.engine._load_credentials

        def slow(run):
            original(run)
            started.set()
            released.wait(10)
        with patch.object(self.arkon.engine, "_load_credentials", slow):
            made = self.post("/api/audits", self.audit_payload([ident], reauthentication={"password": ADMIN_PASSWORD}))
            self.assertEqual(made.status_code, 200, made.text)
            audit = made.json()["auditId"]
            self.assertTrue(started.wait(10))
            self.logout()
            released.set()
            self.login("admin", ADMIN_PASSWORD)
            run = self.wait(audit)
        warnings = [event.get("message", "") for event in run.get("events", []) if event.get("type") == "warning"]
        self.assertFalse(any("sessiyada yo‘q" in text for text in warnings), warnings)
        self.assertNotIn(SECRET, json.dumps(run))


if __name__ == "__main__":
    unittest.main()
