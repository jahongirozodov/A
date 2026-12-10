"""SEC-20: one redaction rule set; secrets do not reach logs, error answers, saved snapshots or reports."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient

from arkon import redaction, report_masking, storage
from arkon.api import create_app
from arkon.redaction import REDACTED, contains_secret, redact_text, redact_value, safe_message
from arkon.storage import Store

PASSWORD = "Redaction-test-password-47"
PEM = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----"
NT_PAIR = "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"


class TextShapes(unittest.TestCase):
    def assertHidden(self, text, secret):
        result = redact_text(text)
        self.assertNotIn(secret, result, text)
        self.assertIn(REDACTED, result)
        return result

    def test_passwords_in_pairs_and_connection_strings(self):
        self.assertEqual(self.assertHidden("Server=db01;User Id=sa;Password=Sup3rS3cret;Encrypt=true", "Sup3rS3cret"), "Server=db01;User Id=sa;Password=[redacted];Encrypt=true")
        self.assertHidden("login failed: password: hunter2hunter2", "hunter2hunter2")
        self.assertHidden('{"password": "abc12345XYZ", "user": "x"}', "abc12345XYZ")
        self.assertHidden("pwd='quoted secret'", "quoted secret")
        self.assertHidden("--passphrase=Frase-9981", "Frase-9981")
        # a JSON-looking text stays JSON-looking: the quotes around the value are kept
        self.assertEqual(redact_text('{"password": "abc12345XYZ"}'), '{"password": "[redacted]"}')

    def test_tokens_bearer_headers_and_keys(self):
        self.assertHidden("Authorization: Bearer abcdef0123456789ABCDEF", "abcdef0123456789ABCDEF")
        self.assertHidden("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA==")
        self.assertHidden("X-Api-Key: 9f8e7d6c5b4a39281706", "9f8e7d6c5b4a39281706")
        self.assertHidden("token=tok_live_ABCDEF123456", "tok_live_ABCDEF123456")
        self.assertHidden("retry with Bearer eyJhbGciOiJIUzI1NiJ9abcdefghi", "eyJhbGciOiJIUzI1NiJ9abcdefghi")
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIz"
        self.assertHidden("cookie value " + jwt, jwt)
        self.assertHidden("aws AKIAABCDEFGHIJKLMNOP leaked", "AKIAABCDEFGHIJKLMNOP")

    def test_private_key_blocks_even_when_cut(self):
        self.assertHidden("config:\n" + PEM + "\nend", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=")
        cut = "ssh key -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0123456789"
        result = self.assertHidden(cut, "MIIEowIBAAKCAQEA0123456789")
        self.assertTrue(result.startswith("ssh key "))

    def test_ntlm_hashes_and_secretsdump_lines(self):
        self.assertHidden("hash " + NT_PAIR + " end", "31d6cfe0d16ae931b73c59d7e0c089c0")
        self.assertHidden("NTLM hash: 31d6cfe0d16ae931b73c59d7e0c089c0", "31d6cfe0d16ae931b73c59d7e0c089c0")
        line = "Administrator:500:" + NT_PAIR + ":::"
        result = self.assertHidden(line, "31d6cfe0d16ae931b73c59d7e0c089c0")
        self.assertTrue(result.startswith("Administrator:500:"))

    def test_snmp_communities(self):
        self.assertHidden("snmp-server community Sirli-Community RO", "Sirli-Community")
        self.assertHidden("rocommunity Sirli-Community 10.0.0.0/8", "Sirli-Community")
        self.assertHidden("snmp community: Sirli-Community", "Sirli-Community")
        self.assertHidden("snmpCommunity=Sirli-Community", "Sirli-Community")

    def test_credentials_in_an_address(self):
        result = self.assertHidden("connect failed ldaps://svc-reader:Parol-9981@dc01.example.local:636/", "Parol-9981")
        self.assertIn("svc-reader", result)
        self.assertIn("@dc01.example.local", result)

    def test_words_that_are_not_secrets_stay(self):
        for text in ("password: required", "Password: enabled", "PasswordComplexity = 1", "MinimumPasswordLength = 12", "token: not set", "community: unknown",
                     "passwordMinLength: 12", "Parol sessiyada yo‘q", "A normal sentence about passwords and tokens.", "SHA-256 = 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                     "MAC 00:11:22:33:44:55", "id 123e4567-e89b-12d3-a456-426614174000"):
            self.assertEqual(redact_text(text), text, text)

    def test_idempotent_and_not_text_is_unchanged(self):
        text = "Password=Sup3rS3cret " + PEM + " " + NT_PAIR
        once = redact_text(text)
        self.assertEqual(redact_text(once), once)
        for value in (None, 7, 1.5, True, [], {}):
            self.assertEqual(redact_text(value), value)
        self.assertEqual(redact_text(b"token=abcdef1234"), "token=[redacted]")

    def test_limit_shortens(self):
        self.assertEqual(len(redact_text("x" * 500, 100)), 100)
        self.assertEqual(redact_text("password=" + "y" * 500, 12), "password=[re", "the secret is hidden first, then the text is cut")

    def test_safe_message_names_the_exception_when_it_is_empty(self):
        self.assertEqual(safe_message(ValueError("")), "ValueError")
        self.assertNotIn("zzz999", safe_message(RuntimeError("bind failed token=zzz999zzz")))


class FastPaths(unittest.TestCase):
    """The shortcuts that keep a checkpoint of a large audit cheap must never change an answer."""

    def test_the_ascii_prefilter_agrees_with_the_case_insensitive_one_on_every_secret_word_in_any_case(self):
        words = ["password", "passwd", "pwd", "secret", "api_key", "api-key", "accesskey", "token", "community", "private", "authorization", "bearer", "basic ", "negotiate",
                 "ntlm", "nthash", "lmhash", "://", "eyJ", "AKIA", "ASIA", "ghp_", "xox", "psk", "connection", "PuTTY", "auth-key", "priv_key", "a" * 32]
        for word in words:
            for form in (word, word.upper(), word.lower(), word.title(), "x " + word + " y"):
                self.assertEqual(bool(redaction._QUICK.search(form)), bool(redaction._QUICK_ASCII.search(form.lower())), form)

    def test_ordinary_text_is_left_alone_and_a_secret_in_any_case_is_still_removed(self):
        self.assertEqual(redact_text("Sinov xizmati 10.0.0.1 da javob berdi"), "Sinov xizmati 10.0.0.1 da javob berdi")
        for text in ("PASSWORD=Hunter2xx", "Password: Hunter2xx", "pAsSwOrD=Hunter2xx"):
            self.assertNotIn("Hunter2xx", redact_text(text), text)

    def test_text_with_letters_outside_ascii_still_gets_the_full_check(self):
        self.assertNotIn("Hunter2xx", redact_text("Parol — password=Hunter2xx; o‘zbekcha ‘matn’"))
        self.assertNotIn("Hunter2xx", redact_text("пароль password=Hunter2xx"))

    def test_the_name_verdict_is_the_same_whether_it_comes_from_the_cache_or_not(self):
        for name in ("password", "Password", "private_key", "hasPassword", "passwordMinLength", "ntlmHash", "title", "", 7, None):
            first = redaction.secret_name_kind(name)
            self.assertEqual(redaction.secret_name_kind(name), first, name)
        self.assertEqual(redaction.secret_name_kind("privateKey"), "exact")
        self.assertIsNone(redaction.secret_name_kind("hasPassword"))
        self.assertEqual(redaction.secret_name_kind("adminPassword"), "suffix")

    def test_saving_a_run_does_not_change_the_snapshot_the_caller_holds(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Store(Path(folder) / "data")
            snapshot = {"auditId": "AUD-FAST", "source": "network", "resultStatus": "running", "devices": [{"id": "d1", "note": "ok", "password": "Planted-Pw-1"}], "findings": []}
            before = json.dumps(snapshot, sort_keys=True)
            store.save_run(snapshot, actor="test")
            self.assertEqual(json.dumps(snapshot, sort_keys=True), before)
            self.assertNotIn("Planted-Pw-1", json.dumps(store.get_run("AUD-FAST")))


class FieldNames(unittest.TestCase):
    def test_credential_fields_are_replaced_whatever_the_value_type(self):
        value = {"password": "x", "privateKey": PEM, "community": "public", "token": "t", "authKey": "a", "ntlmHash": NT_PAIR, "psk": 12345,
                 "nested": [{"clientSecret": "s", "apiKey": "k"}], "adminPassword": "p"}
        result = redact_value(value)
        self.assertEqual({key: result[key] for key in ("password", "privateKey", "community", "token", "authKey", "ntlmHash", "psk", "adminPassword")},
                         {key: REDACTED for key in ("password", "privateKey", "community", "token", "authKey", "ntlmHash", "psk", "adminPassword")})
        self.assertEqual(result["nested"], [{"clientSecret": REDACTED, "apiKey": REDACTED}])
        self.assertNotIn("public", json.dumps(result))

    def test_flags_limits_and_empty_values_are_not_secrets(self):
        value = {"hasPassword": True, "hasPrivateKey": False, "passwordStorage": "session", "passwordMinLength": 12, "passwordRequired": True, "password": "", "token": None,
                 "authorization": {"by": "A. Aliyev", "documentRef": "D-1"}, "community": "", "tokenCount": 3}
        self.assertEqual(redact_value(value), value)

    def test_every_vault_secret_field_is_covered(self):
        for name in storage.SECRET_FIELDS:
            self.assertTrue(redaction.is_secret_name(name), name)
        self.assertEqual(redact_value({name: "v" for name in storage.SECRET_FIELDS}), {name: REDACTED for name in storage.SECRET_FIELDS})

    def test_evidence_mode_is_gentle_but_keeps_the_credential_names_and_unambiguous_shapes(self):
        value = {"evidence": "sshd: PermitRootLogin no; Password=policy-text-1", "line": PEM, "pair": NT_PAIR, "password": "x", "adminPassword": "kept-as-evidence-field",
                 "url": "ldaps://u:p4ssw0rdp4ss@host/"}
        result = redact_value(value, evidence=True)
        self.assertEqual(result["evidence"], value["evidence"], "a key=value text is not rewritten in stored evidence")
        self.assertEqual(result["line"], REDACTED)
        self.assertEqual(result["pair"], REDACTED)
        self.assertEqual(result["password"], REDACTED)
        self.assertEqual(result["adminPassword"], value["adminPassword"])
        self.assertNotIn("p4ssw0rdp4ss", result["url"])

    def test_a_bare_token_is_an_identifier_in_evidence_and_a_credential_everywhere_else(self):
        record = {"receivers": [{"token": "rx1", "mode": "AlwaysConnect"}, {"token": "rx2"}], "states": [{"receiverToken": "rx1"}]}
        self.assertEqual(redact_value(record, evidence=True), record, "ONVIF ids that tie a state row to its receiver must survive")
        self.assertEqual(redact_value(record)["receivers"][0]["token"], REDACTED)
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIz"
        self.assertEqual(redact_value({"token": jwt}, evidence=True), {"token": REDACTED}, "a secret-shaped value is found by its shape, not its name")
        self.assertEqual(redact_value({"token": "Bearer abcdef0123456789ABCDEF"}, evidence=True), {"token": f"Bearer {REDACTED}"})
        for name in ("accessToken", "authToken", "bearerToken", "refreshToken", "sessionToken", "idToken"):
            self.assertEqual(redact_value({name: "opaque-value-1"}, evidence=True), {name: REDACTED}, name)

    def test_self_reference_depth_is_bounded(self):
        loop = {}
        loop["again"] = loop
        self.assertIn(REDACTED, json.dumps(redact_value(loop)))

    def test_contains_secret(self):
        self.assertTrue(contains_secret({"a": "password=abcd1234"}))
        self.assertTrue(contains_secret({"token": "x"}))
        self.assertFalse(contains_secret({"a": "all clear", "hasPassword": True}))


class StoredAndAnswered(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(self.temp.name)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_the_event_log_never_keeps_a_secret(self):
        self.store.log_event("admin", "credential.tested", "ref password=Reference9981x", {"error": "bind failed: Password=Details9981x;", "nested": [{"token": "Tok9981xyz"}],
                                                                                        "key": PEM, "hash": NT_PAIR})
        text = json.dumps(self.store.list_events(), ensure_ascii=False)
        for secret in ("Reference9981x", "Details9981x", "Tok9981xyz", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=", "31d6cfe0d16ae931b73c59d7e0c089c0"):
            self.assertNotIn(secret, text)
        self.assertTrue(self.store.verify_log()["valid"])

    def test_a_saved_snapshot_keeps_no_credential_and_stays_immutable(self):
        snapshot = {"auditId": "AUD-SEC20", "source": "network", "resultStatus": "complete", "complete": True, "finishedAt": "2026-12-10T00:00:00Z",
                    "devices": [{"id": "d1", "ip": "192.0.2.5", "connection": {"method": "ssh", "password": "Snap9981pw", "privateKey": PEM},
                                 "checks": [{"id": "X", "evidence": "banner token=leave-this-config-text and key " + PEM}]}],
                    "findings": [], "authorization": {"by": "Operator", "documentRef": "D-7"}}
        saved = self.store.save_run(snapshot)
        text = json.dumps(saved)
        for secret in ("Snap9981pw", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU="):
            self.assertNotIn(secret, text)
        self.assertEqual(saved["devices"][0]["connection"]["method"], "ssh")
        self.assertEqual(saved["authorization"], {"by": "Operator", "documentRef": "D-7"}, "the audit's own authorization record is not a credential")
        self.assertIn("token=leave-this-config-text", saved["devices"][0]["checks"][0]["evidence"], "evidence text is not rewritten by key=value rules")
        again = self.store.save_run(snapshot)  # the same finished audit: accepted unchanged, not rejected as "different"
        self.assertEqual(again["auditId"], "AUD-SEC20")
        self.store._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        for path in Path(self.temp.name).rglob("*"):
            if path.is_file():
                self.assertNotIn(b"Snap9981pw", path.read_bytes())

    def test_an_evidence_record_that_redaction_changed_no_longer_counts_as_intact(self):
        from arkon import windows_policy
        from arkon.network import evidence
        clean, changed = evidence("m", "192.0.2.5", {"line": "all clear"}), evidence("m", "192.0.2.5", {"key": PEM})
        snapshot = {"auditId": "AUD-HASH", "source": "network", "resultStatus": "running", "findings": [],
                    "devices": [{"id": "d1", "checks": [{"id": "A", "evidence": clean}, {"id": "B", "evidence": changed}]}]}
        saved = self.store.save_run(snapshot)
        first, second = (item["evidence"] for item in saved["devices"][0]["checks"])
        self.assertEqual(second["details"]["key"], REDACTED)
        self.assertTrue(windows_policy._intact(first), "an untouched record keeps its hash")
        self.assertFalse(windows_policy._intact(second), "a changed record is never taken for the original: derived results from it stay unknown")

    def test_the_log_archive_is_redacted_even_for_an_old_event(self):
        with self.store._lock, self.store._db:  # an event written by an older version, before redaction existed
            record = {"seq": 1, "at": "2020-01-01T00:00:00.000Z", "actor": "x", "action": "old.event", "reference": "", "details": {"error": "Password=OldEvent9981pw"}}
            self.store._db.execute("DELETE FROM events")
            import hashlib, hmac
            digest = hmac.new(self.store._key, ("0" * 64).encode() + storage.canonical(record), hashlib.sha256).hexdigest()
            self.store._db.execute("INSERT INTO events VALUES(?,?,?,?)", (1, self.store._encode("events", "1", record), "0" * 64, digest))
        blob, _, count = self.store.log_archive(1)
        self.assertEqual(count, 1)
        self.assertNotIn(b"OldEvent9981pw", blob)

    def test_a_report_never_carries_a_secret_shaped_text(self):
        value = {"auditId": "AUD-R", "devices": [{"id": "d", "ip": "192.0.2.9", "checks": [], "findings": [], "note": "dump: Password=Report9981pw; snmp-server community Report-Comm RO"}], "findings": []}
        masked, _ = report_masking.apply({"snapshot": value}, None)
        text = json.dumps(masked)
        self.assertNotIn("Report9981pw", text)
        self.assertNotIn("Report-Comm", text)


class AnswersAndEvents(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = create_app(self.temp.name, allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        csrf = self.client.get("/api/bootstrap").json()["csrf"]
        created = self.client.post("/api/setup", json={"username": "admin", "password": PASSWORD}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(created.status_code, 200, created.text)

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def test_an_error_text_that_carries_a_secret_is_redacted_in_the_answer(self):
        with patch.object(Store, "list_users", side_effect=RuntimeError("directory failed: Password=Answer9981pw; token=Tok-Answer-9981")):
            response = self.client.get("/api/users")
        self.assertEqual(response.status_code, 409)
        self.assertNotIn("Answer9981pw", response.text)
        self.assertNotIn("Tok-Answer-9981", response.text)
        self.assertIn(REDACTED, response.json()["detail"])

    def test_the_log_endpoint_redacts_what_an_older_event_may_hold(self):
        self.app.state.arkon.store.log_event("admin", "x.y", "r", {"note": "ok"})
        body = self.client.get("/api/logs").json()
        self.assertTrue(body["integrity"]["valid"])
        self.assertNotIn("Password=", json.dumps(body["items"]))


if __name__ == "__main__":
    unittest.main()
