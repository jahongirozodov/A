"""SET-21: offline licence import and state. Signature against the local public key, holder/expiry/limits shown, expired and tampered licences handled
with a clear message, nothing leaves the machine."""
from __future__ import annotations

import base64
import json
import socket
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.arkon import engine, license_state
from backend.arkon.knowledge import canonical, verify_license
from backend.tests.settings_fixtures import SettingsApiCase

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
SIGNER = Ed25519PrivateKey.generate()
OTHER = Ed25519PrivateKey.generate()
PUBLIC = SIGNER.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
ORG = "Namuna Bank"
DEVICE = "device-abc"


def iso(moment):
    return moment.isoformat().replace("+00:00", "Z")


def payload(**changes):
    value = {"schemaVersion": "1.0", "licenseId": "lic-001", "organization": ORG, "issuedAt": iso(NOW - timedelta(days=60)),
             "expiresAt": iso(NOW + timedelta(days=200)), "features": ["audit", "reports"], "deviceId": DEVICE}
    value.update(changes)
    return {key: item for key, item in value.items() if item is not None}


def sign(value, key=SIGNER):
    return canonical({"payload": value, "signature": base64.b64encode(key.sign(canonical(value))).decode()})


def stored(value, key=SIGNER):
    return base64.b64encode(sign(value, key)).decode()


def describe(text, **changes):
    arguments = {"organization": ORG, "device_id": DEVICE, "enforced": True, "now": NOW}
    arguments.update(changes)
    return license_state.describe(text, PUBLIC, **arguments)


class StateTest(unittest.TestCase):
    def test_nothing_installed(self):
        result = describe("")
        self.assertEqual(result["state"], "none")
        self.assertFalse(result["valid"])
        self.assertIsNone(result["holder"])
        self.assertEqual(result["behaviour"]["newAudits"], "blocked")
        self.assertEqual(result["behaviour"]["history"], "open")

    def test_valid_shows_holder_expiry_features_and_limits(self):
        result = describe(stored(payload()))
        self.assertEqual(result["state"], "valid")
        self.assertTrue(result["valid"])
        self.assertEqual(result["holder"], ORG)
        self.assertEqual(result["licenseId"], "lic-001")
        self.assertEqual(result["expiresAt"], iso(NOW + timedelta(days=200)))
        self.assertEqual(result["daysLeft"], 200)
        self.assertEqual(result["features"], ["audit", "reports"])
        self.assertTrue(result["deviceBound"])
        self.assertEqual(len(result["sha256"]), 64)
        self.assertEqual(result["behaviour"]["newAudits"], "allowed")
        self.assertNotIn(DEVICE, json.dumps(result), "the machine identifier is not repeated back to the screen")

    def test_limits_state_the_truth_about_counts(self):
        limits = describe(stored(payload()))["limits"]
        self.assertIsNone(limits["ipLimit"])
        self.assertIsNone(limits["auditLimit"])
        self.assertEqual(limits["technical"], {"maxHosts": engine.MAX_HOSTS_LIMIT, "concurrency": engine.MAX_CONCURRENCY})
        self.assertIn("chegara qo‘ymaydi", limits["text"])

    def test_technical_limits_are_the_ones_the_engine_enforces(self):
        with self.assertRaises(ValueError):
            engine._integer(engine.MAX_HOSTS_LIMIT + 1, "maxHosts", 1, engine.MAX_HOSTS_LIMIT)
        self.assertEqual(engine.MAX_HOSTS_LIMIT, 65536)
        self.assertEqual(engine.MAX_CONCURRENCY, 64)

    def test_expiring_within_thirty_days_is_still_valid_with_a_warning(self):
        result = describe(stored(payload(expiresAt=iso(NOW + timedelta(days=12, hours=3)))))
        self.assertEqual(result["state"], "expiring")
        self.assertTrue(result["valid"])
        self.assertEqual(result["daysLeft"], 12)
        self.assertIn("12 kun", result["message"])
        self.assertEqual(describe(stored(payload(expiresAt=iso(NOW + timedelta(days=30)))))["state"], "expiring")
        self.assertEqual(describe(stored(payload(expiresAt=iso(NOW + timedelta(days=31)))))["state"], "valid")

    def test_less_than_a_day_left_is_said_plainly(self):
        result = describe(stored(payload(expiresAt=iso(NOW + timedelta(hours=5)))))
        self.assertEqual(result["state"], "expiring")
        self.assertEqual(result["daysLeft"], 0)
        self.assertIn("24 soatdan kamroq", result["message"])

    def test_expired_genuine_licence_shows_holder_and_stops_new_audits_only(self):
        result = describe(stored(payload(expiresAt=iso(NOW - timedelta(days=3, hours=1)))))
        self.assertEqual(result["state"], "expired")
        self.assertFalse(result["valid"])
        self.assertEqual(result["holder"], ORG)
        self.assertEqual(result["daysLeft"], -3)
        self.assertEqual(result["behaviour"]["newAudits"], "blocked")
        self.assertEqual(result["behaviour"]["history"], "open")
        self.assertIn("muddati tugagan", result["message"])
        self.assertIn("tarix", result["behaviour"]["text"].lower())

    def test_tampered_licence_shows_nothing_from_its_content(self):
        envelope = json.loads(sign(payload()))
        envelope["payload"]["organization"] = "Soxta Tashkilot"
        envelope["payload"]["expiresAt"] = iso(NOW + timedelta(days=9000))
        result = describe(base64.b64encode(canonical(envelope)).decode())
        self.assertEqual(result["state"], "invalid")
        self.assertFalse(result["valid"])
        for field in ("holder", "licenseId", "issuedAt", "expiresAt", "daysLeft", "features", "deviceBound"):
            self.assertIsNone(result[field], field)
        self.assertNotIn("Soxta", json.dumps(result, ensure_ascii=False))
        self.assertIn("imzosi tasdiqlanmadi", result["message"])
        self.assertEqual(result["behaviour"]["newAudits"], "blocked")

    def test_other_issuers_signature_is_not_trusted(self):
        result = describe(stored(payload(), OTHER))
        self.assertEqual(result["state"], "invalid")
        self.assertIsNone(result["holder"])

    def test_garbage_is_invalid_not_a_crash(self):
        for text in ("not-base64!!", base64.b64encode(b"{}").decode(), base64.b64encode(b"[1]").decode(), base64.b64encode(b"\xff\xfe").decode(),
                     base64.b64encode(canonical({"payload": {"schemaVersion": "2.0"}, "signature": "AA=="})).decode()):
            with self.subTest(text=text[:20]):
                result = describe(text)
                self.assertEqual(result["state"], "invalid")
                self.assertFalse(result["valid"])
                self.assertIsNone(result["holder"])

    def test_signed_but_malformed_fields_are_invalid_and_hidden(self):
        for changes in ({"licenseId": ""}, {"organization": ""}, {"features": "audit"}, {"features": [1]}):
            with self.subTest(changes=changes):
                result = describe(stored(payload(**changes)), organization=None)
                self.assertEqual(result["state"], "invalid")
                self.assertIsNone(result["holder"])

    def test_a_signed_payload_without_id_or_holder_is_invalid_whatever_its_dates_say(self):
        """A date problem is only reported for a payload that has a holder and an id; otherwise the file is malformed (no KeyError, no content shown)."""
        past = {"issuedAt": iso(NOW - timedelta(days=60)), "expiresAt": iso(NOW - timedelta(days=1))}
        future = {"issuedAt": iso(NOW + timedelta(days=3)), "expiresAt": iso(NOW + timedelta(days=90))}
        for dates in (past, future, {"issuedAt": iso(NOW), "expiresAt": iso(NOW - timedelta(days=1))}):
            for changes in ({"licenseId": None}, {"organization": None}, {"licenseId": None, "organization": None}, {"organization": {"name": "Namuna Bank"}},
                            {"licenseId": 7}, {"features": {"audit": True}}):
                with self.subTest(dates=dates, changes=changes):
                    result = describe(stored(payload(**dates, **changes)))
                    self.assertEqual(result["state"], "invalid")
                    self.assertFalse(result["valid"])
                    self.assertIsNone(result["holder"])
                    self.assertIsNone(result["licenseId"])
                    self.assertIn("to‘liq emas", result["message"])
                    self.assertEqual(result["behaviour"]["newAudits"], "blocked")
        wrong_organization = describe(stored(payload(licenseId=None, organization="Boshqa Bank")))
        wrong_device = describe(stored(payload(licenseId=None, deviceId="boshqa-kompyuter")))
        self.assertEqual((wrong_organization["state"], wrong_device["state"]), ("invalid", "invalid"))

    def test_signed_with_nonsense_date_is_invalid_and_hidden(self):
        result = describe(stored(payload(expiresAt="ertaga")))
        self.assertEqual(result["state"], "invalid")
        self.assertIsNone(result["holder"])

    def test_expiry_before_issue_is_inconsistent(self):
        result = describe(stored(payload(issuedAt=iso(NOW), expiresAt=iso(NOW - timedelta(days=1)))))
        self.assertEqual(result["state"], "time_invalid")
        self.assertFalse(result["valid"])

    def test_not_yet_valid(self):
        result = describe(stored(payload(issuedAt=iso(NOW + timedelta(days=2)), expiresAt=iso(NOW + timedelta(days=400)))))
        self.assertEqual(result["state"], "not_yet_valid")
        self.assertFalse(result["valid"])
        issued_a_minute_ahead = describe(stored(payload(issuedAt=iso(NOW + timedelta(minutes=1)))))
        self.assertEqual(issued_a_minute_ahead["state"], "valid", "five minutes of clock difference is tolerated")

    def test_wrong_organisation_and_wrong_device_are_named(self):
        org = describe(stored(payload()), organization="Boshqa Bank")
        self.assertEqual(org["state"], "wrong_organization")
        self.assertEqual(org["holder"], ORG)
        self.assertFalse(org["valid"])
        device = describe(stored(payload()), device_id="device-other")
        self.assertEqual(device["state"], "wrong_device")
        self.assertFalse(device["valid"])
        self.assertTrue(device["deviceBound"])

    def test_unbound_licence_is_accepted_on_any_device(self):
        result = describe(stored(payload(deviceId=None)), device_id="whatever")
        self.assertEqual(result["state"], "valid")
        self.assertFalse(result["deviceBound"])

    def test_no_trust_key_or_unreadable_key_cannot_verify_anything(self):
        for key in (None, b"", b"not a key"):
            with self.subTest(key=key):
                result = license_state.describe(stored(payload()), key, organization=ORG, device_id=DEVICE, enforced=True, now=NOW)
                self.assertEqual(result["state"], "unverifiable")
                self.assertFalse(result["valid"])
                self.assertIsNone(result["holder"])
        self.assertEqual(license_state.describe("", None, enforced=True, now=NOW)["state"], "none")

    def test_development_mode_never_blocks_and_never_claims_a_licence(self):
        result = describe("", enforced=False)
        self.assertEqual(result["behaviour"]["mode"], "development")
        self.assertEqual(result["behaviour"]["newAudits"], "allowed")
        self.assertFalse(result["valid"])
        expired = describe(stored(payload(expiresAt=iso(NOW - timedelta(days=1)))), enforced=False)
        self.assertEqual(expired["behaviour"]["newAudits"], "allowed")
        self.assertFalse(expired["valid"], "an expired licence is never shown as valid, even where nothing is enforced")

    def test_verifying_never_opens_a_socket(self):
        def refuse(*args, **kwargs):
            raise AssertionError("licence check tried to use the network")
        with patch.object(socket.socket, "connect", refuse), patch.object(socket, "create_connection", refuse), patch.object(socket, "getaddrinfo", refuse):
            for text in ("", stored(payload()), stored(payload(), OTHER), stored(payload(expiresAt=iso(NOW - timedelta(days=1))))):
                describe(text)

    def test_verify_license_behaviour_and_messages_are_unchanged(self):
        now = datetime.now(timezone.utc)
        good = payload(issuedAt=iso(now - timedelta(days=1)), expiresAt=iso(now + timedelta(days=10)))
        self.assertTrue(verify_license(sign(good), PUBLIC, ORG, DEVICE)["valid"])
        cases = [(sign(good), (ORG + "x", DEVICE), "Litsenziya tashkilotga mos emas."),
                 (sign(good), (ORG, "boshqa"), "Litsenziya bu qurilmaga bog‘lanmagan."),
                 (sign(payload(issuedAt=iso(now - timedelta(days=9)), expiresAt=iso(now - timedelta(hours=1)))), (ORG, DEVICE), "Litsenziya muddati tugagan."),
                 (sign(payload(issuedAt=iso(now + timedelta(days=2)), expiresAt=iso(now + timedelta(days=9)))), (ORG, DEVICE), "Litsenziya vaqt oralig‘i noto‘g‘ri."),
                 (sign(payload(licenseId="")), (ORG, DEVICE), "Litsenziya ID kerak."),
                 (b"{}", (ORG, DEVICE), "Litsenziya imzosi tasdiqlanmadi.")]
        for blob, (organization, device), message in cases:
            with self.subTest(message=message):
                with self.assertRaises(ValueError) as caught:
                    verify_license(blob, PUBLIC, organization, device)
                self.assertEqual(str(caught.exception), message)


class ApiTest(SettingsApiCase):
    def setUp(self):
        super().setUp()
        self.context = self.app.state.arkon
        self.context.license_key = PUBLIC
        self.post_settings = self.put("/api/settings", {"organization": ORG})
        self.assertEqual(self.post_settings.status_code, 200, self.post_settings.text)

    def upload(self, blob, name="lic.arklic"):
        return self.post("/api/license", {"filename": name, "contentBase64": base64.b64encode(blob).decode()})

    def current_payload(self, **changes):
        now = datetime.now(timezone.utc)
        value = payload(issuedAt=iso(now - timedelta(days=5)), expiresAt=iso(now + timedelta(days=100)), deviceId=None)
        value.update(changes)
        return {key: item for key, item in value.items() if item is not None}

    def test_nothing_installed_reports_development_mode(self):
        info = self.get("/api/license").json()
        self.assertEqual(info["state"], "none")
        self.assertEqual(info["mode"], "development")
        self.assertFalse(info["valid"])
        self.assertEqual(info["behaviour"]["newAudits"], "allowed")

    def test_import_valid_licence_shows_holder_expiry_and_is_logged(self):
        response = self.upload(sign(self.current_payload()))
        self.assertEqual(response.status_code, 200, response.text)
        info = response.json()
        self.assertEqual(info["state"], "valid")
        self.assertEqual(info["holder"], ORG)
        self.assertEqual(info["organization"], ORG)
        self.assertEqual(info["licenseId"], "lic-001")
        self.assertTrue(info["valid"])
        self.assertEqual(self.get("/api/license").json()["holder"], ORG)
        events = [item for item in self.get("/api/logs").json()["items"] if item["action"] == "license.installed"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["details"]["state"], "valid")
        self.assertEqual(events[0]["details"]["sha256"], info["sha256"])

    def test_import_refuses_each_bad_licence_with_its_own_message_and_keeps_the_old_one(self):
        self.assertEqual(self.upload(sign(self.current_payload())).status_code, 200)
        before = self.get("/api/license").json()
        now = datetime.now(timezone.utc)
        envelope = json.loads(sign(self.current_payload()))
        envelope["payload"]["expiresAt"] = iso(now + timedelta(days=9999))
        cases = {"invalid": canonical(envelope),
                 "expired": sign(self.current_payload(issuedAt=iso(now - timedelta(days=50)), expiresAt=iso(now - timedelta(days=1)))),
                 "wrong_organization": sign(self.current_payload(organization="Boshqa Bank")),
                 "wrong_device": sign(self.current_payload(deviceId="boshqa-kompyuter")),
                 "not_yet_valid": sign(self.current_payload(issuedAt=iso(now + timedelta(days=3)), expiresAt=iso(now + timedelta(days=90)))),
                 "invalid_other_key": sign(self.current_payload(), OTHER)}
        for name, blob in cases.items():
            with self.subTest(name=name):
                response = self.upload(blob)
                self.assertEqual(response.status_code, 400, response.text)
                body = response.json()
                self.assertEqual(body["state"], "invalid" if name.startswith("invalid") else name)
                self.assertEqual(body["code"], "license_" + body["state"])
                self.assertTrue(body["detail"].startswith("Litsenziya"))
                self.assertEqual(self.get("/api/license").json()["sha256"], before["sha256"], "a refused file never replaces the installed licence")

    def test_a_signed_file_without_holder_or_id_is_a_clean_400_even_when_it_is_also_expired(self):
        now = datetime.now(timezone.utc)
        dates = {"issuedAt": iso(now - timedelta(days=50)), "expiresAt": iso(now - timedelta(days=1))}
        for changes in ({"licenseId": None}, {"organization": None}, {"organization": {"name": "x"}}):
            with self.subTest(changes=changes):
                response = self.upload(sign(self.current_payload(**dates, **changes)))
                self.assertEqual(response.status_code, 400, response.text)
                self.assertEqual(response.json()["state"], "invalid")
                self.assertTrue(response.json()["detail"].startswith("Litsenziya"))

    def test_refusal_is_logged_without_licence_content(self):
        self.upload(sign(self.current_payload(organization="Boshqa Bank")))
        rows = [row for row in self.store.list_events(200) if row.get("action") == "license.rejected"]
        self.assertEqual(len(rows), 1)
        text = json.dumps(rows[0], ensure_ascii=False)
        self.assertNotIn("Boshqa Bank", text)
        self.assertEqual(rows[0]["details"]["state"], "wrong_organization")
        self.assertEqual(len(rows[0]["details"]["sha256"]), 64)

    def test_only_admin_installs(self):
        self.login_as("kuzatuvchi", "viewer")
        response = self.upload(sign(self.current_payload()))
        self.assertEqual(response.status_code, 403)

    def test_status_after_tampering_with_the_stored_blob_shows_nothing(self):
        self.upload(sign(self.current_payload()))
        record = self.store.get_settings()
        envelope = json.loads(base64.b64decode(record["licenseBlob"]))
        envelope["payload"]["organization"] = "Soxta"
        self.store.save_settings({"licenseBlob": base64.b64encode(canonical(envelope)).decode()}, actor="sinov")
        info = self.get("/api/license").json()
        self.assertEqual(info["state"], "invalid")
        self.assertFalse(info["valid"])
        self.assertIsNone(info["holder"])
        self.assertNotIn("Soxta", json.dumps(info, ensure_ascii=False))

    def test_changing_the_organisation_name_after_import_is_reported(self):
        self.upload(sign(self.current_payload()))
        settings = {"organization": "Boshqa nom"}
        self.assertEqual(self.put("/api/settings", settings).status_code, 200)
        info = self.get("/api/license").json()
        self.assertEqual(info["state"], "wrong_organization")
        self.assertEqual(info["holder"], ORG)

    def test_no_key_on_this_install(self):
        self.context.license_key = None
        self.store.save_settings({"licenseBlob": base64.b64encode(sign(self.current_payload())).decode()}, actor="sinov")
        info = self.get("/api/license").json()
        self.assertEqual(info["state"], "unverifiable")
        self.assertFalse(info["configured"])
        self.assertIsNone(info["holder"])
        refused = self.upload(sign(self.current_payload()))
        self.assertEqual(refused.status_code, 400)
        self.assertEqual(refused.json()["state"], "unverifiable")

    def test_settings_do_not_return_the_licence_file(self):
        self.upload(sign(self.current_payload()))
        self.assertNotIn("licenseBlob", self.get("/api/settings").json())


class EnforcedApiTest(SettingsApiCase):
    """With ``--enforce-license`` an expired or tampered licence blocks new audits only; history and export stay."""

    def enforced_client(self):
        from fastapi.testclient import TestClient
        from arkon.api import create_app
        app = create_app(self.data_dir / "enforced", self.root, allow_test_host=True, enforce_license=True)
        client = TestClient(app)
        client.__enter__()
        self.addCleanup(client.__exit__, None, None, None)
        csrf = client.get("/api/bootstrap").json()["csrf"]
        made = client.post("/api/setup", json={"username": "admin", "password": "Test-password-42!"}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(made.status_code, 200, made.text)
        return app, client, {"X-CSRF-Token": made.json()["csrf"]}

    def test_expired_licence_blocks_new_audit_but_history_and_status_stay_open(self):
        app, client, headers = self.enforced_client()
        context = app.state.arkon
        context.license_key = PUBLIC
        now = datetime.now(timezone.utc)
        expired = payload(deviceId=None, issuedAt=iso(now - timedelta(days=90)), expiresAt=iso(now - timedelta(days=1)))
        self.assertEqual(client.put("/api/settings", json={"organization": "Namuna Bank"}, headers=headers).status_code, 200)
        context.store.save_settings({"licenseBlob": stored(expired)}, actor="sinov")
        info = client.get("/api/license").json()
        self.assertEqual(info["state"], "expired")
        self.assertEqual(info["holder"], "Namuna Bank")
        self.assertEqual(info["behaviour"]["newAudits"], "blocked")
        blocked = client.post("/api/audits", json={"scope": "127.0.0.1"}, headers=headers)
        self.assertEqual(blocked.status_code, 403)
        self.assertIn("litsenziya", blocked.json()["detail"].lower())
        self.assertEqual(client.get("/api/audits").status_code, 200)
        self.assertEqual(client.get("/api/findings").status_code, 200)
        self.assertEqual(client.get("/api/license").status_code, 200)


if __name__ == "__main__":
    unittest.main()
