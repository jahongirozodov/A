"""VUL-16: the written-permission record and the per-run confirmation that V2 safe confirmation needs."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest

from arkon.safe_confirmation import MAX_VALIDITY_DAYS, SafeConfirmation, confirmation_from_request, validate_permission

NOW = datetime(2026, 12, 9, 8, 0, tzinfo=timezone.utc)


def form(**changes):
    value = {"grantedBy": "Karimov A., axborot xavfsizligi boshlig‘i", "documentRef": "Buyruq № 12 (2026-12-01)", "scope": ["192.0.2.0/24"],
             "exclusions": ["192.0.2.50"], "expiresAt": (NOW + timedelta(days=10)).isoformat()}
    value.update(changes)
    return value


def record(**changes):
    return validate_permission(form(**changes), actor="admin", now=NOW)


class PermissionRecordTests(unittest.TestCase):
    def test_complete_record_keeps_who_document_scope_exclusions_and_expiry(self):
        item = record()
        self.assertEqual((item["grantedBy"], item["documentRef"], item["scope"], item["exclusions"], item["level"]),
                         ("Karimov A., axborot xavfsizligi boshlig‘i", "Buyruq № 12 (2026-12-01)", ["192.0.2.0/24"], ["192.0.2.50"], "V2"))
        self.assertEqual(item["steps"], ["nuclei_template"])
        self.assertEqual((item["createdBy"], item["revokedAt"]), ("admin", None))
        self.assertTrue(item["id"].startswith("v2p-"))

    def test_every_required_part_is_required(self):
        for field in ("grantedBy", "documentRef", "scope", "expiresAt"):
            with self.subTest(field=field):
                value = form()
                value.pop(field)
                with self.assertRaises(ValueError):
                    validate_permission(value, actor="admin", now=NOW)
        for changes in ({"grantedBy": "  "}, {"grantedBy": "ab"}, {"documentRef": ""}, {"documentRef": "x" * 201}, {"scope": []}, {"scope": ""},
                        {"scope": ["intranet.example.org"]}, {"scope": ["192.0.2.0/24", "host-name"]}, {"scope": [5]}, {"exclusions": ["db.example.org"]},
                        {"scope": ["999.1.1.1"]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                record(**changes)

    def test_expiry_must_be_in_the_future_with_a_time_zone_and_not_too_far(self):
        for value in ((NOW - timedelta(seconds=1)).isoformat(), NOW.isoformat(), "2026-12-20T10:00:00", "kecha", 5, None,
                      (NOW + timedelta(days=MAX_VALIDITY_DAYS + 1)).isoformat()):
            with self.subTest(value=value), self.assertRaises(ValueError):
                record(expiresAt=value)
        self.assertTrue(record(expiresAt=(NOW + timedelta(days=MAX_VALIDITY_DAYS)).isoformat()))

    def test_exploitation_level_and_unknown_fields_do_not_exist(self):
        for changes in ({"level": "E"}, {"level": "V1"}, {"exploit": True}, {"payload": "x"}, {"steps": ["exploit"]}, {"steps": []},
                        {"steps": ["nuclei_template", "nuclei_template"]}, {"steps": "nuclei_template"}, {"credentials": "x"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                record(**changes)
        with self.assertRaises(ValueError):
            validate_permission([], actor="admin", now=NOW)


class ConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.permission = record()

    def find(self, ident):
        return self.permission if ident == self.permission["id"] else None

    def test_absent_choice_means_plain_v1(self):
        for value in (None, {}, False):
            self.assertIsNone(confirmation_from_request(value, self.find, "auditor", NOW))

    def test_choice_needs_operator_confirmation_and_a_live_record(self):
        good = {"permissionId": self.permission["id"], "confirmed": True}
        confirmation = confirmation_from_request(good, self.find, "auditor", NOW)
        self.assertEqual((confirmation.confirmed_by, confirmation.summary()["permissionId"]), ("auditor", self.permission["id"]))
        for bad in ({"permissionId": self.permission["id"]}, {**good, "confirmed": "true"}, {**good, "confirmed": 1}, {**good, "confirmed": False},
                    {"permissionId": "v2p-unknown", "confirmed": True}, {"permissionId": 5, "confirmed": True}, {**good, "extra": 1}, "yes", [1]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                confirmation_from_request(bad, self.find, "auditor", NOW)

    def test_revoked_or_expired_record_cannot_be_chosen(self):
        self.permission["revokedAt"] = NOW.isoformat()
        with self.assertRaises(ValueError):
            confirmation_from_request({"permissionId": self.permission["id"], "confirmed": True}, self.find, "auditor", NOW)
        self.permission["revokedAt"] = None
        with self.assertRaises(ValueError):
            confirmation_from_request({"permissionId": self.permission["id"], "confirmed": True}, self.find, "auditor", NOW + timedelta(days=11))

    def test_allows_checks_scope_exclusions_expiry_step_and_revocation_at_the_time_of_use(self):
        confirmation = SafeConfirmation(self.permission, "auditor", NOW.isoformat())
        self.assertEqual(confirmation.allows("192.0.2.9", "nuclei_template", NOW), (True, ""))
        self.assertFalse(confirmation.allows("192.0.2.50", "nuclei_template", NOW)[0], "excluded")
        self.assertFalse(confirmation.allows("198.51.100.1", "nuclei_template", NOW)[0], "outside the scope")
        self.assertFalse(confirmation.allows("not-an-ip", "nuclei_template", NOW)[0])
        self.assertFalse(confirmation.allows("192.0.2.9", "exploit", NOW)[0], "an unknown step is never allowed")
        self.assertFalse(confirmation.allows("192.0.2.9", "nuclei_template", NOW + timedelta(days=10))[0], "expired exactly at the expiry time")
        valid = {"state": True}
        revocable = SafeConfirmation(self.permission, "auditor", NOW.isoformat(), lambda: valid["state"])
        self.assertTrue(revocable.allows("192.0.2.9", "nuclei_template", NOW)[0])
        valid["state"] = False
        allowed, reason = revocable.allows("192.0.2.9", "nuclei_template", NOW)
        self.assertFalse(allowed)
        self.assertIn("bekor qilingan", reason)

    def test_summary_holds_no_secret_and_names_who_permitted_and_who_confirmed(self):
        summary = SafeConfirmation(self.permission, "auditor", NOW.isoformat()).summary()
        self.assertEqual(set(summary), {"level", "permissionId", "grantedBy", "documentRef", "scope", "exclusions", "expiresAt", "steps", "confirmedBy", "confirmedAt"})


if __name__ == "__main__":
    unittest.main()
