"""LAN-06: owner and location on an inventory card. Operator text is validated, attributed and audit-logged; imported values stay visible; stored audits never change."""
from __future__ import annotations

import copy
import tempfile
import unittest

from fastapi.testclient import TestClient

from backend.arkon.api import create_app
from backend.arkon.asset_profiles import MAX_TEXT, apply_patch, card_view
from backend.arkon.inventory_identity import inventory_id
from backend.arkon.storage import Store

PASSWORD = "Test-password-42!"
NOW = "2026-12-10T10:00:00Z"
MAC = "aa:bb:cc:00:00:01"


def run(audit_id, source="network", devices=()):
    return {"auditId": audit_id, "source": source, "startedAt": "2026-12-01T10:00:00Z", "finishedAt": "2026-12-01T10:05:00Z", "complete": True,
            "resultStatus": "complete", "scope": "10.1.0.0/24", "devices": list(devices), "findings": [], "configuration": {}}


def device(ip, mac=MAC, **extra):
    return {"id": "d-" + ip, "ip": ip, "mac": mac, "name": ip, "status": "checked", "responsive": True, "checks": [], "services": [], "findings": [], **extra}


class PatchTests(unittest.TestCase):
    def test_a_value_is_cleaned_attributed_and_kept_in_a_bounded_history(self):
        record = apply_patch(None, "asset-1", {"owner": "  IT   bo‘limi ", "location": "Server xonasi, 2-qavat"}, "admin", NOW)
        self.assertEqual(record["owner"], {"value": "IT bo‘limi", "by": "admin", "at": NOW})
        self.assertEqual(record["location"]["value"], "Server xonasi, 2-qavat")
        self.assertEqual(record["history"][-1]["changes"], {"owner": "IT bo‘limi", "location": "Server xonasi, 2-qavat"})
        later = apply_patch(record, "asset-1", {"owner": "Tarmoq guruhi"}, "auditor", "2026-12-11T10:00:00Z")
        self.assertEqual((later["owner"]["value"], later["owner"]["by"], later["location"]["value"]), ("Tarmoq guruhi", "auditor", "Server xonasi, 2-qavat"))
        self.assertEqual(len(later["history"]), 2)
        self.assertEqual(record["owner"]["value"], "IT bo‘limi", "the old record is never modified")

    def test_an_empty_or_null_value_clears_the_field_and_says_so_in_the_history(self):
        record = apply_patch(None, "asset-1", {"owner": "IT"}, "admin", NOW)
        cleared = apply_patch(record, "asset-1", {"owner": "   "}, "admin", NOW)
        self.assertIsNone(cleared["owner"])
        self.assertEqual(cleared["history"][-1]["changes"], {"owner": None})
        self.assertIsNone(apply_patch(record, "asset-1", {"owner": None}, "admin", NOW)["owner"])

    def test_invalid_changes_are_refused_not_trimmed(self):
        record = apply_patch(None, "asset-1", {"owner": "IT"}, "admin", NOW)
        for patch in ({}, None, [], {"owner": "x" * (MAX_TEXT + 1)}, {"owner": "bo‘lim\x00"}, {"location": "a\nb\x07"}, {"owner": 7}, {"owner": ["IT"]},
                      {"criticality": 4}, {"owner": "IT", "note": "x"}, {"owner": "IT"}, {"location": None}):
            with self.assertRaises(ValueError, msg=repr(patch)):
                apply_patch(record, "asset-1", patch, "admin", NOW)

    def test_the_limit_is_exact(self):
        self.assertEqual(apply_patch(None, "a", {"owner": "x" * MAX_TEXT}, "admin", NOW)["owner"]["value"], "x" * MAX_TEXT)

    def test_the_history_is_bounded(self):
        record = None
        for index in range(130):
            record = apply_patch(record, "a", {"owner": f"Mas’ul {index}"}, "admin", NOW)
        self.assertEqual(len(record["history"]), 100)
        self.assertEqual(record["history"][-1]["changes"], {"owner": "Mas’ul 129"})


class CardViewTests(unittest.TestCase):
    def test_nothing_known_is_shown_as_nothing_not_as_a_default(self):
        view = card_view(None, {"id": "a"})
        self.assertEqual(view["owner"], {"value": None, "source": None, "by": None, "at": None, "evidenceValue": None})
        self.assertEqual(view["location"]["value"], None)
        self.assertEqual(view["history"], [])

    def test_an_imported_value_is_named_as_evidence_and_never_erased_by_the_operator(self):
        evidence_only = card_view(None, {"owner": "Import egasi", "location": ""})
        self.assertEqual((evidence_only["owner"]["value"], evidence_only["owner"]["source"]), ("Import egasi", "evidence"))
        self.assertIsNone(evidence_only["location"]["value"], "an empty import value is not a value")
        profile = apply_patch(None, "a", {"owner": "Operator egasi"}, "admin", NOW)
        both = card_view(profile, {"owner": "Import egasi"})
        self.assertEqual((both["owner"]["value"], both["owner"]["source"], both["owner"]["evidenceValue"]), ("Operator egasi", "operator", "Import egasi"))
        same = card_view(apply_patch(None, "a", {"owner": "Import egasi"}, "admin", NOW), {"owner": "Import egasi"})
        self.assertIsNone(same["owner"]["evidenceValue"])

    def test_damaged_input_does_not_break_the_card(self):
        self.assertEqual(card_view("x", {"owner": 5, "location": None})["owner"]["value"], None)
        self.assertEqual(card_view({"owner": "text", "history": None}, {})["owner"]["value"], None)


class ProfileApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app(self.tmp.name, allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(lambda: self.client.__exit__(None, None, None))
        self.store = self.app.state.arkon.store
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        made = self.client.post("/api/setup", json={"username": "admin", "password": PASSWORD}, headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(made.status_code, 200, made.text)
        self.csrf = made.json()["csrf"]
        self.asset = inventory_id("10.1.0.2", MAC)
        self.store.save_run(run("A1", devices=[device("10.1.0.2")]))
        self.store.save_run(run("I1", source="import", devices=[device("10.1.0.9", None, owner="Import egasi", location="Import xonasi")]))

    def put(self, asset, payload, headers=True):
        return self.client.put(f"/api/inventory/{asset}/profile", json=payload, headers={"X-CSRF-Token": self.csrf} if headers else {})

    def item(self, asset):
        return next(entry for entry in self.client.get("/api/inventory").json()["items"] if entry["id"] == asset)

    def test_the_inventory_carries_an_empty_profile_until_an_operator_writes_one(self):
        profile = self.item(self.asset)["profile"]
        self.assertEqual((profile["owner"]["value"], profile["location"]["value"], profile["criticality"]), (None, None, None))

    def test_an_operator_writes_owner_and_location_and_the_log_names_the_fields_only(self):
        reply = self.put(self.asset, {"owner": "IT bo‘limi", "location": "Server xonasi"})
        self.assertEqual(reply.status_code, 200, reply.text)
        profile = reply.json()["profile"]
        self.assertEqual((profile["owner"]["value"], profile["owner"]["source"], profile["owner"]["by"]), ("IT bo‘limi", "operator", "admin"))
        self.assertEqual(self.item(self.asset)["profile"]["location"]["value"], "Server xonasi")
        events = [event for event in self.store.list_events() if event["action"] == "inventory.profile.updated"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["reference"], self.asset)
        self.assertNotIn("Server xonasi", str(events[0]["details"]))
        self.assertEqual(events[0]["details"], {"fields": ["location", "owner"]})

    def test_an_imported_value_stays_visible_next_to_the_operator_value(self):
        imported = inventory_id("10.1.0.9", None)
        before = self.item(imported)["profile"]
        self.assertEqual((before["owner"]["value"], before["owner"]["source"]), ("Import egasi", "evidence"))
        self.put(imported, {"owner": "Operator egasi"})
        after = self.item(imported)["profile"]
        self.assertEqual((after["owner"]["value"], after["owner"]["source"], after["owner"]["evidenceValue"]), ("Operator egasi", "operator", "Import egasi"))
        self.assertEqual(after["location"]["source"], "evidence")
        self.put(imported, {"owner": None})
        self.assertEqual(self.item(imported)["profile"]["owner"]["value"], "Import egasi", "clearing the operator value brings back the evidence, which was never erased")

    def test_a_stored_audit_snapshot_is_not_changed_by_the_card(self):
        before = copy.deepcopy(self.store.get_run("A1"))
        self.assertEqual(self.put(self.asset, {"owner": "IT", "location": "Xona"}).status_code, 200)
        self.assertEqual(self.store.get_run("A1"), before)
        self.assertNotIn("profile", str(self.store.get_run("A1")))

    def test_the_write_needs_a_session_a_token_a_known_asset_and_valid_text(self):
        self.assertEqual(self.put(self.asset, {"owner": "IT"}, headers=False).status_code, 403)
        self.assertEqual(self.put("asset-000000000000000000ff", {"owner": "IT"}).status_code, 400, "an asset the audits never saw gets no card")
        for payload in ({}, {"owner": "x" * (MAX_TEXT + 1)}, {"owner": "a\x00b"}, {"owner": 5}, {"criticality": 4}, {"owner": "IT", "extra": 1}):
            self.assertEqual(self.put(self.asset, payload).status_code, 400, payload)
        self.assertEqual(self.item(self.asset)["profile"]["owner"]["value"], None)
        self.client.post("/api/logout", json={}, headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(self.client.put(f"/api/inventory/{self.asset}/profile", json={"owner": "IT"}).status_code, 401)

    def test_a_viewer_reads_the_card_but_cannot_write_it(self):
        self.assertEqual(self.client.post("/api/users", json={"username": "observer", "password": PASSWORD, "role": "viewer"}, headers={"X-CSRF-Token": self.csrf}).status_code, 200)
        self.put(self.asset, {"owner": "IT"})
        self.client.post("/api/logout", json={}, headers={"X-CSRF-Token": self.csrf})
        csrf = self.client.get("/api/bootstrap").json()["csrf"]
        login = self.client.post("/api/login", json={"username": "observer", "password": PASSWORD}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(login.status_code, 200, login.text)
        self.csrf = login.json().get("csrf", csrf)
        self.assertEqual(self.put(self.asset, {"owner": "Boshqa"}).status_code, 403)
        self.assertEqual(self.item(self.asset)["profile"]["owner"]["value"], "IT")

    def test_the_device_criticality_set_through_the_risk_api_appears_on_the_card(self):
        self.assertEqual(self.client.put(f"/api/risk/assets/device/{self.asset}", json={"criticality": 4, "reason": "Asosiy server"}, headers={"X-CSRF-Token": self.csrf}).status_code, 200)
        level = self.item(self.asset)["profile"]["criticality"]
        self.assertEqual((level["level"], level["by"]), (4, "admin"))

    def test_the_profile_survives_a_backup_and_restore_of_the_store(self):
        self.put(self.asset, {"owner": "IT", "location": "Xona"})
        blob = self.store.backup("Zaxira-parol-2026!")
        self.assertNotIn("Xona".encode(), blob, "the backup is encrypted")
        with tempfile.TemporaryDirectory() as other_directory:
            other = Store(other_directory)
            try:
                other.restore("Zaxira-parol-2026!", blob)
                profile = next(item for item in other.get_inventory() if item["id"] == self.asset)["profile"]
                self.assertEqual((profile["owner"]["value"], profile["location"]["value"]), ("IT", "Xona"))
            finally:
                other.close()


if __name__ == "__main__":
    unittest.main()
