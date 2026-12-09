"""RISK-03, RISK-05, RISK-06: the operator's records of the risk formula, their validation and where they are stored."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from arkon.risk_inputs import (MAX_MITIGATION_DAYS, apply_asset_patch, basis, build_inputs, criticality_level, inputs_digest, mitigation_state, policy_digest,
                               revoke_mitigation, suggest_criticality, validate_asset_key, validate_mitigation)
from arkon.storage import Store
from backend.tests.risk_fixtures import NOW, asset_of, device, mitigation, when

NOW_TEXT = when(0)
RECORD = {"id": "vuln-abc", "assetId": "asset-0123456789abcdef0123", "issueId": "CVE-2026-99001", "title": "Sinov zaifligi"}


def soon(days):
    """A real-clock instant (the Store judges expiry by its own clock)."""
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


class AssetRecordTests(unittest.TestCase):
    def patch(self, old, kind, key, patch, actor="operator"):
        return apply_asset_patch(old, kind, key, patch, actor, NOW_TEXT)

    def test_criticality_accepts_numbers_and_names_and_clears_with_unset_words(self):
        for value, expected in ((1, 1), (4, 4), ("Yuqori", 3), (" kritik ", 4), ("o‘rta", 2)):
            self.assertEqual(criticality_level(value), expected)
        for value in (None, "", "belgilanmagan", "unset"):
            self.assertIsNone(criticality_level(value))
        for value in (0, 5, True, 2.0, "juda muhim", [], {}):
            with self.assertRaises(ValueError, msg=repr(value)):
                criticality_level(value)

    def test_a_criticality_needs_a_reason_and_records_who_and_when(self):
        record = self.patch(None, "device", "asset-0123456789abcdef0123", {"criticality": 4, "reason": "Domen kontrolleri"}, "admin")
        self.assertEqual(record["criticality"], {"level": 4, "name": "Kritik", "reason": "Domen kontrolleri", "by": "admin", "at": NOW_TEXT})
        self.assertEqual(record["history"][-1]["by"], "admin")
        for patch in ({"criticality": 4}, {"criticality": 4, "reason": "x"}, {"criticality": 4, "reason": "a\x00b" * 3}, {"criticality": 4, "reason": "a" * 501}):
            with self.assertRaises(ValueError, msg=str(patch)):
                self.patch(None, "device", "asset-0123456789abcdef0123", patch)

    def test_clearing_returns_to_belgilanmagan_and_keeps_the_history(self):
        first = self.patch(None, "group", "server", {"criticality": 3, "reason": "Server guruhi"})
        cleared = self.patch(first, "group", "server", {"criticality": "belgilanmagan"})
        self.assertIsNone(cleared["criticality"])
        self.assertEqual(len(cleared["history"]), 2)
        self.assertEqual(first["criticality"]["level"], 3, "the old record is not modified")

    def test_internet_facing_is_a_device_flag_with_a_reason_and_only_true_or_false(self):
        record = self.patch(None, "device", "asset-0123456789abcdef0123", {"internetFacing": True, "reason": "NAT orqali 443 ochilgan"})
        self.assertEqual(record["internetFacing"]["value"], True)
        self.assertEqual(self.patch(record, "device", "asset-0123456789abcdef0123", {"internetFacing": None})["internetFacing"], None)
        for value in ("yes", 1, 0, "true"):
            with self.assertRaises(ValueError, msg=repr(value)):
                self.patch(None, "device", "asset-0123456789abcdef0123", {"internetFacing": value, "reason": "sabab matni"})
        with self.assertRaises(ValueError):
            self.patch(None, "group", "server", {"internetFacing": True, "reason": "guruh uchun emas"})

    def test_only_the_three_fields_can_be_changed_and_a_patch_cannot_be_empty(self):
        for patch in ({}, {"owner": "x"}, {"criticality": 1, "reason": "yaxshi sabab", "by": "kimdir"}, {"reason": "yolg‘iz sabab matni"}, None, []):
            with self.assertRaises(ValueError, msg=repr(patch)):
                self.patch(None, "device", "asset-0123456789abcdef0123", patch)

    def test_keys_are_validated(self):
        self.assertEqual(validate_asset_key("device", "asset-0123456789abcdef0123"), "asset-0123456789abcdef0123")
        self.assertEqual(validate_asset_key("group", "camera"), "camera")
        for kind, key in (("device", ""), ("device", "../x"), ("device", "a b"), ("device", "x" * 81), ("group", "domen"), ("host", "x"), ("device", None)):
            with self.assertRaises(ValueError, msg=(kind, key)):
                validate_asset_key(kind, key)


class MitigationRecordTests(unittest.TestCase):
    def make(self, **overrides):
        payload = {"recordId": "vuln-abc", "description": "Port 445 ekran orqali yopildi", "evidenceRef": "CHG-1042 (ticket)", "expiresAt": when(30), **overrides}
        return validate_mitigation(payload, known_record=RECORD, actor="admin", now=NOW_TEXT)

    def test_a_mitigation_takes_its_identity_from_the_record_not_from_the_caller(self):
        value = self.make()
        self.assertEqual((value["recordId"], value["assetId"], value["issueId"], value["by"]), ("vuln-abc", RECORD["assetId"], "CVE-2026-99001", "admin"))
        self.assertEqual((value["createdAt"], value["revokedAt"]), (NOW_TEXT, None))
        self.assertEqual(mitigation_state(value, NOW), "active")

    def test_evidence_reference_description_and_a_future_bounded_expiry_are_required(self):
        for override in ({"evidenceRef": ""}, {"evidenceRef": "ab"}, {"description": "qisqa"}, {"expiresAt": when(-1)}, {"expiresAt": when(0)}, {"expiresAt": "ertaga"},
                         {"expiresAt": None}, {"expiresAt": when(MAX_MITIGATION_DAYS + 1)}):
            with self.assertRaises(ValueError, msg=str(override)):
                self.make(**override)
        self.assertTrue(self.make(expiresAt=when(MAX_MITIGATION_DAYS)))

    def test_an_unknown_record_or_extra_fields_are_refused(self):
        with self.assertRaises(ValueError):
            validate_mitigation({"recordId": "vuln-x", "description": "yetarlicha uzun matn", "evidenceRef": "ref-123", "expiresAt": when(5)}, known_record=None, actor="a", now=NOW_TEXT)
        with self.assertRaises(ValueError):
            self.make(by="boshqa")
        with self.assertRaises(ValueError):
            validate_mitigation([], known_record=RECORD, actor="a", now=NOW_TEXT)

    def test_revoking_ends_the_effect_once_and_needs_a_reason(self):
        value = self.make()
        revoked = revoke_mitigation(value, "Qoida o‘chirildi", "admin", when(1))
        self.assertEqual(mitigation_state(revoked, when(0.5)), "active")
        self.assertEqual(mitigation_state(revoked, when(1.5)), "revoked")
        with self.assertRaises(ValueError):
            revoke_mitigation(revoked, "yana bir sabab", "admin", when(2))
        with self.assertRaises(ValueError):
            revoke_mitigation(value, "x", "admin", when(2))
        self.assertIsNone(value["revokedAt"], "the old record is not modified")

    def test_states_follow_the_dates_and_incomplete_records_are_invalid(self):
        value = self.make(expiresAt=when(5))
        self.assertEqual([mitigation_state(value, when(day)) for day in (-1, 0, 4.9, 5, 9)], ["not_started", "active", "active", "expired", "expired"])
        for key in ("evidenceRef", "by", "description", "createdAt", "expiresAt"):
            self.assertEqual(mitigation_state({**value, key: ""}, NOW), "invalid", key)
        self.assertEqual(mitigation_state({**value, "expiresAt": "kech"}, NOW), "invalid")


class InputsTests(unittest.TestCase):
    def assets(self):
        group = apply_asset_patch(None, "group", "camera", {"criticality": 2, "reason": "Kameralar uchun"}, "admin", NOW_TEXT)
        host = apply_asset_patch(None, "device", "asset-0123456789abcdef0123", {"criticality": 4, "reason": "Asosiy server", "internetFacing": True}, "admin", NOW_TEXT)
        return [group, host, {"kind": "device", "key": "asset-cleared", "criticality": None, "internetFacing": None}, "buzilgan"]

    def test_the_inputs_hold_only_set_values_and_cleared_or_damaged_records_are_left_out(self):
        value = build_inputs(self.assets(), [mitigation("vuln-b", ident="mit-b"), mitigation("vuln-a", ident="mit-a"), "x"])
        self.assertEqual(sorted(value["criticality"]["devices"]), ["asset-0123456789abcdef0123"])
        self.assertEqual(sorted(value["criticality"]["groups"]), ["camera"])
        self.assertEqual(value["exposure"]["asset-0123456789abcdef0123"]["internetFacing"], True)
        self.assertEqual([item["id"] for item in value["mitigations"]], ["mit-a", "mit-b"])

    def test_the_digest_follows_the_records_and_not_their_order_or_the_clock(self):
        one = build_inputs(self.assets(), [mitigation("vuln-a", ident="mit-a"), mitigation("vuln-b", ident="mit-b")])
        two = build_inputs(list(reversed(self.assets())), [mitigation("vuln-b", ident="mit-b"), mitigation("vuln-a", ident="mit-a")])
        self.assertEqual(inputs_digest(one), inputs_digest({**two, "at": when(9)}))
        changed = build_inputs(self.assets(), [mitigation("vuln-a", ident="mit-a")])
        self.assertNotEqual(inputs_digest(one), inputs_digest(changed))

    def test_the_basis_changes_when_a_mitigation_expires_even_though_the_records_do_not(self):
        value = build_inputs([], [mitigation("vuln-a", ident="mit-a", expires=5)])
        before = basis({**value, "at": when(1)}, policy_version=1, knowledge_sequence=3, policy={})
        after = basis({**value, "at": when(6)}, policy_version=1, knowledge_sequence=3, policy={})
        self.assertEqual(before["activeMitigations"], ["mit-a"])
        self.assertEqual(after["activeMitigations"], [])
        self.assertNotEqual(before["mitigations"], after["mitigations"])
        self.assertEqual({key: before[key] for key in ("criticality", "exposure", "algorithm", "fingerprint")}, {key: after[key] for key in ("criticality", "exposure", "algorithm", "fingerprint")})

    def test_the_basis_notices_a_changed_policy_even_when_its_version_stays(self):
        one = basis({"at": NOW_TEXT}, policy_version=1, policy={"assetCriticality": {"host-1": 2}})
        two = basis({"at": NOW_TEXT}, policy_version=1, policy={"assetCriticality": {"host-1": 3}})
        self.assertNotEqual(one["policy"], two["policy"])
        self.assertEqual(policy_digest({"notes": "faqat izoh"}), policy_digest({"notes": "boshqa izoh"}), "fields the formula does not read do not count")
        self.assertEqual(policy_digest(None), policy_digest({}))


class SuggestionTests(unittest.TestCase):
    def test_a_domain_controller_is_proposed_only_from_its_own_cim_role(self):
        controller = device(inventory={"computer": [{"DomainRole": 5}]})
        proposal = suggest_criticality(controller)
        self.assertEqual((proposal["level"], proposal["basis"]), (4, "domain_controller"))
        self.assertIn("faqat taklif", proposal["text"])
        for other in (device(), device(inventory={"computer": [{"DomainRole": 3}]}), device(inventory={"computer": [{"DomainRole": 5}, {"DomainRole": 5}]}),
                      device(inventory={"computer": [{"DomainRole": "5"}]}), device(inventory={"computer": []}), device(type="Server", category="server")):
            self.assertIsNone(suggest_criticality(other), other.get("inventory"))
        self.assertIsNone(suggest_criticality(None))

    def test_printers_cameras_and_recorders_are_proposed_only_when_the_device_declared_it(self):
        self.assertEqual(suggest_criticality(device(type="Printer", category="printer"))["level"], 1)
        self.assertEqual(suggest_criticality(device(type="Kamera", category="camera"))["level"], 2)
        self.assertEqual(suggest_criticality(device(type="NVR / DVR", category="camera"))["level"], 3)
        self.assertIsNone(suggest_criticality(device(type="Printer", category="server")))
        self.assertIsNone(suggest_criticality(device(name="printer-01", ip="192.0.2.99")))


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "data")
        self.addCleanup(self.store.close)

    def test_records_are_stored_encrypted_in_the_workflow_layer_with_audit_events(self):
        self.store.set_risk_asset("device", "asset-0123456789abcdef0123", {"criticality": 3, "reason": "Fayl server", "internetFacing": False}, actor="admin")
        record = self.store.add_mitigation({"recordId": "vuln-abc", "description": "Ekran qoidasi qo‘shildi", "evidenceRef": "CHG-77", "expiresAt": soon(20)}, RECORD, actor="admin")
        self.assertTrue(record["id"].startswith("mit-"))
        self.assertEqual(self.store.risk_inputs()["criticality"]["devices"]["asset-0123456789abcdef0123"]["level"], 3)
        actions = [event["action"] for event in self.store.list_events(20)]
        self.assertIn("risk.asset.updated", actions)
        self.assertIn("risk.mitigation.added", actions)
        self.assertTrue(self.store.verify_log()["valid"])
        raw = sqlite3.connect(Path(self.tmp.name) / "data" / "arkon.sqlite3").execute("SELECT payload FROM records WHERE collection IN ('riskasset','mitigation')").fetchall()
        self.assertEqual(len(raw), 2)
        for (payload,) in raw:
            self.assertNotIn(b"Fayl server", payload)
            self.assertNotIn(b"CHG-77", payload)

    def test_a_mitigation_for_an_unknown_record_and_an_expired_one_are_refused_and_nothing_is_stored(self):
        with self.assertRaises(ValueError):
            self.store.add_mitigation({"recordId": "vuln-abc", "description": "Ekran qoidasi qo‘shildi", "evidenceRef": "CHG-77", "expiresAt": soon(20)}, None)
        with self.assertRaises(ValueError):
            self.store.add_mitigation({"recordId": "vuln-abc", "description": "Ekran qoidasi qo‘shildi", "evidenceRef": "CHG-77", "expiresAt": "2001-01-01T00:00:00Z"}, RECORD)
        self.assertEqual(self.store.list_mitigations(), [])

    def test_revoking_is_kept_and_listed_and_an_unknown_id_is_not_found(self):
        record = self.store.add_mitigation({"recordId": "vuln-abc", "description": "Ekran qoidasi qo‘shildi", "evidenceRef": "CHG-77", "expiresAt": soon(5)}, RECORD, actor="admin")
        revoked = self.store.revoke_mitigation(record["id"], "Qoida olib tashlandi", actor="auditor")
        self.assertEqual((revoked["revokedBy"], self.store.list_mitigations()[0]["revokedAt"] is not None), ("auditor", True))
        with self.assertRaises(KeyError):
            self.store.revoke_mitigation("mit-yoq", "sabab matni yozildi", actor="admin")
        with self.assertRaises(ValueError):
            self.store.revoke_mitigation(record["id"], "yana bekor qilish", actor="admin")

    def test_backup_restore_and_prune_keep_the_records_consistent(self):
        self.store.setup("admin", "Test-password-42!")
        self.store.set_risk_asset("group", "server", {"criticality": 2, "reason": "Server guruhi"}, actor="admin")
        run = {"auditId": "audit-1", "complete": True, "resultStatus": "complete", "devices": [], "findings": [], "finishedAt": "2020-01-01T00:00:00Z"}
        self.store.save_run(run)
        self.store.add_reassessment("audit-1", lambda stored, versions: {"reason": "Sinov uchun qayta baholash", "summary": {}}, actor="admin")
        blob = self.store.backup("Backup-password-42!")
        other = Store(Path(self.tmp.name) / "other")
        self.addCleanup(other.close)
        other.restore("Backup-password-42!", blob)
        self.assertEqual(other.risk_inputs()["criticality"]["groups"]["server"]["level"], 2)
        self.assertEqual([item["version"] for item in other.list_reassessments("audit-1")], [1])
        result = self.store.prune_runs(1)
        self.assertEqual(result["deletedIds"], ["audit-1"])
        self.assertEqual(self.store.list_reassessments("audit-1"), [])
        self.assertEqual(self.store.risk_inputs()["criticality"]["groups"]["server"]["level"], 2, "operator records are not tied to one audit")

    def test_restore_refuses_a_malformed_risk_record_id(self):
        self.store.setup("admin", "Test-password-42!")
        blob = self.store.backup("Backup-password-42!")
        import hashlib, secrets
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from arkon.storage import BACKUP_MAGIC, PBKDF_ROUNDS
        offset = len(BACKUP_MAGIC)
        salt, nonce = blob[offset:offset + 16], blob[offset + 16:offset + 28]
        key = hashlib.pbkdf2_hmac("sha256", b"Backup-password-42!", salt, PBKDF_ROUNDS)
        data = json.loads(AESGCM(key).decrypt(nonce, blob[offset + 28:], BACKUP_MAGIC + salt))
        data["records"].append({"collection": "riskasset", "id": "../zararli", "value": {"kind": "group", "key": "server"}})
        raw = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        salt2, nonce2 = secrets.token_bytes(16), secrets.token_bytes(12)
        key2 = hashlib.pbkdf2_hmac("sha256", b"Backup-password-42!", salt2, PBKDF_ROUNDS)
        bad = BACKUP_MAGIC + salt2 + nonce2 + AESGCM(key2).encrypt(nonce2, raw, BACKUP_MAGIC + salt2)
        with self.assertRaises(ValueError):
            self.store.restore("Backup-password-42!", bad)

    def test_reassessment_numbers_grow_by_one_and_a_failed_builder_stores_nothing(self):
        self.store.save_run({"auditId": "audit-2", "complete": True, "resultStatus": "complete", "devices": [], "findings": []})
        for expected in (1, 2, 3):
            value = self.store.add_reassessment("audit-2", lambda run, versions: {"reason": "sabab " + str(len(versions)), "summary": {}}, actor="admin")
            self.assertEqual(value["version"], expected)
        def refuse(run, versions):
            raise ValueError("asos o‘zgarmagan")
        with self.assertRaises(ValueError):
            self.store.add_reassessment("audit-2", refuse, actor="admin")
        self.assertEqual([item["version"] for item in self.store.list_reassessments("audit-2")], [1, 2, 3])
        with self.assertRaises(KeyError):
            self.store.add_reassessment("audit-yoq", lambda run, versions: {}, actor="admin")


if __name__ == "__main__":
    unittest.main()
