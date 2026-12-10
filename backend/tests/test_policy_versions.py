"""SET-09: the policy constructor keeps numbered versions (author, time, reason, difference, content) and every audit records the version it used."""
from __future__ import annotations

import tempfile
import unittest
from copy import deepcopy

from backend.arkon import policy_versions as pv
from backend.arkon.analysis import DEFAULT_POLICY, validate_policy
from backend.arkon.storage import Store
from backend.tests.settings_fixtures import PASSWORD, SettingsApiCase


class DiffTests(unittest.TestCase):
    def test_scalar_dict_and_list_changes_are_listed_with_their_section(self):
        old = {"version": 1, "name": "A", "windowsPolicy": {"passwordMinLength": 8}, "forbiddenSoftware": ["Apache/2.2"], "notes": "x"}
        new = {"version": 2, "name": "B", "windowsPolicy": {"passwordMinLength": 12, "inactiveAccountDays": 90}, "forbiddenSoftware": ["Apache/2.2", "IIS/6.0"]}
        rows = {row["path"]: row for row in pv.diff_policies(old, new)}
        self.assertEqual(rows["name"]["change"], "changed")
        self.assertEqual((rows["name"]["before"], rows["name"]["after"]), ("A", "B"))
        self.assertEqual((rows["windowsPolicy.passwordMinLength"]["before"], rows["windowsPolicy.passwordMinLength"]["after"]), (8, 12))
        self.assertEqual(rows["windowsPolicy.inactiveAccountDays"]["change"], "added")
        self.assertEqual(rows["windowsPolicy.inactiveAccountDays"]["sectionLabel"], "Windows siyosati")
        self.assertEqual(rows["notes"]["change"], "removed")
        self.assertEqual((rows["forbiddenSoftware"]["added"], rows["forbiddenSoftware"]["removed"]), (["IIS/6.0"], []))
        self.assertNotIn("version", rows)

    def test_no_change_gives_no_rows_and_nothing_is_modified(self):
        policy = {"version": 3, "a": {"b": [1, 2]}}
        before = deepcopy(policy)
        self.assertEqual(pv.diff_policies(policy, deepcopy(policy)), [])
        self.assertEqual(pv.diff_policies(policy, {**policy, "version": 9}), [])
        self.assertEqual(policy, before)

    def test_a_diff_of_something_that_is_not_a_policy_does_not_raise(self):
        for before, after in ((None, None), ("x", {"a": 1}), ({"a": 1}, None), ([], {}), (5, "y")):
            with self.subTest(before=before, after=after):
                rows = pv.diff_policies(before, after)
                self.assertIsInstance(rows, list)
        self.assertEqual([row["path"] for row in pv.diff_policies(None, {"a": 1})], ["a"])

    def test_the_list_summary_names_the_section_a_saved_section_belongs_to(self):
        record = {"version": 3, "by": "admin", "source": {"type": "section", "section": "riskSettings"}, "changeCount": 1, "policy": {"x": 1}}
        shown = pv.summary(record)
        self.assertEqual(shown["source"], {"type": "section", "section": "riskSettings", "sectionLabel": "Xavf dvigateli sozlamalari"})
        self.assertEqual(record["source"], {"type": "section", "section": "riskSettings"})  # the stored record is not changed
        self.assertEqual(pv.summary({**record, "source": {"type": "section", "section": "unknownPart"}})["source"]["sectionLabel"], "unknownPart")
        self.assertEqual(pv.summary({**record, "source": {"type": "manual"}})["source"], {"type": "manual"})
        self.assertNotIn("policy", shown)

    def test_empty_containers_added_by_validation_are_not_a_change(self):
        self.assertEqual(pv.diff_policies({"a": 1}, {"a": 1, "zones": [], "extra": {}}), [])
        self.assertEqual(pv.diff_policies({"a": 1, "zones": [], "extra": {}}, {"a": 1}), [])
        rows = pv.diff_policies({"a": 1}, {"a": 1, "zones": [{"name": "x"}]})
        self.assertEqual([(row["path"], row["change"]) for row in rows], [("zones", "added")])

    def test_a_reordered_list_is_reported_as_a_reorder_not_as_a_content_change(self):
        rows = pv.diff_policies({"l": [1, 2, 3]}, {"l": [3, 2, 1]})
        self.assertEqual(len(rows), 1)
        self.assertIn("tartibi", rows[0]["after"])

    def test_long_values_are_cut_and_the_record_is_capped(self):
        rows = pv.diff_policies({"notes": "a"}, {"notes": "b" * 5000})
        self.assertLessEqual(len(rows[0]["after"]), pv.MAX_TEXT)
        record = pv.make_record({"version": 2, "notes": "x"}, {"version": 1, **{f"k{i}": i for i in range(500)}}, version=2, by="admin", at="2026-12-09T00:00:00Z")
        self.assertEqual(len(record["changes"]), pv.MAX_CHANGES)
        self.assertTrue(record["changesCut"])
        self.assertEqual(record["changeCount"], 501)

    def test_the_hash_depends_on_the_content_only(self):
        self.assertEqual(pv.policy_sha256({"a": 1, "b": 2}), pv.policy_sha256({"b": 2, "a": 1}))
        self.assertNotEqual(pv.policy_sha256({"a": 1}), pv.policy_sha256({"a": 2}))
        self.assertEqual(pv.used_block({"version": 4, "name": "N", "x": 1})["sha256"], pv.policy_sha256({"version": 4, "name": "N", "x": 1}))

    def test_reasons_are_plain_text_of_a_sensible_length(self):
        self.assertIsNone(pv.clean_reason(None))
        self.assertIsNone(pv.clean_reason("   "))
        self.assertEqual(pv.clean_reason("  Parol   uzunligi  oshirildi "), "Parol uzunligi oshirildi")
        for bad in ("yo", "x" * 501, "sabab\x00bor", "sabab\nbor\x07"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                pv.clean_reason(bad)
        with self.assertRaises(ValueError):
            pv.clean_reason("", required=True)

    def test_secret_keys_are_refused_but_ordinary_parameters_are_not(self):
        pv.assert_no_secrets({"windowsPolicy": {"passwordMinLength": 12, "passwordComplexityRequired": True}, "name": "password policy"})
        for key in ("password", "privateKey", "authKey", "community", "token", "Secret", "api_key", "client-key"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                pv.assert_no_secrets({"section": [{"inner": {key: "x"}}]})


class VersionApiTests(SettingsApiCase):
    def test_the_first_save_creates_version_2_with_its_difference_against_the_built_in_policy(self):
        listed = self.get("/api/policy/versions").json()
        self.assertEqual([(item["version"], item["current"]) for item in listed["items"]], [(1, True)])
        self.assertEqual((listed["items"][0]["source"], listed["items"][0]["by"], listed["items"][0]["at"]), ({"type": "default"}, None, None))
        saved = self.save_policy(reason="Parol uzunligi talab qilindi", windowsPolicy={"passwordMinLength": 12})
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(saved.json()["version"], 2)
        self.assertNotIn("changeReason", saved.json())
        items = self.get("/api/policy/versions").json()["items"]
        self.assertEqual([(item["version"], item["current"]) for item in items], [(2, True), (1, False)])
        record = self.get("/api/policy/versions/2").json()
        self.assertEqual((record["by"], record["reason"], record["previousVersion"]), ("admin", "Parol uzunligi talab qilindi", 1))
        self.assertRegex(record["at"], r"^\d{4}-\d\d-\d\dT")
        self.assertEqual(record["source"], {"type": "manual"})
        self.assertEqual(record["policy"]["windowsPolicy"], {"passwordMinLength": 12})
        self.assertEqual(record["sha256"], pv.policy_sha256(record["policy"]))
        paths = {row["path"]: row for row in record["changes"]}
        self.assertEqual(paths["windowsPolicy.passwordMinLength"]["change"], "added")
        self.assertEqual(record["changeCount"], len(record["changes"]))
        self.assertTrue(self.get("/api/policy/versions/1").json()["policy"]["name"])

    def test_the_list_carries_the_section_names_the_page_shows_and_names_the_section_of_a_saved_section(self):
        listed = self.get("/api/policy/versions").json()
        self.assertEqual(listed["sectionLabels"]["riskSettings"], "Xavf dvigateli sozlamalari")
        self.assertEqual(listed["sectionLabels"]["windowsPolicy"], "Windows siyosati")
        self.assertEqual(self.put("/api/policy/sections/riskSettings", {"value": {"exposureSteps": 2}, "changeReason": "Qadam oshirildi"}).status_code, 200)
        newest = self.get("/api/policy/versions").json()["items"][0]
        self.assertEqual(newest["source"], {"type": "section", "section": "riskSettings", "sectionLabel": "Xavf dvigateli sozlamalari"})
        whole = self.get(f"/api/policy/versions/{newest['version']}").json()
        self.assertEqual(whole["source"], {"type": "section", "section": "riskSettings"})  # the stored record keeps its own form
        self.assertEqual(whole["policy"]["riskSettings"], {"exposureSteps": 2})

    def test_the_reason_is_optional_for_the_api_but_validated_when_given(self):
        self.assertEqual(self.save_policy(notes="a").status_code, 200)
        self.assertIsNone(self.get("/api/policy/versions/2").json()["reason"])
        for bad in ("yo", "x" * 501):
            with self.subTest(bad=bad):
                refused = self.save_policy(reason=bad, notes="b")
                self.assertEqual(refused.status_code, 400)
                self.assertIn("sabab", refused.json()["detail"])
        self.assertEqual(self.policy()["version"], 2)  # nothing was saved by the refused calls

    def test_a_policy_carrying_a_secret_is_refused_and_creates_no_version(self):
        for key in ("password", "token", "privateKey"):
            with self.subTest(key=key):
                refused = self.put("/api/policy", {**self.policy(), key: "x"})
                self.assertEqual(refused.status_code, 400)
                self.assertIn("omborda", refused.json()["detail"])
        self.assertEqual(self.policy()["version"], 1)
        self.assertEqual([item["version"] for item in self.get("/api/policy/versions").json()["items"]], [1])
        # the same names are fine as parameters of a check
        self.assertEqual(self.save_policy(windowsPolicy={"passwordMinLength": 14, "passwordComplexityRequired": True}).status_code, 200)

    def test_every_save_is_a_new_version_and_old_records_never_change(self):
        for number in range(3):
            self.assertEqual(self.save_policy(reason=f"O‘zgarish {number} kiritildi", notes=f"n{number}").status_code, 200)
        first = self.get("/api/policy/versions/2").json()
        self.assertEqual(self.save_policy(reason="Yana bitta o‘zgarish", notes="later").status_code, 200)
        self.assertEqual(self.get("/api/policy/versions/2").json(), first)
        self.assertEqual([item["version"] for item in self.get("/api/policy/versions").json()["items"]], [5, 4, 3, 2, 1])
        diff = self.get("/api/policy/diff?older=2&newer=4").json()
        self.assertEqual((diff["from"]["version"], diff["to"]["version"]), (2, 4))
        self.assertEqual([(row["path"], row["before"], row["after"]) for row in diff["changes"]], [("notes", "n0", "n2")])
        swapped = self.get("/api/policy/diff?older=4&newer=2").json()
        self.assertEqual(swapped, diff)  # the older number is always the base

    def test_a_list_change_is_served_as_the_entries_added_and_removed_which_is_what_the_diff_dialog_reads(self):
        first = {"id": "tv", "list": "prohibited", "name": "TeamViewer*", "reason": "Masofaviy boshqaruv taqiqlangan"}
        second = {"id": "ad", "list": "prohibited", "name": "AnyDesk*", "reason": "Masofaviy boshqaruv taqiqlangan"}
        self.assertEqual(self.save_policy(reason="Birinchi dastur kiritildi", softwareLists={"entries": [first]}).status_code, 200)
        self.assertEqual(self.save_policy(reason="Dasturlar almashtirildi", softwareLists={"entries": [second]}).status_code, 200)
        diff = self.get("/api/policy/diff?older=2&newer=3").json()
        (row,) = [item for item in diff["changes"] if item["path"] == "softwareLists.entries"]
        self.assertEqual((row["addedCount"], row["removedCount"]), (1, 1))
        self.assertIn("AnyDesk*", row["added"][0])
        self.assertIn("TeamViewer*", row["removed"][0])
        self.assertNotIn("before", row)  # the page must read added / removed for a list: there are no whole before/after lists
        self.assertEqual((diff["changeCount"], diff["changesCut"]), (len(diff["changes"]), False))

    def test_the_comparison_says_how_many_changes_there_really_were_when_it_is_cut(self):
        old = {"version": 1, **{f"k{index}": index for index in range(pv.MAX_CHANGES + 30)}}
        new = {"version": 2, **{f"k{index}": index + 1 for index in range(pv.MAX_CHANGES + 30)}}
        shown = pv.compare({"version": 1, "policy": old}, {"version": 2, "policy": new})
        self.assertEqual(len(shown["changes"]), pv.MAX_CHANGES)
        self.assertEqual((shown["changeCount"], shown["changesCut"]), (pv.MAX_CHANGES + 30, True))
        same = pv.compare({"version": 1, "policy": old}, {"version": 2, "policy": old})
        self.assertEqual((same["changes"], same["changeCount"], same["changesCut"]), ([], 0, False))

    def test_a_list_cut_at_the_listing_limit_still_reports_the_real_counts(self):
        (entry,) = pv.diff_policies({"l": [0]}, {"l": list(range(1, pv.MAX_LISTED + 8))})
        self.assertEqual(len(entry["added"]), pv.MAX_LISTED)
        self.assertEqual((entry["addedCount"], entry["removedCount"]), (pv.MAX_LISTED + 7, 1))

    def test_unknown_or_malformed_versions_are_refused_in_plain_words(self):
        self.assertEqual(self.get("/api/policy/versions/99").status_code, 404)
        for bad in ("0", "abc", "-1", "99999999", "1.5"):
            with self.subTest(bad=bad):
                response = self.get(f"/api/policy/versions/{bad}")
                self.assertIn(response.status_code, {400, 404})
        self.assertEqual(self.get("/api/policy/diff?older=1&newer=99").status_code, 404)
        self.assertEqual(self.get("/api/policy/diff?older=x&newer=1").status_code, 400)

    def test_history_cannot_be_rewritten_through_the_api(self):
        self.save_policy(notes="a")
        self.assertEqual(self.put("/api/policy/versions/2", {}).status_code, 405)
        self.assertEqual(self.delete("/api/policy/versions/2").status_code, 405)
        self.assertEqual(self.patch("/api/policy/versions/2", {}).status_code, 405)

    def test_restoring_an_old_version_saves_it_as_a_new_version_with_its_source(self):
        self.save_policy(reason="Birinchi sozlama", windowsPolicy={"passwordMinLength": 10})
        self.save_policy(reason="Ikkinchi sozlama", windowsPolicy={"passwordMinLength": 16})
        refused = self.post("/api/policy/versions/2/restore", {})
        self.assertEqual(refused.status_code, 400)
        restored = self.post("/api/policy/versions/2/restore", {"reason": "Ikkinchi sozlama juda qattiq ekan"})
        self.assertEqual(restored.status_code, 200, restored.text)
        self.assertEqual((restored.json()["version"], restored.json()["windowsPolicy"]), (4, {"passwordMinLength": 10}))
        record = self.get("/api/policy/versions/4").json()
        self.assertEqual(record["source"]["type"], "restore")
        self.assertEqual(record["source"]["fromVersion"], 2)
        self.assertEqual(record["source"]["fromSha256"], self.get("/api/policy/versions/2").json()["sha256"])
        self.assertEqual(self.get("/api/policy/versions/3").json()["policy"]["windowsPolicy"], {"passwordMinLength": 16})  # history kept
        self.assertEqual(self.post("/api/policy/versions/77/restore", {"reason": "Mavjud bo‘lmagan versiya"}).status_code, 404)

    def test_restoring_a_version_that_no_longer_validates_is_refused_without_a_new_version(self):
        self.save_policy(notes="ok")
        record = self.store._get("policyversion", "2")
        record["policy"]["windowsPolicy"] = {"unknownRule": 1}
        self.store._put("policyversion", "2", record)
        self.store._db.commit()
        refused = self.post("/api/policy/versions/2/restore", {"reason": "Eski versiyaga qaytish"})
        self.assertEqual(refused.status_code, 400)
        self.assertEqual(self.policy()["version"], 2)

    def test_only_an_administrator_can_change_the_policy_but_everyone_can_read_its_history(self):
        self.save_policy(reason="Dastlabki o‘zgarish", notes="a")
        for role in ("auditor", "viewer"):
            self.login_as(role, role)
            self.assertEqual(self.get("/api/policy/versions").status_code, 200)
            self.assertEqual(self.get("/api/policy/versions/2").status_code, 200)
            self.assertEqual(self.get("/api/policy/diff?older=1&newer=2").status_code, 200)
            self.assertEqual(self.put("/api/policy", self.policy()).status_code, 403)
            self.assertEqual(self.post("/api/policy/versions/1/restore", {"reason": "Ruxsatsiz urinish"}).status_code, 403)
            self.assertEqual(self.put("/api/policy/sections/riskSettings", {"value": {}}).status_code, 403)
            self.login_admin()
        self.assertEqual(self.policy()["version"], 2)

    def test_the_settings_endpoint_records_versions_too(self):
        saved = self.put("/api/settings", {"policy": {**self.policy(), "notes": "settings yo‘li"}, "policyChangeReason": "Sozlamalar orqali yozildi"})
        self.assertEqual(saved.status_code, 200, saved.text)
        record = self.get("/api/policy/versions/2").json()
        self.assertEqual(record["reason"], "Sozlamalar orqali yozildi")
        self.assertNotIn("policyChangeReason", self.get("/api/settings").json())

    def test_the_event_log_names_each_version_without_the_policy_text(self):
        self.save_policy(reason="Jurnal uchun sabab", notes="maxfiy-bo‘lmagan matn")
        events = [item for item in self.store.list_events() if item["action"] == "policy.version.created"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["reference"], "2")
        self.assertEqual(events[0]["details"]["reason"], "Jurnal uchun sabab")
        self.assertNotIn("maxfiy", str(events[0]))
        self.assertTrue(self.store.verify_log()["valid"])

    def test_an_audit_records_the_policy_version_it_was_judged_with(self):
        self.save_policy(reason="Audit uchun siyosat", notes="v2")
        first = self.import_run()
        used = first["policyUsed"]
        self.assertEqual(used["version"], 2)
        self.assertEqual(used["sha256"], self.get("/api/policy/versions/2").json()["sha256"])
        self.save_policy(reason="Keyingi o‘zgarish", notes="v3")
        second = self.import_run(findings=[{"id": "f2", "ip": "192.0.2.10", "title": "Boshqa topilma", "severity": "O‘rta"}])
        self.assertEqual(second["policyUsed"]["version"], 3)
        stored = self.get(f"/api/audits/{first['auditId']}").json()
        self.assertEqual(stored["policyUsed"], used)  # the stored audit is not re-judged
        self.assertEqual(self.get("/api/policy/versions/%d" % stored["policyUsed"]["version"]).json()["sha256"], stored["policyUsed"]["sha256"])


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.store = Store(self.directory.name)
        self.addCleanup(self.store.close)
        self.store.setup("admin", PASSWORD)

    def test_a_policy_saved_before_records_existed_is_kept_as_a_legacy_version(self):
        old = {**validate_policy({}), "version": 6, "notes": "eski siyosat"}
        with self.store._lock, self.store._db:
            self.store._put("settings", "main", {**self.store.get_settings(), "policy": old})
        listed = self.store.list_policy_versions()
        self.assertEqual([(item["version"], item.get("legacy"), item["by"], item["at"]) for item in listed], [(6, True, None, None)])
        self.assertEqual(self.store.get_policy_version(6)["policy"]["notes"], "eski siyosat")
        self.store.save_settings({"policy": {**old, "notes": "yangi"}}, actor="admin", reason="Yangi matn yozildi")
        versions = {item["version"]: item for item in self.store.list_policy_versions()}
        self.assertEqual(sorted(versions), [6, 7])
        self.assertTrue(versions[6]["legacy"])  # its content survived the overwrite
        self.assertEqual(self.store.get_policy_version(6)["policy"]["notes"], "eski siyosat")
        self.assertEqual(self.store.get_policy_version(7)["changes"][0]["path"], "notes")
        self.assertEqual((versions[7]["by"], versions[7]["previousVersion"]), ("admin", 6))

    def test_no_author_or_time_is_invented_for_a_version_that_never_had_one(self):
        self.store.save_settings({"policy": {**DEFAULT_POLICY, "notes": "x"}}, actor="admin")
        first = self.store.get_policy_version(1)
        self.assertEqual((first["by"], first["at"], first["source"]), (None, None, {"type": "default"}))
        self.assertFalse(first["legacy"])

    def test_versions_travel_with_an_encrypted_backup(self):
        self.store.save_settings({"policy": {**DEFAULT_POLICY, "notes": "zaxira"}}, actor="admin", reason="Zaxira uchun sabab")
        blob = self.store.backup(PASSWORD)
        with tempfile.TemporaryDirectory() as other:
            target = Store(other)
            try:
                target.restore(PASSWORD, blob)
                self.assertEqual([item["version"] for item in target.list_policy_versions()], [2, 1])
                self.assertEqual(target.get_policy_version(2)["reason"], "Zaxira uchun sabab")
                self.assertTrue(target.verify_log()["valid"])
            finally:
                target.close()

    def test_a_secret_in_the_policy_is_refused_by_the_store_itself(self):
        with self.assertRaises(ValueError):
            self.store.save_settings({"policy": {**DEFAULT_POLICY, "apiKey": "x"}}, actor="admin")
        self.assertEqual(self.store.get_settings().get("policy"), None)

    def test_version_numbers_are_checked(self):
        for bad in (0, -1, "1", 1.5, True, 2000000):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.store.get_policy_version(bad)
        self.assertIsNone(self.store.get_policy_version(5))


if __name__ == "__main__":
    unittest.main()
