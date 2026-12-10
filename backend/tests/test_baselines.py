"""SET-10: the built-in baseline policy sets: what they are, how they are previewed and applied as a new policy version."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from backend.arkon import baselines
from backend.arkon.analysis import DEFAULT_POLICY, validate_policy
from backend.tests.settings_fixtures import REPOSITORY, SettingsApiCase

EXPECTED = ["arkon-default", "windows", "linux", "ad", "network"]


def catalogue():
    return baselines.load_all(REPOSITORY)


def one(ident):
    return baselines.find(catalogue(), ident)


class ShippedFilesTests(unittest.TestCase):
    def test_the_five_documented_sets_are_shipped_valid_and_in_order(self):
        loaded = catalogue()
        self.assertEqual(loaded["problems"], [])
        self.assertEqual([item["id"] for item in loaded["items"]], EXPECTED)
        self.assertEqual(sorted(path.stem for path in (REPOSITORY / "baselines").glob("*.json")), sorted(EXPECTED))

    def test_every_set_says_it_is_an_arkon_baseline_and_names_its_sources(self):
        for item in catalogue()["items"]:
            with self.subTest(item["id"]):
                self.assertIn("sertifikatlanmagan", item["notice"])
                self.assertTrue(item["status"].startswith("ARKON"))
                self.assertTrue(item["version"] and item["date"] and item["title"] and item["summary"])
                self.assertTrue(any(source["kind"] == "arkon" for source in item["sources"]))
                # No external standard is claimed: a source of kind "standard" would have to be real and is not used.
                self.assertFalse([source for source in item["sources"] if source["kind"] == "standard"])
                text = json.dumps(item, ensure_ascii=False)
                self.assertNotIn("CIS Benchmark", text)
                self.assertRegex(item["sha256"], r"^[0-9a-f]{64}$")

    def test_every_set_is_a_valid_policy_alone_and_applied_over_the_built_in_policy(self):
        for item in catalogue()["items"]:
            for mode in baselines.MODES:
                with self.subTest(item["id"], mode=mode):
                    planned = baselines.plan(DEFAULT_POLICY, item, mode)
                    validate_policy(planned["policy"])
                    self.assertTrue(planned["changes"])
                    self.assertEqual(sum(planned["counts"].values()), len(planned["rows"]))

    def test_no_set_carries_an_organisations_own_lists_and_every_rationale_names_a_field_it_sets(self):
        for item in catalogue()["items"]:
            with self.subTest(item["id"]):
                self.assertLessEqual(set(item["policy"]), set(baselines.SECTIONS))
                for section in item["policy"].values():
                    if isinstance(section, dict):
                        self.assertFalse(set(section) & baselines.ORGANISATION_FIELDS)
                for path in item.get("rationale", {}):
                    parts = path.split(".")
                    value = item["policy"]
                    for part in parts:
                        self.assertIn(part, value, path)
                        value = value[part]

    def test_values_are_conservative_numbers_in_the_documented_ranges(self):
        windows = one("windows")["policy"]["windowsPolicy"]
        self.assertGreaterEqual(windows["passwordMinLength"], 8)
        self.assertLessEqual(windows["lockoutThresholdMax"], 10)
        self.assertLessEqual(windows["inactiveAccountDays"], 180)
        self.assertEqual(one("arkon-default")["policy"]["remediationDays"], DEFAULT_POLICY["remediationDays"])
        self.assertEqual(one("arkon-default")["policy"]["riskSettings"]["defaultLikelihood"], "O‘rta")


class MergeTests(unittest.TestCase):
    def setUp(self):
        self.windows = one("windows")

    def test_fill_missing_adds_only_what_is_absent_and_keeps_the_organisations_values(self):
        policy = validate_policy({"windowsPolicy": {"passwordMinLength": 20, "forbiddenServices": ["Spooler"]}})
        before = deepcopy(policy)
        planned = baselines.plan(policy, self.windows, "fill_missing")
        self.assertEqual(policy, before)  # the input is never changed
        rows = {row["path"]: row for row in planned["rows"]}
        self.assertEqual(rows["windowsPolicy.passwordMinLength"]["action"], "keep")
        self.assertEqual(rows["windowsPolicy.forbiddenServices"]["action"], "keep")
        self.assertEqual(rows["windowsPolicy.inactiveAccountDays"]["action"], "add")
        self.assertEqual(planned["policy"]["windowsPolicy"]["passwordMinLength"], 20)
        self.assertEqual(planned["policy"]["windowsPolicy"]["forbiddenServices"], ["Spooler"])
        self.assertEqual(planned["policy"]["windowsPolicy"]["inactiveAccountDays"], 90)
        self.assertIn("90 kun", rows["windowsPolicy.inactiveAccountDays"]["why"])
        # every row names its section in words, so the preview does not show only a dotted key
        self.assertEqual((rows["windowsPolicy.inactiveAccountDays"]["section"], rows["windowsPolicy.inactiveAccountDays"]["sectionLabel"]), ("windowsPolicy", "Windows siyosati"))
        self.assertTrue(all(row["sectionLabel"] and row["sectionLabel"] != row["path"] for row in planned["rows"] if row["path"].startswith("windowsPolicy.")))

    def test_replace_fields_overwrites_values_and_adds_list_entries_without_removing_any(self):
        policy = validate_policy({"windowsPolicy": {"passwordMinLength": 6, "forbiddenServices": ["Spooler"], "allowedAdministrators": ["Administrator"]}})
        planned = baselines.plan(policy, self.windows, "replace_fields")
        rows = {row["path"]: row for row in planned["rows"]}
        self.assertEqual(rows["windowsPolicy.passwordMinLength"]["action"], "replace")
        merged = planned["policy"]["windowsPolicy"]
        self.assertEqual(merged["passwordMinLength"], 12)
        self.assertEqual(merged["forbiddenServices"], ["Spooler", "TlntSvr"])
        self.assertEqual(merged["allowedAdministrators"], ["Administrator"])  # an organisation list the baseline does not know stays
        self.assertEqual(rows["windowsPolicy.forbiddenServices"]["action"], "add")

    def test_a_policy_that_already_matches_has_nothing_to_change(self):
        first = baselines.plan(DEFAULT_POLICY, self.windows, "replace_fields")["policy"]
        again = baselines.plan(first, self.windows, "replace_fields")
        self.assertEqual(again["changes"], [])
        self.assertEqual(again["counts"]["add"] + again["counts"]["replace"], 0)
        self.assertEqual(again["counts"]["same"], len(again["rows"]))

    def test_the_list_a_baseline_adds_to_the_policy_itself_is_merged_too(self):
        policy = validate_policy({"forbiddenSoftware": ["nginx/0.7"]})
        planned = baselines.plan(policy, one("network"), "replace_fields")
        self.assertEqual(planned["policy"]["forbiddenSoftware"][0], "nginx/0.7")
        self.assertIn("Apache/2.2", planned["policy"]["forbiddenSoftware"])
        kept = baselines.plan(policy, one("network"), "fill_missing")
        self.assertEqual(kept["policy"]["forbiddenSoftware"], ["nginx/0.7"])

    def test_an_unknown_mode_is_refused(self):
        with self.assertRaises(ValueError):
            baselines.plan(DEFAULT_POLICY, self.windows, "overwrite_everything")

    def test_nested_values_are_replaced_whole(self):
        policy = validate_policy({"riskSettings": {"epssBands": {"veryHigh": 0.6, "high": 0.2, "medium": 0.02}}})
        planned = baselines.plan(policy, one("arkon-default"), "replace_fields")
        self.assertEqual(planned["policy"]["riskSettings"]["epssBands"], {"veryHigh": 0.5, "high": 0.1, "medium": 0.01})
        kept = baselines.plan(policy, one("arkon-default"), "fill_missing")
        self.assertEqual(kept["policy"]["riskSettings"]["epssBands"], {"veryHigh": 0.6, "high": 0.2, "medium": 0.02})


class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        shutil.copytree(REPOSITORY / "baselines", self.root / "baselines")

    def write(self, name, value):
        (self.root / "baselines" / name).write_text(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False), encoding="utf-8")

    def valid(self, ident="windows"):
        return json.loads((REPOSITORY / "baselines" / f"{ident}.json").read_text(encoding="utf-8"))

    def test_a_damaged_file_is_reported_and_the_others_still_load(self):
        self.write("linux.json", "{not json")
        loaded = baselines.load_all(self.root)
        self.assertEqual([item["id"] for item in loaded["items"]], ["arkon-default", "windows", "ad", "network"])
        self.assertEqual(len(loaded["problems"]), 1)
        self.assertIn("linux.json", loaded["problems"][0])

    def test_files_that_break_the_rules_are_refused(self):
        base = self.valid()
        cases = {
            "wrong schema": {**base, "schema": "arkon-baseline-9"},
            "id differs from the file name": {**base, "id": "other"},
            "no certification disclaimer": {**base, "notice": "Bu tavsiya rasmiy standartga to‘liq mos keladi va tasdiqlangan."},
            "no sources": {**base, "sources": []},
            "standard source kind unknown": {**base, "sources": [{"title": "x", "kind": "vendor-certified", "note": "x"}]},
            "unknown section": {**base, "policy": {**base["policy"], "approvedInventory": [{"ip": "10.0.0.1"}]}},
            "invalid policy value": {**base, "policy": {"windowsPolicy": {"passwordMinLength": 0}}},
            "organisation list": {**base, "policy": {"windowsPolicy": {"allowedAdministrators": ["Administrator"]}}},
            "rationale for an absent section": {**base, "rationale": {"linuxPolicy.passwordMinLength": "x" * 10}},
            "extra field": {**base, "command": "rm -rf"},
            "bad date": {**base, "date": "yesterday"},
        }
        for label, value in cases.items():
            with self.subTest(label):
                self.write("windows.json", value)
                loaded = baselines.load_all(self.root)
                self.assertNotIn("windows", [item["id"] for item in loaded["items"]])
                self.assertEqual(len(loaded["problems"]), 1)
        self.write("windows.json", base)
        self.assertEqual(baselines.load_all(self.root)["problems"], [])

    def test_a_missing_folder_an_oversized_file_and_a_symlink_are_not_trusted(self):
        self.assertEqual(baselines.load_all(self.root / "nowhere")["items"], [])
        self.assertTrue(baselines.load_all(self.root / "nowhere")["problems"])
        self.write("windows.json", " " * (baselines.MAX_FILE_BYTES + 1))
        self.assertEqual(len(baselines.load_all(self.root)["problems"]), 1)
        target = self.root / "outside.json"
        target.write_text(json.dumps(self.valid("linux")), encoding="utf-8")
        link = self.root / "baselines" / "linux.json"
        link.unlink()
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not available here")
        loaded = baselines.load_all(self.root)
        self.assertNotIn("linux", [item["id"] for item in loaded["items"]])

    def test_the_digest_follows_the_file_bytes(self):
        before = baselines.find(baselines.load_all(self.root), "windows")["sha256"]
        base = self.valid()
        base["version"] = "1.1"
        self.write("windows.json", base)
        self.assertNotEqual(baselines.find(baselines.load_all(self.root), "windows")["sha256"], before)


class BaselineApiTests(SettingsApiCase):
    def test_the_catalogue_and_one_set_are_readable_and_read_only(self):
        listed = self.get("/api/policy/baselines").json()
        self.assertEqual([item["id"] for item in listed["items"]], EXPECTED)
        self.assertEqual(listed["problems"], [])
        self.assertEqual([mode["id"] for mode in listed["modes"]], ["fill_missing", "replace_fields"])
        detail = self.get("/api/policy/baselines/windows").json()
        self.assertEqual(detail["policy"]["windowsPolicy"]["passwordMinLength"], 12)
        self.assertIn("windowsPolicy.passwordMinLength", detail["rationale"])
        self.assertEqual(self.get("/api/policy/baselines/nothing").status_code, 404)
        for verb in (self.put, self.patch):
            self.assertEqual(verb("/api/policy/baselines/windows", {}).status_code, 405)
        self.assertEqual(self.delete("/api/policy/baselines/windows").status_code, 405)

    def test_a_preview_saves_nothing(self):
        self.save_policy(windowsPolicy={"passwordMinLength": 8})
        before = self.policy()
        preview = self.post("/api/policy/baselines/windows/preview", {"mode": "replace_fields"})
        self.assertEqual(preview.status_code, 200, preview.text)
        value = preview.json()
        self.assertTrue(value["willChange"])
        rows = {row["path"]: row for row in value["rows"]}
        self.assertEqual((rows["windowsPolicy.passwordMinLength"]["current"], rows["windowsPolicy.passwordMinLength"]["baseline"],
                          rows["windowsPolicy.passwordMinLength"]["action"]), (8, 12, "replace"))
        self.assertEqual(self.policy(), before)
        self.assertEqual([item["version"] for item in self.get("/api/policy/versions").json()["items"]], [2, 1])
        self.assertEqual(self.post("/api/policy/baselines/windows/preview", {"mode": "x"}).status_code, 400)

    def test_applying_a_set_makes_a_new_version_that_names_the_set_and_the_mode(self):
        applied = self.post("/api/policy/baselines/linux/apply", {"mode": "fill_missing"})
        self.assertEqual(applied.status_code, 200, applied.text)
        self.assertEqual(applied.json()["version"], 2)
        self.assertEqual(applied.json()["linuxPolicy"]["passwordMinLength"], 12)
        self.assertEqual(applied.json()["platformThresholds"]["linuxSshAuthTriesMax"], 4)
        record = self.get("/api/policy/versions/2").json()
        self.assertEqual((record["source"]["type"], record["source"]["id"], record["source"]["mode"], record["source"]["baselineVersion"]), ("baseline", "linux", "fill_missing", "1.0"))
        self.assertEqual(record["source"]["baselineSha256"], one("linux")["sha256"])
        self.assertIn("ARKON baseline", record["reason"])
        self.assertTrue(record["changes"])
        # the baseline stays untouched
        self.assertEqual(one("linux")["policy"]["linuxPolicy"]["passwordMinLength"], 12)

    def test_applying_twice_is_refused_the_second_time_and_a_given_reason_is_kept(self):
        first = self.post("/api/policy/baselines/ad/apply", {"mode": "replace_fields", "reason": "Domen uchun boshlang‘ich sozlama"})
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(self.get("/api/policy/versions/2").json()["reason"], "Domen uchun boshlang‘ich sozlama")
        again = self.post("/api/policy/baselines/ad/apply", {"mode": "replace_fields"})
        self.assertEqual(again.status_code, 400)
        self.assertIn("o‘zgartiriladigan", again.json()["detail"])
        self.assertEqual(self.policy()["version"], 2)

    def test_fill_missing_keeps_what_the_administrator_chose(self):
        self.save_policy(windowsPolicy={"passwordMinLength": 20})
        applied = self.post("/api/policy/baselines/windows/apply", {"mode": "fill_missing"}).json()
        self.assertEqual(applied["windowsPolicy"]["passwordMinLength"], 20)
        self.assertEqual(applied["windowsPolicy"]["inactiveAccountDays"], 90)
        replaced = self.post("/api/policy/baselines/windows/apply", {"mode": "replace_fields"}).json()
        self.assertEqual(replaced["windowsPolicy"]["passwordMinLength"], 12)

    def test_only_an_administrator_can_apply_a_set(self):
        self.login_as("watcher", "auditor")
        self.assertEqual(self.get("/api/policy/baselines").status_code, 200)
        self.assertEqual(self.post("/api/policy/baselines/windows/preview", {"mode": "fill_missing"}).status_code, 200)
        self.assertEqual(self.post("/api/policy/baselines/windows/apply", {"mode": "fill_missing"}).status_code, 403)
        self.assertEqual(self.policy()["version"], 1)

    def test_applying_never_touches_audits_that_exist_already(self):
        run = self.import_run()
        before = self.get(f"/api/audits/{run['auditId']}").json()
        self.assertEqual(self.post("/api/policy/baselines/network/apply", {"mode": "replace_fields"}).status_code, 200)
        self.assertEqual(self.get(f"/api/audits/{run['auditId']}").json()["policyUsed"], before["policyUsed"])
        self.assertEqual(self.get(f"/api/audits/{run['auditId']}").json()["snapshotIntegrity"], before["snapshotIntegrity"])


if __name__ == "__main__":
    unittest.main()
