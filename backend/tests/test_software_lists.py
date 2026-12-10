"""SET-11: the organisation's allowed, prohibited and special software lists, applied to the Windows (WIN-04) and Linux (LNX-04) inventory evidence."""
from __future__ import annotations

import json
import unittest
from copy import deepcopy
from datetime import datetime, timezone

from backend.arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from backend.arkon.linux_analysis import linux_checks
from backend.arkon import software_lists as software_module
from backend.arkon.software_lists import (apply_software_lists, classify, describe, entry_matches, normalise_entry, special_state, usable,
                                          validate_software_lists)
from backend.tests import linux_fixtures as lx
from backend.tests import windows_fixtures as fx
from backend.tests.test_windows_policy import TODAY, rehash, snapshot as windows_snapshot, stored_with_rows

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
FUTURE, PAST = "2027-06-30", "2026-06-30"


def entry(kind, name, **extra):
    base = {"id": extra.pop("id", f"{kind[:3]}-{abs(hash((kind, name, str(extra)))) % 100000}"), "list": kind, "name": name}
    if kind in {"prohibited", "special"}:
        base["reason"] = "Tashkilot qarori bo‘yicha"
    if kind == "special":
        base.update(owner="Axborot xavfsizligi xizmati", expiresAt=FUTURE)
    base.update(extra)
    return base


def lists(*entries, mode="deny_only"):
    return validate_software_lists({"mode": mode, "entries": list(entries)})


PROGRAMS = [fx.software_row("Mozilla Firefox", "118.0.1", publisher="Mozilla"), fx.software_row("TeamViewer 15", "15.4.2", key="TV", publisher="TeamViewer GmbH"),
            fx.software_row("7-Zip", "23.01", key="7Z", publisher="Igor Pavlov"), fx.software_row("Microsoft Edge", None, key="EDGE", publisher=None)]


def windows_shot(*rows):
    return windows_snapshot([fx.software(*(rows or PROGRAMS))])


def linux_shot(packages=lx.UBUNTU_PACKAGES):
    checks = lx.replace(lx.host_checks("ubuntu-24.04", True), "LIN-PACKAGES", packages)
    derived, findings = linux_checks(lx.HOST, checks, [])
    device = {"id": "dev-1", "ip": lx.HOST, "name": "srv-1", "checks": checks + derived, "findings": list(findings)}
    return {"source": "network", "demo": False, "devices": [device], "findings": list(findings)}


def judged(shot, software, version=4, **policy):
    stored = validate_policy({**DEFAULT_POLICY, "version": version, "softwareLists": software, **policy})
    return enrich(deepcopy(shot), {"policy": stored})


def control(shot, identifier):
    return {item["id"]: item for item in shot["devices"][0]["checks"]}[identifier]


def control_or_none(shot, identifier):
    return next((item.get("outcome") for item in shot["devices"][0]["checks"] if isinstance(item, dict) and item.get("id") == identifier), None)


def codes(shot, prefix="SW-"):
    return sorted(item["checkId"] for item in shot["findings"] if item["checkId"].startswith(prefix))


class ValidationTests(unittest.TestCase):
    def test_empty_and_valid_lists_are_accepted_and_the_default_policy_has_none(self):
        self.assertEqual(DEFAULT_POLICY["softwareLists"], {})
        self.assertEqual(validate_policy({})["softwareLists"], {})
        self.assertEqual(validate_software_lists({}), {"mode": "deny_only", "entries": []})
        stored = lists(entry("prohibited", "TeamViewer*", id="p1"), entry("allowed", "7-Zip", id="a1", version="23"),
                       entry("special", "AnyDesk", id="s1", devices=["PC1", "10.0.0.5"]), mode="allow_list")
        self.assertEqual([item["id"] for item in stored["entries"]], ["p1", "a1", "s1"])
        self.assertEqual(validate_policy({"softwareLists": stored})["softwareLists"], stored)
        old = {key: value for key, value in DEFAULT_POLICY.items() if key not in {"softwareLists", "riskSettings"}}
        self.assertEqual(validate_policy(old)["softwareLists"], {})

    def test_bad_lists_are_refused_with_a_plain_uzbek_message(self):
        cases = {
            "not an object": [],
            "unknown top field": {"entries": [], "extra": 1},
            "unknown mode": {"mode": "everything", "entries": []},
            "entries not a list": {"entries": "x"},
            "too many": {"entries": [entry("prohibited", f"P{i}", id=f"p{i}") for i in range(1001)]},
            "unknown entry field": {"entries": [{**entry("prohibited", "A", id="a"), "cmd": "rm"}]},
            "unknown list": {"entries": [{**entry("prohibited", "A", id="a"), "list": "maybe"}]},
            "bad id": {"entries": [entry("prohibited", "A", id="bad id!")]},
            "duplicate id": {"entries": [entry("prohibited", "A", id="x"), entry("prohibited", "B", id="x")]},
            "same rule twice": {"entries": [entry("prohibited", "A", id="x"), entry("prohibited", "a", id="y")]},
            "empty name": {"entries": [entry("prohibited", " ", id="x")]},
            "wildcard inside": {"entries": [entry("prohibited", "a*b", id="x")]},
            "alternation": {"entries": [entry("prohibited", "a|b", id="x")]},
            "version wildcard": {"entries": [entry("prohibited", "A", id="x", version="15*")]},
            "no reason": {"entries": [{"id": "x", "list": "prohibited", "name": "A"}]},
            "short reason": {"entries": [entry("prohibited", "A", id="x", reason="yo")]},
            "special without owner": {"entries": [{k: v for k, v in entry("special", "A", id="x").items() if k != "owner"}]},
            "special without expiry": {"entries": [{k: v for k, v in entry("special", "A", id="x").items() if k != "expiresAt"}]},
            "special bad date": {"entries": [entry("special", "A", id="x", expiresAt="soon")]},
            "expiry on prohibited": {"entries": [entry("prohibited", "A", id="x", expiresAt=FUTURE)]},
            "devices on allowed": {"entries": [entry("allowed", "A", id="x", devices=["PC1"])]},
            "bad platform": {"entries": [entry("prohibited", "A", id="x", platform="mac")]},
            "allow list without an allowed entry": {"mode": "allow_list", "entries": [entry("prohibited", "A", id="x")]},
            "control character": {"entries": [entry("prohibited", "A\x07", id="x")]},
        }
        for label, value in cases.items():
            with self.subTest(label), self.assertRaises(ValueError) as caught:
                validate_software_lists(value)
            self.assertTrue(str(caught.exception))
            with self.subTest(label + " through the policy"), self.assertRaises(ValueError):
                validate_policy({**DEFAULT_POLICY, "softwareLists": value})

    def test_a_damaged_stored_object_is_skipped_not_trusted(self):
        self.assertIsNone(usable({"softwareLists": {"mode": "allow_list", "entries": [{"id": "x"}]}}))
        self.assertIsNone(usable({"softwareLists": "x"}))
        self.assertIsNone(usable({}))
        self.assertIsNone(usable({"softwareLists": {"entries": []}}))
        self.assertEqual(describe(lists(entry("prohibited", "A", id="a"), entry("allowed", "B", id="b")))["counts"], {"allowed": 1, "prohibited": 1, "special": 0})

    def test_text_is_normalised_and_the_input_is_not_changed(self):
        raw = entry("prohibited", "  Team   Viewer* ", id="p1", reason="  sabab   bor  ")
        before = deepcopy(raw)
        stored = normalise_entry(raw)
        self.assertEqual((stored["name"], stored["reason"]), ("Team Viewer*", "sabab bor"))
        self.assertEqual(raw, before)


class MatchingTests(unittest.TestCase):
    def test_names_match_whole_or_by_prefix_case_insensitively(self):
        rule = normalise_entry(entry("prohibited", "TeamViewer*", id="x"))
        self.assertIs(entry_matches(rule, "teamviewer 15", "15.4", None), True)
        self.assertIs(entry_matches(rule, "My TeamViewer", "15.4", None), False)
        whole = normalise_entry(entry("prohibited", "7-Zip", id="y"))
        self.assertIs(entry_matches(whole, "7-ZIP", None, None), True)
        self.assertIs(entry_matches(whole, "7-Zip Extra", None, None), False)

    def test_versions_match_by_dotted_prefix_and_unknown_is_undecided(self):
        rule = normalise_entry(entry("prohibited", "Java", id="x", version="8"))
        for version, expected in (("8", True), ("8.0.301", True), ("8u301", False), ("80", False), ("11.0", False), (None, None), ("", None), ("  ", None)):
            with self.subTest(version=version):
                self.assertIs(entry_matches(rule, "Java", version, None), expected)

    def test_publisher_rules_need_a_known_publisher(self):
        rule = normalise_entry(entry("prohibited", "Zoom*", id="x", publisher="Zoom Video*"))
        self.assertIs(entry_matches(rule, "Zoom", "5.1", "Zoom Video Communications"), True)
        self.assertIs(entry_matches(rule, "Zoom", "5.1", "Someone Else"), False)
        self.assertIsNone(entry_matches(rule, "Zoom", "5.1", None))

    def test_an_expired_or_undatable_special_permission_is_not_valid(self):
        self.assertEqual(special_state({"expiresAt": FUTURE}, NOW), "active")
        self.assertEqual(special_state({"expiresAt": PAST}, NOW), "expired")
        self.assertEqual(special_state({"expiresAt": "2026-12-09T11:59:59Z"}, NOW), "expired")
        self.assertEqual(special_state({"expiresAt": "2026-12-09T12:00:01Z"}, NOW), "active")
        self.assertEqual(special_state({"expiresAt": "garbage"}, NOW), "expired")
        self.assertEqual(special_state({}, NOW), "expired")

    def test_classification(self):
        stored = lists(entry("prohibited", "TeamViewer*", id="p"), entry("allowed", "7-Zip", id="a"), entry("special", "AnyDesk", id="s", devices=["PC1"]))
        common = dict(platform="windows", identities={"pc1"}, at=NOW)
        self.assertEqual(classify(stored, "deny_only", "TeamViewer 15", "15", None, **common), "prohibited")
        self.assertEqual(classify(stored, "deny_only", "Other", "1", None, **common), "fine")
        self.assertEqual(classify(stored, "allow_list", "Other", "1", None, **common), "unlisted")
        self.assertEqual(classify(stored, "allow_list", "7-Zip", "1", None, **common), "fine")
        # the special entry only lifts a violation: deny_only does not need it, allow_list does.
        self.assertEqual(classify(stored, "allow_list", "AnyDesk", "7", None, **common), "special")
        self.assertEqual(classify(stored, "allow_list", "AnyDesk", "7", None, platform="windows", identities={"pc2"}, at=NOW), "unlisted")

    def test_a_platform_entry_does_not_apply_to_the_other_platform(self):
        stored = lists(entry("prohibited", "Tool", id="p", platform="windows"))
        self.assertEqual(classify(stored, "deny_only", "Tool", "1", None, platform="windows", identities=set(), at=NOW), "prohibited")
        self.assertEqual(classify(stored, "deny_only", "Tool", "1", None, platform="linux", identities=set(), at=NOW), "fine")


class WindowsTests(unittest.TestCase):
    def test_without_lists_nothing_changes(self):
        shot = windows_shot()
        for software in ({}, {"mode": "deny_only", "entries": []}):
            result = judged(shot, software)
            self.assertEqual(control(result, "WIN-04")["outcome"], "observed")
            self.assertNotIn("softwareLists", control(result, "WIN-04").get("policyCriterion", {}))
            self.assertEqual(codes(result), [])

    def test_a_prohibited_program_is_a_finding_with_the_evidence_of_the_inventory(self):
        shot = windows_shot()
        before = json.dumps(shot, sort_keys=True)
        result = judged(shot, {"entries": [entry("prohibited", "TeamViewer*", id="p1")]})
        item = control(result, "WIN-04")
        self.assertEqual(item["outcome"], "finding")
        self.assertIn("TeamViewer 15 15.4.2", item["reason"])
        self.assertEqual(item["policyCriterion"]["softwareLists"], {"mode": "deny_only", "entries": 1, "policyVersion": 4})
        found = [f for f in result["findings"] if f["checkId"] == "SW-PROHIBITED"]
        self.assertEqual((len(found), found[0]["deviceId"], found[0]["severity"]), (1, "dev-1", "O‘rta"))
        self.assertEqual(found[0]["evidence"]["sha256"], item["evidence"]["sha256"])
        self.assertIn("audit hech narsani o‘chirmaydi", found[0]["remediation"][0])
        self.assertEqual(json.dumps(shot, sort_keys=True), before)  # the stored snapshot is judged on a copy
        self.assertEqual(result["policyUsed"]["version"], 4)

    def test_a_clean_result_in_deny_only_mode_is_observed_never_a_pass(self):
        result = judged(windows_shot(), {"entries": [entry("prohibited", "Nothing Installed", id="p1")]})
        item = control(result, "WIN-04")
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("isboti emas", item["reason"])
        self.assertEqual(codes(result), [])

    def test_the_publisher_and_version_rules_use_what_the_registry_gave(self):
        for rule, expected in ((entry("prohibited", "TeamViewer*", id="p", publisher="TeamViewer GmbH"), ["SW-PROHIBITED"]),
                               (entry("prohibited", "TeamViewer*", id="p", publisher="Other"), []),
                               (entry("prohibited", "TeamViewer*", id="p", version="15"), ["SW-PROHIBITED"]),
                               (entry("prohibited", "TeamViewer*", id="p", version="16"), [])):
            with self.subTest(rule=rule):
                self.assertEqual(codes(judged(windows_shot(), {"entries": [rule]})), expected)

    def test_a_valid_special_permission_covers_the_program_on_its_device_only(self):
        stored = {"entries": [entry("prohibited", "TeamViewer*", id="p1"), entry("special", "TeamViewer*", id="s1", devices=["PC1"])]}
        covered = judged(windows_shot(), stored)
        self.assertEqual(codes(covered), [])
        self.assertIn("maxsus ruxsat", control(covered, "WIN-04")["reason"])
        self.assertEqual(control(covered, "WIN-04")["outcome"], "observed")
        other = {"entries": [entry("prohibited", "TeamViewer*", id="p1"), entry("special", "TeamViewer*", id="s1", devices=["PC9"])]}
        self.assertEqual(codes(judged(windows_shot(), other)), ["SW-PROHIBITED"])
        anywhere = {"entries": [entry("prohibited", "TeamViewer*", id="p1"), entry("special", "TeamViewer*", id="s2")]}
        self.assertEqual(codes(judged(windows_shot(), anywhere)), [])

    def test_an_expired_special_permission_is_its_own_finding_and_protects_nothing(self):
        stored = {"entries": [entry("prohibited", "TeamViewer*", id="p1"), entry("special", "TeamViewer*", id="s1", expiresAt=PAST)]}
        result = judged(windows_shot(), stored)
        self.assertEqual(codes(result), ["SW-SPECIAL-EXPIRED"])
        item = control(result, "WIN-04")
        self.assertEqual(item["outcome"], "finding")
        self.assertIn("TeamViewer 15 15.4.2", item["reason"])
        again = judged(windows_shot(), {"entries": [entry("special", "TeamViewer*", id="s1", expiresAt=PAST)]})
        self.assertEqual(codes(again), [])  # nothing prohibits it: an expired permission for something allowed is not a finding

    def test_allow_list_mode_flags_what_is_not_listed_and_passes_only_when_everything_is_covered(self):
        everything = [entry("allowed", "Mozilla Firefox", id="a1"), entry("allowed", "TeamViewer*", id="a2"), entry("allowed", "7-Zip", id="a3"), entry("allowed", "Microsoft Edge", id="a4")]
        full = judged(windows_shot(), {"mode": "allow_list", "entries": everything})
        self.assertEqual(control(full, "WIN-04")["outcome"], "pass")
        self.assertIn("portativ", control(full, "WIN-04")["reason"])
        partial = judged(windows_shot(), {"mode": "allow_list", "entries": everything[:2]})
        self.assertEqual(control(partial, "WIN-04")["outcome"], "finding")
        found = [f for f in partial["findings"] if f["checkId"] == "SW-UNLISTED"]
        self.assertEqual((len(found), found[0]["severity"]), (1, "Past"))
        self.assertIn("7-Zip", control(partial, "WIN-04")["reason"])
        # the same inventory in deny-only mode is never judged by the allowed entries.
        self.assertEqual(codes(judged(windows_shot(), {"mode": "deny_only", "entries": everything[:2]})), [])

    def test_a_special_permission_covers_an_unlisted_program_in_allow_list_mode(self):
        stored = {"mode": "allow_list", "entries": [entry("allowed", "Mozilla Firefox", id="a1"), entry("special", "TeamViewer*", id="s1"),
                                                      entry("allowed", "7-Zip", id="a3"), entry("allowed", "Microsoft Edge", id="a4")]}
        self.assertEqual(control(judged(windows_shot(), stored), "WIN-04")["outcome"], "pass")

    def test_an_undecided_program_is_never_a_finding_and_never_a_pass(self):
        # Edge has no version in the registry and the allowed entry needs one: it cannot be cleared, so the control must not pass.
        stored = {"mode": "allow_list", "entries": [entry("allowed", "Mozilla Firefox", id="a1"), entry("allowed", "TeamViewer*", id="a2"), entry("allowed", "7-Zip", id="a3"),
                                                      entry("allowed", "Microsoft Edge", id="a4", version="120")]}
        result = judged(windows_shot(), stored)
        item = control(result, "WIN-04")
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("baholanmadi", item["reason"])
        self.assertIn("Microsoft Edge", item["reason"])
        self.assertIn("O‘tdi deb belgilanmadi", item["reason"])
        self.assertEqual(codes(result), [])
        deny = judged(windows_shot(), {"entries": [entry("prohibited", "Microsoft Edge", id="p1", version="100")]})
        self.assertEqual(codes(deny), [])
        self.assertEqual(control(deny, "WIN-04")["outcome"], "observed")

    def test_an_undecided_program_does_not_hide_a_real_finding(self):
        stored = {"entries": [entry("prohibited", "TeamViewer*", id="p1"), entry("prohibited", "Microsoft Edge", id="p2", version="100")]}
        result = judged(windows_shot(), stored)
        self.assertEqual(codes(result), ["SW-PROHIBITED"])
        self.assertIn("baholanmadi", control(result, "WIN-04")["reason"])

    def test_an_unknown_or_unusable_inventory_is_not_judged_and_never_passes(self):
        everything = {"mode": "allow_list", "entries": [entry("allowed", "Mozilla*", id="a")]}
        stored = {"entries": [entry("prohibited", "TeamViewer*", id="p1")]}
        cases = {
            "truncated": windows_snapshot([fx.software(*PROGRAMS, truncated=True)]),
            "read errors": windows_snapshot([fx.software(*PROGRAMS, errors=3)]),
            "empty": windows_snapshot([fx.software()]),
            "never read": windows_snapshot([]),
        }
        for label, shot in cases.items():
            for software in (stored, everything):
                with self.subTest(label=label, mode=software.get("mode")):
                    result = judged(shot, software)
                    self.assertEqual(codes(result), [])
                    self.assertNotEqual(control(result, "WIN-04")["outcome"], "pass")
                    self.assertNotEqual(control(result, "WIN-04")["outcome"], "finding")

    def test_an_altered_inventory_is_not_judged(self):
        shot = windows_shot()
        checks = {item["id"]: item for item in shot["devices"][0]["checks"]}
        checks["WIN-SOFTWARE"]["evidence"]["details"]["records"].append(fx.software_row("Injected Tool", "1", key="X"))
        result = judged(shot, {"mode": "allow_list", "entries": [entry("allowed", "Injected Tool", id="a1"), entry("prohibited", "TeamViewer*", id="p1")]})
        self.assertEqual(codes(result), [])
        self.assertNotEqual(control(result, "WIN-04")["outcome"], "pass")
        self.assertIn("yaxlit emas", control(result, "WIN-04")["reason"])
        derived = {item["id"]: item for item in shot["devices"][0]["checks"]}["WIN-04"]
        derived["evidence"]["details"]["control"] = "WIN-04"
        derived["evidence"]["sha256"] = "0" * 64
        again = judged(shot, {"entries": [entry("prohibited", "TeamViewer*", id="p1")]})
        self.assertEqual(codes(again), [])

    def test_one_unusable_row_makes_the_whole_inventory_unreadable_and_nothing_passes(self):
        # Stored evidence that is hash-consistent but holds rows the collector would never have written: such rows are not skipped (a verdict on
        # "the rest" would read as a verdict on all of it), the inventory is not judged at all and no pass is possible.
        good = fx.software_row("Mozilla Firefox", "118.0.1", publisher="Mozilla")
        bad_rows = {
            "name is a number": {**fx.software_row("x", "1", key="K1"), "DisplayName": 5},
            "name is null": {**fx.software_row("x", "1", key="K2"), "DisplayName": None},
            "name missing": {key: value for key, value in fx.software_row("x", "1", key="K3").items() if key != "DisplayName"},
            "name is blank": {**fx.software_row("x", "1", key="K4"), "DisplayName": "   "},
            "version is a number": {**fx.software_row("Tool", "1", key="K5"), "DisplayVersion": 7},
            "publisher is a list": {**fx.software_row("Tool", "1", key="K6"), "Publisher": ["x"]},
        }
        allow = {"mode": "allow_list", "entries": [entry("allowed", "Mozilla*", id="a1"), entry("allowed", "Tool", id="a2")]}
        deny = {"entries": [entry("prohibited", "TeamViewer*", id="p1")]}
        for label, row in bad_rows.items():
            for shape, rows in (("only unusable rows", [row]), ("mixed with usable rows", [good, row]),
                                ("a prohibited program next to it", [fx.software_row("TeamViewer 15", "15.4.2", key="TV"), row])):
                for software in (allow, deny):
                    with self.subTest(label=label, shape=shape, mode=software.get("mode", "deny_only")):
                        shot = stored_with_rows(windows_shot(), "WIN-SOFTWARE", "WIN-04", rows)
                        before = deepcopy(control(shot, "WIN-04"))
                        result = judged(shot, software)
                        item = control(result, "WIN-04")
                        self.assertEqual(codes(result), [])
                        self.assertNotIn(item["outcome"], {"pass", "finding"})
                        self.assertEqual(item["outcome"], before["outcome"])
                        self.assertIn("yaxlit emas", item["reason"])
                        self.assertNotIn("Ro‘yxatdagi", item["reason"])

    def test_a_duplicated_or_keyless_registry_row_makes_the_inventory_unreadable(self):
        allow = {"mode": "allow_list", "entries": [entry("allowed", "Mozilla*", id="a1"), entry("allowed", "7-Zip", id="a2")]}
        first, second = fx.software_row("Mozilla Firefox", "118.0.1", key="FF"), fx.software_row("7-Zip", "23.01", key="7Z")
        keyless = {key: value for key, value in fx.software_row("7-Zip", "23.01", key="7Z").items() if key != "Key"}
        for label, rows in {"the same key twice": [first, second, dict(second)], "the same key in another letter case": [first, second, {**second, "Key": "7z"}],
                            "a row without a key": [first, keyless], "a blank key": [first, {**second, "Key": "  "}]}.items():
            for software in (allow, {"entries": [entry("prohibited", "TeamViewer*", id="p1")]}):
                with self.subTest(label=label, mode=software.get("mode", "deny_only")):
                    result = judged(stored_with_rows(windows_shot(), "WIN-SOFTWARE", "WIN-04", rows), software)
                    self.assertEqual(codes(result), [])
                    self.assertNotIn(control(result, "WIN-04")["outcome"], {"pass", "finding"})
                    self.assertIn("yaxlit emas", control(result, "WIN-04")["reason"])
        # the same program in the 64-bit and 32-bit hive is two keys, not a duplicate
        both = judged(stored_with_rows(windows_shot(), "WIN-SOFTWARE", "WIN-04", [first, {**first, "Hive": "32"}]), {"mode": "allow_list", "entries": [entry("allowed", "Mozilla*", id="a1")]})
        self.assertEqual(control(both, "WIN-04")["outcome"], "pass")

    def test_an_inventory_of_usable_rows_in_the_same_stored_form_is_still_judged(self):
        # The control for the test above: the same helper with usable rows only is judged normally, so the refusal comes from the rows.
        rows = [fx.software_row("Mozilla Firefox", "118.0.1", publisher="Mozilla"), fx.software_row("7-Zip", "23.01", key="7Z", publisher="Igor Pavlov")]
        allow = {"mode": "allow_list", "entries": [entry("allowed", "Mozilla*", id="a1"), entry("allowed", "7-Zip", id="a2")]}
        shot = stored_with_rows(windows_shot(), "WIN-SOFTWARE", "WIN-04", rows)
        result = judged(shot, allow)
        self.assertEqual(control(result, "WIN-04")["outcome"], "pass")
        self.assertIn("2 ta dastur", control(result, "WIN-04")["reason"])
        partial = judged(stored_with_rows(windows_shot(), "WIN-SOFTWARE", "WIN-04", rows), {"mode": "allow_list", "entries": allow["entries"][:1]})
        self.assertEqual(codes(partial), ["SW-UNLISTED"])

    def test_an_empty_inventory_is_never_judged_even_when_called_directly(self):
        shot = windows_shot()
        item = control(shot, "WIN-04")
        policy = validate_policy({**DEFAULT_POLICY, "softwareLists": {"mode": "allow_list", "entries": [entry("allowed", "Mozilla*", id="a1")]}})
        before = deepcopy(item)
        software_module._judge(shot["devices"][0], usable(policy), policy, shot, NOW, platform="windows", control=item, rows=[], noun="dastur")
        self.assertEqual(item, before)
        self.assertEqual(software_module._inventory([]), None)
        self.assertEqual(software_module._inventory(None), None)
        self.assertEqual(software_module._inventory([{"DisplayName": "x"}, "junk"]), None)
        self.assertEqual(software_module._inventory([{"DisplayName": "x", "DisplayVersion": None, "Publisher": None}]), [("x", None, None)])

    def test_damaged_snapshots_do_not_raise(self):
        policy = validate_policy({**DEFAULT_POLICY, "softwareLists": {"entries": [entry("prohibited", "TeamViewer*", id="p1")]}})
        for devices in (None, "x", [None], [{"id": "d"}], [{"id": "d", "checks": None}], [{"id": "d", "checks": ["x", 5]}]):
            with self.subTest(devices=devices):
                shot = {"source": "network", "demo": False, "devices": devices, "findings": []}
                apply_software_lists(shot, policy)
                self.assertEqual(shot["findings"], [])
        shot = windows_shot()
        shot["devices"][0]["checks"].append("junk")  # a stray item next to the real checks: the inventory is unreadable, never a pass
        result = apply_software_lists(shot, validate_policy({**DEFAULT_POLICY, "softwareLists": {"mode": "allow_list", "entries": [entry("allowed", "Mozilla*", id="a")]}}))
        self.assertIsNone(result)
        self.assertNotEqual(control_or_none(shot, "WIN-04"), "pass")

    def test_the_platform_policy_decision_is_kept_when_this_layer_cannot_improve_it(self):
        # windowsPolicy left TeamViewer undecided (the rule needs a version): this layer may not turn that into a pass.
        shot = windows_snapshot([fx.software(fx.software_row("TeamViewer", None, key="TV"), fx.software_row("7-Zip", "23.01", key="7Z"))])
        result = judged(shot, {"mode": "allow_list", "entries": [entry("allowed", "TeamViewer*", id="a1"), entry("allowed", "7-Zip", id="a2")]},
                        windowsPolicy={"allowedSoftware": ["TeamViewer*", "7-Zip"], "deniedSoftware": ["TeamViewer|15"]})
        self.assertEqual(control(result, "WIN-04")["outcome"], "observed")
        self.assertEqual(codes(result), [])
        self.assertIn("fields", control(result, "WIN-04")["policyCriterion"])

    def test_both_layers_can_report_the_same_program(self):
        result = judged(windows_shot(), {"entries": [entry("prohibited", "TeamViewer*", id="p1")]}, windowsPolicy={"deniedSoftware": ["TeamViewer*"]})
        self.assertEqual(codes(result, "WIN-POLICY-SOFTWARE"), ["WIN-POLICY-SOFTWARE-DENIED"])
        self.assertEqual(codes(result), ["SW-PROHIBITED"])

    def test_a_linux_only_entry_does_not_touch_windows_and_demo_or_imported_runs_are_skipped(self):
        stored = {"entries": [entry("prohibited", "TeamViewer*", id="p1", platform="linux")]}
        self.assertEqual(codes(judged(windows_shot(), stored)), [])
        policy = validate_policy({**DEFAULT_POLICY, "softwareLists": {"entries": [entry("prohibited", "TeamViewer*", id="p1")]}})
        for source, demo in (("demo", True), ("import", False), ("network", True)):
            shot = {**windows_shot(), "source": source, "demo": demo}
            before = json.dumps(shot, sort_keys=True)
            apply_software_lists(shot, policy)
            self.assertEqual(json.dumps(shot, sort_keys=True), before)

    def test_a_policy_saved_with_a_prohibited_entry_survives_a_second_pass(self):
        # enrich() runs at every checkpoint on a fresh copy: judging twice must give the same single finding, not a duplicate.
        stored = {"entries": [entry("prohibited", "TeamViewer*", id="p1")]}
        once = judged(windows_shot(), stored)
        twice = judged(windows_shot(), stored)
        self.assertEqual(codes(once), codes(twice))
        self.assertEqual(len(once["findings"]), len(twice["findings"]))


class LinuxTests(unittest.TestCase):
    def test_a_prohibited_package_is_a_finding_and_a_clean_inventory_is_only_observed(self):
        result = judged(linux_shot(), {"entries": [entry("prohibited", "ufw", id="p1")]})
        self.assertEqual(codes(result), ["SW-PROHIBITED"])
        self.assertEqual(control(result, "LNX-04")["outcome"], "finding")
        self.assertIn("ufw 0.36.2-6", control(result, "LNX-04")["reason"])
        self.assertIn("paket", control(result, "LNX-04")["reason"])
        clean = judged(linux_shot(), {"entries": [entry("prohibited", "telnetd", id="p1")]})
        self.assertEqual(control(clean, "LNX-04")["outcome"], "observed")
        self.assertEqual(codes(clean), [])

    def test_allow_list_mode_on_linux(self):
        everything = [entry("allowed", name, id=f"a{i}") for i, name in enumerate(("openssh-server", "bash", "ufw", "apparmor"))]
        self.assertEqual(control(judged(linux_shot(), {"mode": "allow_list", "entries": everything}), "LNX-04")["outcome"], "pass")
        partial = judged(linux_shot(), {"mode": "allow_list", "entries": everything[:2]})
        self.assertEqual(codes(partial), ["SW-UNLISTED"])
        self.assertEqual(control(partial, "LNX-04")["outcome"], "finding")

    def test_a_publisher_rule_cannot_be_decided_on_linux_packages(self):
        # A dpkg row has no publisher: a rule that needs one is undecided, never a finding and never a pass.
        result = judged(linux_shot(), {"entries": [entry("prohibited", "ufw", id="p1", publisher="Canonical")]})
        self.assertEqual(codes(result), [])
        self.assertEqual(control(result, "LNX-04")["outcome"], "observed")
        self.assertIn("baholanmadi", control(result, "LNX-04")["reason"])
        allow = judged(linux_shot(), {"mode": "allow_list", "entries": [entry("allowed", name, id=f"a{i}", publisher="Canonical") for i, name in enumerate(("openssh-server", "bash", "ufw", "apparmor"))]})
        self.assertEqual(control(allow, "LNX-04")["outcome"], "observed")

    def test_special_permission_and_its_expiry_on_linux(self):
        stored = [entry("prohibited", "ufw", id="p1")]
        valid = judged(linux_shot(), {"entries": stored + [entry("special", "ufw", id="s1", devices=["srv-1"])]})
        self.assertEqual(codes(valid), [])
        by_address = judged(linux_shot(), {"entries": stored + [entry("special", "ufw", id="s1", devices=[lx.HOST])]})
        self.assertEqual(codes(by_address), [])
        expired = judged(linux_shot(), {"entries": stored + [entry("special", "ufw", id="s1", expiresAt=PAST)]})
        self.assertEqual(codes(expired), ["SW-SPECIAL-EXPIRED"])

    def test_unreadable_inventory_is_not_judged(self):
        stored = {"mode": "allow_list", "entries": [entry("allowed", "bash", id="a1")]}
        for label, shot in (("empty", linux_shot("")), ("generic", {**linux_shot(), "devices": [{**linux_shot()["devices"][0], "checks": lx.host_checks("generic")}]})):
            with self.subTest(label):
                result = judged(shot, stored)
                self.assertEqual(codes(result), [])
        shot = linux_shot()
        checks = {item["id"]: item for item in shot["devices"][0]["checks"]}
        checks["LIN-PACKAGES"]["evidence"]["details"]["output"] += "dpkg\tinjected\tinstalled\t1\tinjected\t1\n"
        result = judged(shot, {"mode": "allow_list", "entries": [entry("allowed", "injected", id="a1")]})
        self.assertEqual(codes(result), [])
        self.assertNotEqual(control(result, "LNX-04")["outcome"], "pass")

    def test_an_unusable_package_line_makes_the_whole_inventory_unreadable(self):
        allow = {"mode": "allow_list", "entries": [entry("allowed", name, id=f"a{i}") for i, name in enumerate(("openssh-server", "bash", "ufw", "apparmor"))]}
        deny = {"entries": [entry("prohibited", "ufw", id="p1")]}
        broken = {"a line that is not a package row": lx.UBUNTU_PACKAGES + "this is not a package row\n",
                  "a row without a name": lx.UBUNTU_PACKAGES + "dpkg\t\tinstalled\t1.0\tx\t1.0\n",
                  "a row without a version": lx.UBUNTU_PACKAGES + "dpkg\tfoo\tinstalled\t\tfoo\t\n",
                  "two package managers": lx.UBUNTU_PACKAGES + "rpm\tbash\t(none)\t5.1\tbash-5.1.src.rpm\n"}
        for label, text in broken.items():
            for software in (allow, deny):
                with self.subTest(label=label, mode=software.get("mode", "deny_only")):
                    result = judged(linux_shot(text), software)
                    self.assertEqual(codes(result), [])
                    self.assertNotIn(control(result, "LNX-04")["outcome"], {"pass", "finding"})

    def test_the_linux_row_reader_refuses_rows_it_cannot_use(self):
        self.assertIsNone(software_module._inventory([("bash", "5.2", None), ("", "1", None)]))
        self.assertIsNone(software_module._inventory([("bash", 5, None)]))
        self.assertEqual(software_module._inventory([("bash", "5.2", None)]), [("bash", "5.2", None)])

    def test_a_windows_only_entry_does_not_touch_linux(self):
        self.assertEqual(codes(judged(linux_shot(), {"entries": [entry("prohibited", "ufw", id="p1", platform="windows")]})), [])


if __name__ == "__main__":
    unittest.main()
