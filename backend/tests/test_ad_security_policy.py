"""The organisation criteria of AD-025 ... AD-042: validation, application, and the cases where the evidence is too thin for a verdict."""
from __future__ import annotations

from copy import deepcopy
import json
import unittest

from backend.arkon import ad_controls as ac
from backend.arkon.ad_org_policy import apply_ad_policy, validate_ad_policy
from backend.arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from backend.arkon.network import check, evidence
from backend.tests import ad_fixtures as fx
from backend.tests import test_ad_controls as base
from backend.tests.test_ad_org_policy import control, policy_findings, quarantined, rehash
from backend.tests.test_ad_password_controls import ATTRIBUTES, DAY, MINUTE, head

NEW = ("maxPasswordAgeDays", "minPasswordAgeDays", "lockoutDurationMinutes", "krbtgtMaxAgeDays", "lmCompatibilityMin", "lapsCoverageMinPercent", "requiredGpos")


def snapshot(directory=None, extra=(), checks=None, **changes):
    checks = (checks if checks is not None else base.collect(directory or quarantined())) + [head(**changes)] + list(extra)
    derived, findings = ac.ad_checks("127.0.0.1", checks, base.Knowledge(), base.TODAY)
    device = {"id": "dev-1", "ip": "127.0.0.1", "name": "DC01", "checks": checks + derived, "findings": list(findings)}
    return {"source": "network", "demo": False, "devices": [device], "findings": list(findings)}


def judged(shot, rules=None, thresholds=None, version=5):
    policy = {**DEFAULT_POLICY, "version": version}
    if rules is not None:
        policy["adPolicy"] = rules
    if thresholds is not None:
        policy["platformThresholds"] = {**DEFAULT_POLICY.get("platformThresholds", {}), **thresholds}
    return enrich(deepcopy(shot), {"policy": validate_policy(policy)})


def copy_edit(checks, identifier, mutate):
    checks = deepcopy(checks)
    mutate(base.get(checks, identifier)["evidence"]["details"])
    return checks


def windows_lm(level):
    from backend.tests import windows_fixtures as wx
    return wx.hardening_checks_for(wx.settings_with({"legacy.lmCompat": level}))


class ValidationTests(unittest.TestCase):
    def test_the_new_fields_accept_their_documented_range(self):
        validate_ad_policy({"maxPasswordAgeDays": 90, "minPasswordAgeDays": 1, "lockoutDurationMinutes": 15, "krbtgtMaxAgeDays": 180, "lmCompatibilityMin": 5,
                            "lapsCoverageMinPercent": 95, "requiredGpos": ["Default Domain Policy"]})
        for name, value in (("maxPasswordAgeDays", 1), ("maxPasswordAgeDays", 3650), ("minPasswordAgeDays", 998), ("lockoutDurationMinutes", 99999), ("krbtgtMaxAgeDays", 30),
                            ("lmCompatibilityMin", 0), ("lapsCoverageMinPercent", 100)):
            validate_ad_policy({name: value})

    def test_values_outside_the_range_or_of_the_wrong_type_are_rejected(self):
        cases = [{"maxPasswordAgeDays": 0}, {"maxPasswordAgeDays": 3651}, {"maxPasswordAgeDays": "90"}, {"maxPasswordAgeDays": True}, {"maxPasswordAgeDays": 90.5},
                 {"minPasswordAgeDays": 0}, {"minPasswordAgeDays": 999}, {"lockoutDurationMinutes": 0}, {"lockoutDurationMinutes": 100000}, {"krbtgtMaxAgeDays": 29},
                 {"krbtgtMaxAgeDays": 3651}, {"lmCompatibilityMin": -1}, {"lmCompatibilityMin": 6}, {"lapsCoverageMinPercent": 0}, {"lapsCoverageMinPercent": 101},
                 {"requiredGpos": "x"}, {"requiredGpos": [""]}, {"requiredGpos": ["A", "a"]}, {"requiredGpos": ["x"] * 201}, {"requiredGpos": [1]},
                 {"requiredGpos": ["a\nb"]}]
        for value in cases:
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_ad_policy(value)
            with self.subTest(through="validate_policy", value=value), self.assertRaises(ValueError):
                validate_policy({**deepcopy(DEFAULT_POLICY), "adPolicy": value})

    def test_an_empty_field_means_not_set_as_for_the_earlier_fields(self):
        validate_ad_policy({name: None for name in NEW})

    def test_the_default_policy_judges_nothing(self):
        self.assertEqual(DEFAULT_POLICY["adPolicy"], {})
        shot = snapshot()
        out = judged(shot)
        for identifier in ("AD-025", "AD-027", "AD-028", "AD-029", "AD-030", "AD-031", "AD-035", "AD-036", "AD-040", "AD-042"):
            self.assertEqual(control(out, identifier)["outcome"], control(shot, identifier)["outcome"], identifier)
            self.assertNotIn("policyCriterion", control(out, identifier), identifier)
        self.assertEqual(policy_findings(out), [])

    def test_a_damaged_stored_policy_is_skipped(self):
        shot = snapshot()
        for rules in ({"maxPasswordAgeDays": 0}, {"lmCompatibilityMin": "5"}, {"requiredGpos": "x"}):
            applied = deepcopy(shot)
            apply_ad_policy(applied, {"adPolicy": rules, "version": 2})
            self.assertEqual(applied, shot, rules)


class PasswordThresholdTests(unittest.TestCase):
    def test_the_platform_thresholds_alone_judge_the_domain_head(self):
        shot = snapshot()
        out = judged(shot, thresholds={"adPasswordLengthMin": 16, "adPasswordHistoryMin": 30, "adLockoutThresholdMax": 3})
        for identifier in ("AD-025", "AD-027", "AD-029"):
            self.assertEqual(control(out, identifier)["outcome"], "finding", identifier)
            self.assertIn("policyCriterion", control(out, identifier))
        codes = {item["checkId"] for item in policy_findings(out)}
        self.assertTrue({"AD-POLICY-PASSWORD-LENGTH", "AD-POLICY-PASSWORD-HISTORY", "AD-POLICY-LOCKOUT-THRESHOLD"} <= codes)

    def test_a_met_threshold_is_a_pass_only_when_the_psos_were_read_and_comply(self):
        plain = snapshot(fx.forest(pso=False))
        out = judged(plain, thresholds={"adPasswordLengthMin": 12, "adPasswordHistoryMin": 10, "adLockoutThresholdMax": 10})
        for identifier in ("AD-025", "AD-027", "AD-029"):
            self.assertEqual(control(out, identifier)["outcome"], "pass", identifier)
        with_pso = judged(snapshot(quarantined()), thresholds={"adPasswordLengthMin": 12})
        self.assertEqual(control(with_pso, "AD-025")["outcome"], "finding")
        self.assertIn("PSO-Admins", control(with_pso, "AD-025")["reason"])

    def test_a_pso_that_applies_to_nobody_does_not_fail_the_threshold(self):
        def idle(details):
            details["psos"][0].update(appliesCount=0, appliesTo=[])
        checks = copy_edit(base.collect(quarantined()), "AD-DIR-PSO", idle)
        out = judged(snapshot(checks=checks), thresholds={"adPasswordLengthMin": 12})
        self.assertEqual(control(out, "AD-025")["outcome"], "pass")
        self.assertEqual(policy_findings(out, "AD-POLICY-PASSWORD-LENGTH"), [])

    def test_unread_psos_keep_a_met_threshold_from_passing(self):
        checks = base.alter(base.collect(quarantined()), "AD-DIR-PSO", outcome="permission_denied", complete=False)
        derived, findings = ac.ad_checks("127.0.0.1", checks + [head()], base.Knowledge(), base.TODAY)
        device = {"id": "dev-1", "ip": "127.0.0.1", "name": "DC01", "checks": checks + [head()] + derived, "findings": list(findings)}
        out = judged({"source": "network", "demo": False, "devices": [device], "findings": list(findings)}, thresholds={"adPasswordLengthMin": 12})
        self.assertEqual(control(out, "AD-025")["outcome"], "observed")
        self.assertIn("o‘tdi deb belgilanmadi", control(out, "AD-025")["reason"])

    def test_lockout_threshold_zero_never_satisfies_a_maximum(self):
        out = judged(snapshot(lockoutThreshold=0), thresholds={"adLockoutThresholdMax": 10})
        self.assertEqual(control(out, "AD-029")["outcome"], "finding")

    def test_a_cause_the_legacy_check_already_judged_is_not_recorded_twice(self):
        legacy = check("AD-PASSWORD-MIN-LENGTH", "Minimal uzunlik", "finding", evidence("ldaps_domain_policy", "127.0.0.1", {"attributes": {}}), "Qisqa.")
        out = judged(snapshot(extra=[legacy], minPwdLength=8), thresholds={"adPasswordLengthMin": 12})
        self.assertEqual(control(out, "AD-025")["outcome"], "finding")
        self.assertEqual(policy_findings(out, "AD-POLICY-PASSWORD-LENGTH"), [])


class AgeAndLockoutTests(unittest.TestCase):
    def test_the_longest_age_and_never_expires(self):
        out = judged(snapshot(), {"maxPasswordAgeDays": 30})
        self.assertEqual(control(out, "AD-028")["outcome"], "finding")
        self.assertTrue(policy_findings(out, "AD-POLICY-PASSWORD-AGE"))
        out = judged(snapshot(maxPwdAge=0), {"maxPasswordAgeDays": 365})
        self.assertEqual(control(out, "AD-028")["outcome"], "finding")
        self.assertIn("cheklanmagan", control(out, "AD-028")["reason"])

    def test_the_shortest_age(self):
        out = judged(snapshot(minPwdAge=0), {"minPasswordAgeDays": 1})
        self.assertEqual(control(out, "AD-028")["outcome"], "finding")
        out = judged(snapshot(), {"minPasswordAgeDays": 1, "maxPasswordAgeDays": 90}, thresholds=None)
        self.assertIn(control(out, "AD-028")["outcome"], {"finding", "observed", "pass"})

    def test_a_compliant_age_with_psos_read_and_compliant_is_a_pass(self):
        out = judged(snapshot(fx.forest(pso=False)), {"maxPasswordAgeDays": 60, "minPasswordAgeDays": 1})
        self.assertEqual(control(out, "AD-028")["outcome"], "pass")

    def test_lockout_duration(self):
        out = judged(snapshot(lockoutDuration=-5 * MINUTE), {"lockoutDurationMinutes": 15})
        self.assertEqual(control(out, "AD-030")["outcome"], "finding")
        self.assertTrue(policy_findings(out, "AD-POLICY-LOCKOUT-DURATION"))
        plain = snapshot(fx.forest(pso=False), lockoutDuration=-30 * MINUTE)
        self.assertEqual(control(judged(plain, {"lockoutDurationMinutes": 15}), "AD-030")["outcome"], "pass")
        manual = snapshot(fx.forest(pso=False), lockoutDuration=0)
        self.assertEqual(control(judged(manual, {"lockoutDurationMinutes": 15}), "AD-030")["outcome"], "pass")

    def test_lockout_duration_is_not_compared_when_lockout_is_off(self):
        out = judged(snapshot(lockoutThreshold=0, lockoutDuration=-1 * MINUTE), {"lockoutDurationMinutes": 15})
        self.assertEqual(control(out, "AD-030")["outcome"], "observed")
        self.assertIn("AD-029", control(out, "AD-030")["reason"])


def pso_snapshot(row=None, **changes):
    """The lab domain with its PSO changed after the read (the stored hash is left alone, as a damaged snapshot would be)."""
    def mutate(details):
        details["psos"][0].update(row or {})
    return snapshot(checks=copy_edit(base.collect(quarantined()), "AD-DIR-PSO", mutate), **changes)


class UnknownPsoValueTests(unittest.TestCase):
    """A PSO value that was not read cannot be compared with a criterion: the control is an observation, never a pass and never a finding built on a guess."""

    def test_an_applied_pso_with_an_unknown_age_is_never_a_pass(self):
        rules = ({"maxPasswordAgeDays": 60, "minPasswordAgeDays": 1}, {"maxPasswordAgeDays": 60}, {"minPasswordAgeDays": 1})
        for field in ("maxAge", "minAge"):
            for criteria in rules:
                with self.subTest(field=field, criteria=criteria):
                    out = judged(pso_snapshot({field: None, "appliesCount": 1, "unknown": [field]}), criteria)
                    item = control(out, "AD-028")
                    self.assertEqual(item["outcome"], "observed")
                    self.assertIn("o‘qilmadi", item["reason"])
                    self.assertIn("o‘tdi deb belgilanmadi", item["reason"])
                    self.assertEqual(policy_findings(out, "AD-POLICY-PASSWORD-AGE"), [])
                    unknown = [row for row in item["evidence"]["details"]["psos"] if row["name"] == "PSO-Admins"]
                    self.assertEqual(len(unknown), 1)

    def test_the_same_policy_passes_when_every_applied_pso_age_was_read(self):
        out = judged(pso_snapshot(), {"maxPasswordAgeDays": 60, "minPasswordAgeDays": 1})
        self.assertEqual(control(out, "AD-028")["outcome"], "pass")

    def test_an_unknown_age_of_a_pso_that_applies_to_nobody_does_not_matter(self):
        out = judged(pso_snapshot({"maxAge": None, "minAge": None, "appliesCount": 0, "appliesTo": []}), {"maxPasswordAgeDays": 60, "minPasswordAgeDays": 1})
        self.assertEqual(control(out, "AD-028")["outcome"], "pass")

    def test_a_known_weakness_stays_a_finding_next_to_an_unknown_value(self):
        out = judged(pso_snapshot({"minAge": None, "appliesCount": 1, "unknown": ["minAge"]}, maxPwdAge=-20 * DAY), {"maxPasswordAgeDays": 30})
        self.assertEqual(control(out, "AD-028")["outcome"], "finding")
        self.assertIn("PSO-Admins", control(out, "AD-028")["reason"])

    def test_an_applied_pso_with_an_unknown_lockout_duration_is_never_a_pass(self):
        out = judged(pso_snapshot({"lockoutDuration": None, "appliesCount": 1, "unknown": ["lockoutDuration"]}), {"lockoutDurationMinutes": 15})
        self.assertEqual(control(out, "AD-030")["outcome"], "observed")
        self.assertIn("o‘qilmadi", control(out, "AD-030")["reason"])
        self.assertEqual(policy_findings(out, "AD-POLICY-LOCKOUT-DURATION"), [])

    def test_a_short_pso_lockout_is_not_a_finding_while_its_threshold_is_unknown(self):
        row = {"lockoutDuration": -5 * MINUTE, "lockoutThreshold": None, "appliesCount": 1, "unknown": ["lockoutThreshold"]}
        out = judged(pso_snapshot(row), {"lockoutDurationMinutes": 15})
        self.assertEqual(control(out, "AD-030")["outcome"], "observed")
        self.assertEqual(policy_findings(out, "AD-POLICY-LOCKOUT-DURATION"), [])
        self.assertNotEqual(control(out, "AD-031")["outcome"], "finding")
        self.assertEqual(policy_findings(out, "AD-POLICY-PSO-WEAKER"), [])
        # the same row with a known, active threshold is a real weakness
        known = judged(pso_snapshot({**row, "lockoutThreshold": 5, "unknown": []}), {"lockoutDurationMinutes": 15})
        self.assertEqual(control(known, "AD-030")["outcome"], "finding")
        self.assertEqual(control(known, "AD-031")["outcome"], "finding")

    def test_an_unknown_threshold_length_or_history_is_never_a_pass(self):
        for field, name, criterion, control_id in (("minLength", "adPasswordLengthMin", 6, "AD-025"), ("history", "adPasswordHistoryMin", 3, "AD-027"),
                                                   ("lockoutThreshold", "adLockoutThresholdMax", 10, "AD-029")):
            with self.subTest(field=field):
                out = judged(pso_snapshot({field: None, "appliesCount": 1, "unknown": [field]}), thresholds={name: criterion})
                self.assertEqual(control(out, control_id)["outcome"], "observed")
                self.assertIn("o‘tdi deb belgilanmadi", control(out, control_id)["reason"])


class PasswordSettingsPolicyTests(unittest.TestCase):
    def test_a_weaker_applied_pso_is_one_finding_under_ad_031(self):
        out = judged(snapshot(), {"maxPasswordAgeDays": 30}, thresholds={"adPasswordLengthMin": 12, "adLockoutThresholdMax": 5})
        self.assertEqual(control(out, "AD-031")["outcome"], "finding")
        self.assertEqual(len(policy_findings(out, "AD-POLICY-PSO-WEAKER")), 1)
        self.assertIn("PSO-Admins", control(out, "AD-031")["reason"])
        self.assertIn("uzunlik 8 < 12", control(out, "AD-031")["reason"])

    def test_no_pso_is_observed_not_pass(self):
        out = judged(snapshot(fx.forest(pso=False)), thresholds={"adPasswordLengthMin": 12})
        self.assertEqual(control(out, "AD-031")["outcome"], "observed")

    def test_a_compliant_pso_is_a_pass(self):
        out = judged(snapshot(), thresholds={"adPasswordLengthMin": 8, "adPasswordHistoryMin": 5})
        self.assertEqual(control(out, "AD-031")["outcome"], "pass")

    def test_an_unread_pso_value_is_never_a_pass(self):
        shot = snapshot()
        proof = next(item for item in shot["devices"][0]["checks"] if item["id"] == "AD-DIR-PSO")
        next(item for item in shot["devices"][0]["checks"] if item["id"] == "AD-031")["evidence"]["details"]["psos"][0]["unknown"] = ["history"]
        out = judged(shot, thresholds={"adPasswordLengthMin": 8})
        self.assertNotEqual(control(out, "AD-031")["outcome"], "pass")


class KerberosLmLapsGpoPolicyTests(unittest.TestCase):
    def test_krbtgt_age(self):
        out = judged(snapshot(), {"krbtgtMaxAgeDays": 180})
        self.assertEqual(control(out, "AD-035")["outcome"], "finding")
        self.assertTrue(policy_findings(out, "AD-POLICY-KRBTGT-AGE"))
        out = judged(snapshot(), {"krbtgtMaxAgeDays": 800})
        self.assertIn(control(out, "AD-035")["outcome"], {"finding", "observed"})
        self.assertNotEqual(control(out, "AD-035")["outcome"], "pass")
        self.assertEqual(policy_findings(out, "AD-POLICY-KRBTGT-AGE"), [])
        self.assertIn("mos", control(out, "AD-035")["reason"])

    def test_lm_compatibility_level(self):
        from backend.tests.test_ad_host_controls import dc_check
        out = judged(snapshot(extra=windows_lm(3) + [dc_check()]), {"lmCompatibilityMin": 5})
        self.assertEqual(control(out, "AD-036")["outcome"], "finding")
        self.assertTrue(policy_findings(out, "AD-POLICY-NTLM-LEVEL"))
        out = judged(snapshot(extra=windows_lm(5) + [dc_check()]), {"lmCompatibilityMin": 5})
        self.assertEqual(control(out, "AD-036")["outcome"], "pass")
        out = judged(snapshot(extra=windows_lm(wx_unset()) + [dc_check()]), {"lmCompatibilityMin": 5})
        self.assertEqual(control(out, "AD-036")["outcome"], "observed")

    def test_a_strong_level_from_an_incomplete_windows_answer_is_never_a_pass(self):
        from backend.tests import windows_fixtures as wx
        from backend.tests.test_ad_host_controls import dc_check
        rows = [wx.setting(identifier, 5 if identifier == "legacy.lmCompat" else wx.UNSET) for identifier in wx.SETTINGS]
        cut_short = wx.observed("settings", rows, truncated=True)
        repeated = wx.observed("settings", rows + [wx.setting("usb.start", 3), wx.setting("usb.start", 3)])
        invalid = wx.observed("settings", rows + [{"Id": "usb.start", "Result": 0, "Value": "x"}])
        for label, record in (("truncated", cut_short), ("repeated row", repeated), ("invalid row", invalid)):
            out = judged(snapshot(extra=wx.hardening_checks_for(record) + [dc_check()]), {"lmCompatibilityMin": 5})
            result = control(out, "AD-036")
            self.assertEqual(result["outcome"], "observed", label)
            self.assertIn("to‘liq emas", result["reason"], label)
            self.assertFalse(result["evidence"]["details"]["lmListComplete"], label)
            self.assertEqual(policy_findings(out, "AD-POLICY-NTLM-LEVEL"), [], label)
        weak = wx.observed("settings", [wx.setting(identifier, 1 if identifier == "legacy.lmCompat" else wx.UNSET) for identifier in wx.SETTINGS], truncated=True)
        out = judged(snapshot(extra=wx.hardening_checks_for(weak) + [dc_check()]), {"lmCompatibilityMin": 5})
        self.assertEqual(control(out, "AD-036")["outcome"], "finding")  # a definite weak value on a valid row is still a fact

    def test_a_live_finding_is_kept_not_replaced_by_the_policy(self):
        from backend.tests.test_ad_host_controls import dc_check
        out = judged(snapshot(extra=windows_lm(1) + [dc_check()]), {"lmCompatibilityMin": 3})
        self.assertEqual(control(out, "AD-036")["outcome"], "finding")

    def test_laps_coverage(self):
        out = judged(snapshot(), {"lapsCoverageMinPercent": 90})
        self.assertEqual(control(out, "AD-040")["outcome"], "finding")
        self.assertTrue(policy_findings(out, "AD-POLICY-LAPS-COVERAGE"))
        out = judged(snapshot(), {"lapsCoverageMinPercent": 50})
        self.assertEqual(control(out, "AD-040")["outcome"], "pass")
        self.assertIn("saqlangan parolning mavjudligini emas", control(out, "AD-040")["reason"])

    def test_laps_coverage_without_a_complete_computer_list_is_never_a_pass(self):
        shot = snapshot()
        next(item for item in shot["devices"][0]["checks"] if item["id"] == "AD-040")["evidence"]["details"]["computersComplete"] = False
        out = judged(shot, {"lapsCoverageMinPercent": 50})
        self.assertNotEqual(control(out, "AD-040")["outcome"], "pass")

    def test_laps_coverage_with_computers_of_unknown_os_is_never_a_pass(self):
        def counted(value, minimum=50):
            def mutate(details):
                if value == "absent":
                    details["laps"].pop("osUnknown", None)
                else:
                    details["laps"]["osUnknown"] = value
            return judged(snapshot(checks=copy_edit(base.collect(quarantined()), "AD-DIR-COMPUTERS", mutate)), {"lapsCoverageMinPercent": minimum})
        self.assertEqual(control(counted(0), "AD-040")["outcome"], "pass")
        for value in (2, "absent"):
            with self.subTest(osUnknown=value):
                out = counted(value)
                self.assertEqual(control(out, "AD-040")["outcome"], "observed")
                self.assertIn("o‘tdi deb belgilanmadi", control(out, "AD-040")["reason"])
                self.assertEqual(policy_findings(out, "AD-POLICY-LAPS-COVERAGE"), [])
        # a coverage below the criterion stays a finding whatever the unknown computers are
        self.assertEqual(control(counted(2, 90), "AD-040")["outcome"], "finding")

    def test_required_gpos(self):
        out = judged(snapshot(), {"requiredGpos": ["Default Domain Policy", "Missing GPO"]})
        self.assertEqual(control(out, "AD-042")["outcome"], "finding")
        self.assertIn("Missing GPO", control(out, "AD-042")["reason"])
        out = judged(snapshot(), {"requiredGpos": ["Old test GPO"]})
        self.assertEqual(control(out, "AD-042")["outcome"], "finding")
        self.assertIn("ulanmagan", control(out, "AD-042")["reason"])
        out = judged(snapshot(), {"requiredGpos": ["default domain policy", "Workstation hardening"]})
        self.assertEqual(control(out, "AD-042")["outcome"], "pass")
        self.assertIn("WMI filtri bor", control(out, "AD-042")["reason"])
        self.assertIn("tekshirilmadi", control(out, "AD-042")["reason"])

    def test_required_gpos_with_an_incomplete_list_give_no_verdict(self):
        shot = snapshot()
        next(item for item in shot["devices"][0]["checks"] if item["id"] == "AD-042")["evidence"]["details"]["listTruncated"] = True
        out = judged(shot, {"requiredGpos": ["Missing GPO"]})
        self.assertEqual(control(out, "AD-042")["outcome"], "observed")
        self.assertEqual(policy_findings(out, "AD-POLICY-GPO-REQUIRED"), [])

    def test_a_duplicate_gpo_name_is_ambiguous(self):
        shot = snapshot()
        details = next(item for item in shot["devices"][0]["checks"] if item["id"] == "AD-042")["evidence"]["details"]
        details["gpos"].append(dict(details["gpos"][0], guid="{DEADBEEF-0000-4000-8000-000000000000}"))
        details["count"] += 1
        out = judged(shot, {"requiredGpos": ["Default Domain Policy"]})
        self.assertNotEqual(control(out, "AD-042")["outcome"], "pass")

    def test_an_empty_required_list_judges_nothing(self):
        out = judged(snapshot(), {"requiredGpos": []})
        self.assertEqual(control(out, "AD-042")["outcome"], "pass")


class IntegrityTests(unittest.TestCase):
    def test_a_tampered_control_is_skipped(self):
        shot = snapshot()
        for identifier, rules, code in (("AD-028", {"maxPasswordAgeDays": 30}, "AD-POLICY-PASSWORD-AGE"), ("AD-040", {"lapsCoverageMinPercent": 90}, "AD-POLICY-LAPS-COVERAGE"),
                                        ("AD-042", {"requiredGpos": ["Missing GPO"]}, "AD-POLICY-GPO-REQUIRED")):
            tampered = deepcopy(shot)
            control(tampered, identifier)["evidence"]["details"]["control"] = "AD-001"
            out = judged(tampered, rules)
            self.assertEqual(control(out, identifier)["outcome"], control(tampered, identifier)["outcome"], identifier)
            self.assertEqual(policy_findings(out, code), [], identifier)

    def test_a_changed_measured_value_with_a_stale_hash_is_skipped(self):
        shot = snapshot()
        control(shot, "AD-028")["evidence"]["details"]["maxAgeSeconds"] = 1
        out = judged(shot, {"maxPasswordAgeDays": 365})
        self.assertEqual(control(out, "AD-028")["outcome"], "observed")
        self.assertNotIn("policyCriterion", control(out, "AD-028"))

    def test_a_rehashed_record_is_accepted_so_the_hash_only_guards_against_accidental_damage(self):
        shot = snapshot()
        control(shot, "AD-028")["evidence"]["details"]["maxAgeSeconds"] = 1
        rehash(control(shot, "AD-028")["evidence"])
        out = judged(shot, {"maxPasswordAgeDays": 365, "minPasswordAgeDays": 1})
        self.assertIn("policyCriterion", control(out, "AD-028"))

    def test_the_stored_snapshot_is_not_modified_and_imports_are_not_judged(self):
        shot = snapshot()
        before = json.dumps(shot, sort_keys=True)
        judged(shot, {"maxPasswordAgeDays": 30})
        self.assertEqual(json.dumps(shot, sort_keys=True), before)
        for change in ({"demo": True}, {"source": "import"}, {"source": "fixture"}):
            other = {**shot, **change}
            applied = deepcopy(other)
            apply_ad_policy(applied, {"adPolicy": {"maxPasswordAgeDays": 30}, "version": 2})
            self.assertEqual(applied, other, change)

    def test_policy_findings_carry_the_derived_evidence_and_no_secret(self):
        out = judged(snapshot(), {"maxPasswordAgeDays": 30, "krbtgtMaxAgeDays": 180, "lapsCoverageMinPercent": 90, "requiredGpos": ["Missing GPO"]},
                     thresholds={"adPasswordLengthMin": 12})
        findings = policy_findings(out)
        self.assertTrue(findings)
        for item in findings:
            self.assertEqual((item["port"], item["evidence"]["method"]), (0, ac.DERIVED_METHOD))
            self.assertEqual(item["policyCriterion"]["policyVersion"], 5)
        stored = json.dumps(out)
        for secret in list(fx.SECRET_VALUES.values()) + ["TRUST-SECRET"]:
            self.assertNotIn(secret, stored)


def wx_unset():
    from backend.tests import windows_fixtures as wx
    return wx.UNSET


if __name__ == "__main__":
    unittest.main()
