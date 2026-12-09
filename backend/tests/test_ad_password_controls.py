"""AD-025 ... AD-032: the domain password policy, password settings objects and reversible encryption, with positive, negative and unknown cases."""
from __future__ import annotations

import copy
import json
import unittest

from backend.arkon import ad_controls as ac
from backend.arkon.network import check, evidence
from backend.tests import ad_fixtures as fx
from backend.tests import test_ad_controls as base

DAY, MINUTE = 864_000_000_000, 600_000_000
ATTRIBUTES = {"minPwdLength": 14, "pwdProperties": 1, "maxPwdAge": -42 * DAY, "minPwdAge": -DAY, "pwdHistoryLength": 24, "lockoutThreshold": 5,
              "lockoutDuration": -30 * MINUTE, "lockOutObservationWindow": -30 * MINUTE, "objectSid": fx.DOMAIN_SID}


def head(outcome="observed", method="ldaps_domain_policy", source=None, **changes):
    attributes = {key: value for key, value in {**ATTRIBUTES, **changes}.items() if value is not None}
    proof = evidence(method, "127.0.0.1", {"baseDn": fx.BASE, "attributes": attributes, "fineGrainedPoliciesAssessed": False})
    if source:
        proof["source"] = source
    return check("AD-PASSWORD-POLICY", "Domenning asosiy parol siyosati", outcome, proof if outcome == "observed" else None, "" if outcome == "observed" else "Xato.")


def swap(checks, identifier, mutate):
    checks = copy.deepcopy(checks)
    mutate(base.get(checks, identifier)["evidence"]["details"])
    return checks


def psos(checks, **changes):
    """The lab PSO changed (its stored hash is left alone, as a damaged snapshot would be)."""
    def mutate(details):
        details["psos"][0].update(changes)
    return swap(checks, "AD-DIR-PSO", mutate)


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = base.collect()
        cls.plain = base.collect(pso=False)
        cls.row = copy.deepcopy(base.get(cls.lab, "AD-DIR-PSO")["evidence"]["details"]["psos"][0])

    def with_psos(self, *rows, checks=None):
        """The domain without a PSO of its own, given these rows (the stored hash is left alone, as a damaged snapshot would be)."""
        def mutate(details):
            details["psos"] = [{**copy.deepcopy(self.row), **row} for row in rows]
            details["count"] = len(rows)
        return swap(checks if checks is not None else self.plain, "AD-DIR-PSO", mutate)

    def run_with(self, *extra, checks=None):
        results, findings = base.run((checks if checks is not None else self.lab) + list(extra), base.Knowledge())
        return results, findings


class HeadControlTests(Fixture):
    CONTROLS = ("AD-025", "AD-027", "AD-028", "AD-029", "AD-030")

    def test_without_the_domain_head_nothing_is_read(self):
        results, findings = self.run_with()
        for identifier in self.CONTROLS:
            self.assertEqual((results[identifier]["outcome"], results[identifier].get("evidence")), ("not_checked", None), identifier)
        self.assertEqual([item["checkId"] for item in findings if item["checkId"] in self.CONTROLS], [])

    def test_the_values_are_observed_and_never_judged_without_an_organisation_criterion(self):
        results, findings = self.run_with(head())
        for identifier in self.CONTROLS:
            item = results[identifier]
            self.assertEqual(item["outcome"], "observed", identifier)
            self.assertIs(item["evidence"]["details"]["policyApplied"], False, identifier)
            self.assertIn("Tashkilot mezoni", item["reason"], identifier)
            self.assertEqual({row["checkId"] for row in item["evidence"]["details"]["sources"]} >= {"AD-PASSWORD-POLICY"}, True, identifier)
        self.assertEqual([item["checkId"] for item in findings if item["checkId"] in self.CONTROLS], [])
        self.assertEqual(results["AD-025"]["evidence"]["details"]["minLength"], 14)
        self.assertEqual(results["AD-027"]["evidence"]["details"]["history"], 24)
        self.assertEqual((results["AD-028"]["evidence"]["details"]["maxAgeSeconds"], results["AD-028"]["evidence"]["details"]["minAgeSeconds"]), (42 * 86400, 86400))
        self.assertEqual((results["AD-029"]["evidence"]["details"]["threshold"], results["AD-029"]["evidence"]["details"]["windowSeconds"]), (5, 1800))
        self.assertEqual((results["AD-030"]["evidence"]["details"]["durationSeconds"], results["AD-030"]["evidence"]["details"]["manualUnlock"]), (1800, False))

    def test_the_domain_values_name_the_psos_that_differ(self):
        results, _ = self.run_with(head())
        for identifier, expected in (("AD-025", "PSO-Admins = 8"), ("AD-027", "PSO-Admins = 5"), ("AD-029", "PSO-Admins = 0")):
            self.assertIn(expected, results[identifier]["reason"], identifier)
        self.assertIn("Hisobni bloklamaydigan PSO", results["AD-029"]["reason"])
        self.assertEqual(results["AD-025"]["evidence"]["details"]["psos"][0]["appliesCount"], 1)

    def test_a_pso_that_applies_to_nobody_is_labelled_and_not_a_blocking_pso(self):
        checks = psos(self.lab, appliesCount=0, appliesTo=[])
        results, _ = self.run_with(head(), checks=checks)
        self.assertIn("hech kimga tatbiq etilmagan", results["AD-025"]["reason"])
        self.assertNotIn("Hisobni bloklamaydigan PSO", results["AD-029"]["reason"])

    def test_a_domain_without_a_pso_has_no_note(self):
        results, _ = self.run_with(head(), checks=self.plain)
        for identifier in self.CONTROLS:
            self.assertEqual(results[identifier]["evidence"]["details"]["psoRead"], True, identifier)
            self.assertNotIn("PSO", results[identifier]["reason"].replace("PSO yo‘q", ""), identifier)

    def test_unread_psos_are_named_and_the_value_is_still_observed(self):
        checks = base.alter(self.lab, "AD-DIR-PSO", outcome="permission_denied", complete=False)
        results, _ = self.run_with(head(), checks=checks)
        for identifier in self.CONTROLS:
            self.assertEqual(results[identifier]["outcome"], "observed", identifier)
            self.assertIs(results[identifier]["evidence"]["details"]["psoRead"], False, identifier)
            self.assertIn("to‘liq o‘qilmadi", results[identifier]["reason"], identifier)

    def test_a_pso_list_with_invalid_rows_is_not_used_for_the_values(self):
        checks = base.alter(self.lab, "AD-DIR-PSO", invalid=2)
        results, _ = self.run_with(head(), checks=checks)
        self.assertIs(results["AD-025"]["evidence"]["details"]["psoRead"], False)

    def test_zero_values_are_called_out(self):
        results, _ = self.run_with(head(minPwdLength=0, pwdHistoryLength=0, lockoutThreshold=0, lockoutDuration=0, minPwdAge=0, maxPwdAge=0))
        self.assertIn("bo‘sh parolga ruxsat", results["AD-025"]["reason"])
        self.assertIn("Tarix 0", results["AD-027"]["reason"])
        self.assertIn("cheklanmagan", results["AD-028"]["reason"])
        self.assertTrue(results["AD-028"]["evidence"]["details"]["maxUnlimited"])
        self.assertEqual(results["AD-028"]["evidence"]["details"]["minAgeSeconds"], 0)
        self.assertIn("Chegara 0", results["AD-029"]["reason"])
        self.assertIn("qo‘lda ochishi", results["AD-030"]["reason"])
        self.assertIn("amalda qo‘llanilmaydi", results["AD-030"]["reason"])
        self.assertTrue(results["AD-030"]["evidence"]["details"]["manualUnlock"])

    def test_a_missing_or_invalid_attribute_is_not_a_value(self):
        counts, intervals = (None, "many", True, 10 ** 12, -1), (None, "many", True, 5)
        cases = {"AD-025": ("minPwdLength", counts), "AD-027": ("pwdHistoryLength", counts), "AD-028": ("maxPwdAge", intervals), "AD-029": ("lockoutThreshold", counts),
                 "AD-030": ("lockoutDuration", intervals)}
        for identifier, (name, values) in cases.items():
            for bad in values:
                results, findings = self.run_with(head(**{name: bad}))
                self.assertEqual(results[identifier]["outcome"], "not_checked", (identifier, bad))
                self.assertIn(name, results[identifier]["reason"], (identifier, bad))
                self.assertEqual([item["checkId"] for item in findings if item["checkId"] == identifier], [])

    def test_a_denied_or_failed_head_keeps_its_meaning(self):
        for outcome, expected in (("permission_denied", "permission_denied"), ("error", "error"), ("not_checked", "not_checked")):
            results, _ = self.run_with(head(outcome=outcome))
            for identifier in self.CONTROLS:
                self.assertEqual(results[identifier]["outcome"], expected, (identifier, outcome))

    def test_a_head_with_the_wrong_method_source_or_a_duplicate_is_not_used(self):
        for wrong in (head(method="something_else"), head(source="import")):
            results, _ = self.run_with(wrong)
            self.assertEqual({results[identifier]["outcome"] for identifier in self.CONTROLS}, {"not_checked"})
        results, _ = self.run_with(head(), head(minPwdLength=8))
        self.assertEqual({results[identifier]["outcome"] for identifier in self.CONTROLS}, {"not_checked"})

    def test_a_malformed_attribute_container_is_not_used(self):
        item = head()
        item["evidence"]["details"]["attributes"] = "not a dict"
        results, _ = self.run_with(item)
        self.assertEqual({results[identifier]["outcome"] for identifier in self.CONTROLS}, {"not_checked"})


class ComplexityTests(Fixture):
    def test_a_pso_without_complexity_applied_to_accounts_is_a_finding_even_without_the_head(self):
        results, findings = self.run_with()
        self.assertEqual(results["AD-026"]["outcome"], "finding")
        self.assertEqual([item["checkId"] for item in findings].count("AD-026"), 1)
        self.assertIn("PSO-Admins", results["AD-026"]["reason"])

    def test_the_domain_policy_without_complexity_is_a_finding(self):
        results, findings = self.run_with(head(pwdProperties=0), checks=self.plain)
        self.assertEqual(results["AD-026"]["outcome"], "finding")
        self.assertEqual([item["checkId"] for item in findings].count("AD-026"), 1)

    def test_a_cause_already_recorded_by_the_legacy_check_is_not_recorded_twice(self):
        legacy = check("AD-PASSWORD-COMPLEXITY", "Murakkablik", "finding", evidence("ldaps_domain_policy", "127.0.0.1", {"attributes": {}}), "O‘chirilgan.")
        results, findings = self.run_with(head(pwdProperties=0), legacy, checks=self.plain)
        self.assertEqual(results["AD-026"]["outcome"], "finding")
        self.assertNotIn("AD-026", [item["checkId"] for item in findings])

    def test_complexity_everywhere_is_a_pass_only_with_the_psos_read(self):
        results, findings = self.run_with(head(), checks=self.plain)
        self.assertEqual((results["AD-026"]["outcome"], [item["checkId"] for item in findings if item["checkId"] == "AD-026"]), ("pass", []))
        self.assertIn("tekshirilmaydi", results["AD-026"]["reason"])
        unread = base.alter(self.plain, "AD-DIR-PSO", outcome="permission_denied", complete=False)
        results, _ = self.run_with(head(), checks=unread)
        self.assertEqual(results["AD-026"]["outcome"], "observed")
        self.assertIn("O‘tdi deb belgilanmadi", results["AD-026"]["reason"])

    def test_a_pso_that_applies_to_nobody_does_not_fail_the_control(self):
        checks = psos(self.lab, appliesCount=0, appliesTo=[])
        results, findings = self.run_with(head(), checks=checks)
        self.assertEqual(results["AD-026"]["outcome"], "pass")
        self.assertIn("ta’sir qilmaydi", results["AD-026"]["reason"])
        self.assertNotIn("AD-026", [item["checkId"] for item in findings])

    def test_an_unknown_pso_value_is_not_a_pass(self):
        checks = psos(self.lab, complexity=None, appliesCount=1)
        results, _ = self.run_with(head(), checks=checks)
        self.assertEqual(results["AD-026"]["outcome"], "observed")

    def test_without_the_head_and_without_findings_it_is_not_checked(self):
        results, _ = self.run_with(checks=self.plain)
        self.assertEqual(results["AD-026"]["outcome"], "not_checked")

    def test_an_invalid_flag_value_is_not_read(self):
        results, _ = self.run_with(head(pwdProperties="x"), checks=self.plain)
        self.assertEqual(results["AD-026"]["outcome"], "not_checked")


class PasswordSettingsTests(Fixture):
    def test_the_lab_psos_are_listed_with_the_effective_one_of_privileged_accounts(self):
        result, _ = self.run_with()
        item = result["AD-031"]
        details = item["evidence"]["details"]
        self.assertEqual(item["outcome"], "observed")
        self.assertEqual((details["count"], details["effective"]["read"], details["effective"]["withPso"], details["effective"]["notSeen"]), (1, True, 1, 2))
        row = details["psos"][0]
        self.assertEqual((row["name"], row["precedence"], row["minLength"], row["complexity"], row["reversible"], row["lockoutThreshold"], row["maxAgeSeconds"], row["minAgeSeconds"],
                          row["lockoutDurationSeconds"], row["lockoutWindowSeconds"]), ("PSO-Admins", 10, 8, False, True, 0, 42 * 86400, 86400, 1800, 1800))
        self.assertFalse(details["policyApplied"])
        self.assertIn("amaldagi PSO", item["reason"])
        self.assertIn("farqlanmaydi", item["reason"])

    def test_an_empty_container_that_was_read_is_observed_as_no_pso(self):
        results, _ = self.run_with(checks=self.plain)
        self.assertEqual(results["AD-031"]["outcome"], "observed")
        self.assertEqual(results["AD-031"]["evidence"]["details"]["count"], 0)
        self.assertIn("PSO yo‘q", results["AD-031"]["reason"])

    def test_an_unreadable_container_is_never_no_pso(self):
        for outcome in ("permission_denied", "error", "not_checked"):
            checks = base.alter(self.lab, "AD-DIR-PSO", outcome=outcome, complete=False)
            results, _ = self.run_with(checks=checks)
            self.assertEqual(results["AD-031"]["outcome"], outcome, outcome)
            self.assertIn("«PSO yo‘q» deb olinmadi", results["AD-031"]["reason"])
            self.assertIs(results["AD-031"]["evidence"]["details"]["psoRead"], False)

    def test_a_truncated_or_malformed_list_is_not_a_result(self):
        for change in ({"complete": False}, {"count": 9}, {"psos": "x"}, {"psos": ["x"], "count": 1}):
            checks = base.alter(self.lab, "AD-DIR-PSO", **change)
            results, _ = self.run_with(checks=checks)
            self.assertEqual(results["AD-031"]["outcome"], "not_checked", change)

    def test_the_missing_section_is_not_checked(self):
        results, _ = self.run_with(checks=base.drop(self.lab, "AD-DIR-PSO"))
        self.assertEqual(results["AD-031"]["outcome"], "not_checked")

    def test_a_repeated_precedence_is_named(self):
        def mutate(details):
            details["psos"].append({**details["psos"][0], "name": "PSO-Twin", "dn": details["psos"][0]["dn"] + "2"})
            details["count"] = 2
            details["duplicatePrecedence"] = True
        results, _ = self.run_with(checks=swap(self.lab, "AD-DIR-PSO", mutate))
        self.assertIn("ustuvorlik takrorlangan", results["AD-031"]["reason"])

    def test_an_unread_effective_policy_says_why(self):
        def mutate(details):
            details["effective"] = {"read": False, "reason": "privileged_unread"}
        results, _ = self.run_with(checks=swap(self.lab, "AD-DIR-PSO", mutate))
        self.assertIn("imtiyozli guruhlar o‘qilmagan", results["AD-031"]["reason"])
        self.assertFalse(results["AD-031"]["evidence"]["details"]["effective"]["read"])

    def test_never_a_pass_and_never_a_finding_of_its_own(self):
        for checks in (self.lab, self.plain):
            results, findings = self.run_with(head(), checks=checks)
            self.assertEqual(results["AD-031"]["outcome"], "observed")
            self.assertNotIn("AD-031", [item["checkId"] for item in findings])


class ReversibleEncryptionTests(Fixture):
    def test_a_pso_that_stores_reversibly_and_applies_is_a_finding(self):
        results, findings = self.run_with(head())
        self.assertEqual(results["AD-032"]["outcome"], "finding")
        self.assertEqual([item["checkId"] for item in findings].count("AD-032"), 1)
        self.assertEqual(results["AD-032"]["evidence"]["details"]["psos"], [{"name": "PSO-Admins", "appliesCount": 1}])

    def test_the_domain_policy_is_a_finding_and_is_not_recorded_twice(self):
        results, findings = self.run_with(head(pwdProperties=17), checks=self.plain)
        self.assertEqual(results["AD-032"]["outcome"], "finding")
        self.assertEqual([item["checkId"] for item in findings].count("AD-032"), 1)
        legacy = check("AD-REVERSIBLE", "Qaytariladigan", "finding", evidence("ldaps_domain_policy", "127.0.0.1", {"attributes": {}}), "Yoqilgan.")
        results, findings = self.run_with(head(pwdProperties=17), legacy, checks=self.plain)
        self.assertEqual(results["AD-032"]["outcome"], "finding")
        self.assertNotIn("AD-032", [item["checkId"] for item in findings])

    def test_accounts_with_the_flag_are_a_finding(self):
        def mutate(details):
            details["flags"]["reversibleEncryption"] = {"count": 2, "service": 0, "samples": []}
        checks = swap(self.plain, "AD-DIR-USERS", mutate)
        results, findings = self.run_with(head(), checks=checks)
        self.assertEqual(results["AD-032"]["outcome"], "finding")
        self.assertEqual(results["AD-032"]["evidence"]["details"]["accounts"]["users"], 2)

    def test_everything_off_and_everything_read_is_a_pass(self):
        results, findings = self.run_with(head(), checks=self.plain)
        self.assertEqual((results["AD-032"]["outcome"], [item["checkId"] for item in findings if item["checkId"] == "AD-032"]), ("pass", []))
        self.assertTrue(results["AD-032"]["evidence"]["details"]["accountsComplete"])

    def test_an_unread_part_is_never_a_pass(self):
        variants = {
            "psos denied": base.alter(self.plain, "AD-DIR-PSO", outcome="permission_denied", complete=False),
            "users incomplete": base.alter(self.plain, "AD-DIR-USERS", complete=False),
            "computers denied": base.alter(self.plain, "AD-DIR-COMPUTERS", outcome="permission_denied", complete=False),
            "users unknown": base.alter(self.plain, "AD-DIR-USERS", unknown=3),
            "no users section": base.drop(self.plain, "AD-DIR-USERS"),
        }
        for label, checks in variants.items():
            results, _ = self.run_with(head(), checks=checks)
            self.assertEqual(results["AD-032"]["outcome"], "observed", label)
            self.assertIn("o‘tdi deb belgilanmadi", results["AD-032"]["reason"], label)

    def test_a_pso_that_applies_to_nobody_is_not_a_finding(self):
        checks = psos(self.lab, appliesCount=0, appliesTo=[])
        results, _ = self.run_with(head(), checks=checks)
        self.assertEqual(results["AD-032"]["outcome"], "pass")
        self.assertIn("ta’sir qilmaydi", results["AD-032"]["reason"])

    def test_a_pso_whose_reversible_value_was_not_read_is_never_a_pass(self):
        for value in (None, "TRUE", 1, 0):
            results, findings = self.run_with(head(), checks=self.with_psos({"reversible": value, "appliesCount": 1}))
            item = results["AD-032"]
            self.assertEqual(item["outcome"], "observed", value)
            self.assertIn("o‘tdi deb belgilanmadi", item["reason"], value)
            self.assertIn("qaytariladigan shifrlash qiymati", item["reason"], value)
            self.assertEqual([row["name"] for row in item["evidence"]["details"]["psosUnknown"]], ["PSO-Admins"], value)
            self.assertNotIn("AD-032", [row["checkId"] for row in findings], value)

    def test_a_pso_that_is_read_and_not_reversible_is_a_pass(self):
        results, _ = self.run_with(head(), checks=self.with_psos({"reversible": False, "appliesCount": 1}))
        self.assertEqual(results["AD-032"]["outcome"], "pass")
        self.assertEqual(results["AD-032"]["evidence"]["details"]["psosUnknown"], [])

    def test_an_unread_pso_value_does_not_hide_a_known_cause(self):
        checks = self.with_psos({"reversible": None, "appliesCount": 1, "name": "PSO-Unread"}, {"reversible": True, "appliesCount": 1, "name": "PSO-Reversible"})
        results, _ = self.run_with(head(), checks=checks)
        self.assertEqual(results["AD-032"]["outcome"], "finding")
        self.assertEqual([row["name"] for row in results["AD-032"]["evidence"]["details"]["psos"]], ["PSO-Reversible"])

    def test_an_unread_pso_that_applies_to_nobody_is_still_not_a_pass(self):
        results, _ = self.run_with(head(), checks=self.with_psos({"reversible": None, "appliesCount": 0, "appliesTo": []}))
        self.assertEqual(results["AD-032"]["outcome"], "observed")

    def test_a_pso_finding_is_reported_without_the_head(self):
        results, findings = self.run_with()
        self.assertEqual(results["AD-032"]["outcome"], "finding")
        self.assertIn("Domen siyosati o‘qilmadi", results["AD-032"]["reason"])

    def test_without_the_head_and_without_a_cause_it_is_not_checked(self):
        results, _ = self.run_with(checks=self.plain)
        self.assertEqual(results["AD-032"]["outcome"], "not_checked")


class NoSecretTests(Fixture):
    def test_no_secret_reaches_a_result_or_a_finding(self):
        results, findings = self.run_with(head())
        stored = json.dumps([results, findings], default=str)
        for secret in list(fx.SECRET_VALUES.values()) + ["TRUST-SECRET"]:
            self.assertNotIn(secret, stored)

    def test_the_derived_checks_do_not_connect_or_change_the_stored_evidence(self):
        checks = self.lab + [head()]
        before = json.dumps(checks, sort_keys=True)
        ac.ad_checks("127.0.0.1", checks, base.Knowledge(), base.TODAY)
        self.assertEqual(json.dumps(checks, sort_keys=True), before)


if __name__ == "__main__":
    unittest.main()
