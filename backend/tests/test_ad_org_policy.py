"""Organisation Active Directory policy (adPolicy): validation and application on stored directory evidence."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import unittest

from backend.arkon import ad_controls as ac
from backend.arkon.ad_org_policy import apply_ad_policy, validate_ad_policy
from backend.arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from backend.tests import ad_fixtures as fx
from backend.tests.test_ad_controls import TODAY, Knowledge, collect

ALL = ["Administrator", "alice.admin", "stale.admin", "svc-sql", "bob.ops"]


def quarantined():
    """The lab forest whose external trust has SID filtering on, so AD-006 stays an observation the policy can judge."""
    directory = fx.forest()
    [entry for entry in directory.entries if entry["attrs"].get("trustPartner") == "partner.test"][0]["attrs"]["trustAttributes"] = 4
    return directory


def snapshot(directory=None):
    checks = collect(directory or quarantined())
    derived, findings = ac.ad_checks("127.0.0.1", checks, Knowledge(), TODAY)
    device = {"id": "dev-1", "ip": "127.0.0.1", "name": "DC01", "checks": checks + derived, "findings": list(findings)}
    return {"source": "network", "demo": False, "devices": [device], "findings": list(findings)}


def judged(shot, rules, version=3):
    policy = validate_policy({**DEFAULT_POLICY, "version": version, "adPolicy": rules})
    return enrich(shot, {"policy": policy})


def control(shot, identifier):
    return {item["id"]: item for item in shot["devices"][0]["checks"]}[identifier]


def policy_findings(shot, code=None):
    return [item for item in shot["findings"] if item["checkId"].startswith("AD-POLICY-") and (code is None or item["checkId"] == code)]


def rehash(proof):
    body = {key: value for key, value in proof.items() if key != "sha256"}
    proof["sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


class ValidationTests(unittest.TestCase):
    def test_a_valid_policy_is_accepted_and_the_default_has_none(self):
        validate_ad_policy({})
        validate_ad_policy({"minDomainLevel": 7, "minForestLevel": 0, "approvedDomainControllers": ["dc01"], "approvedTrusts": ["partner.test"], "approvedDelegates": ["Helpdesk"],
                            "approvedPrivileged": {"domainAdmins": ["alice"], "any": [], "builtin": ["bob"]}, "inactiveUserDays": 90, "inactiveComputerDays": 365,
                            "inactiveAdminDays": 3650, "maxPrivilegedAccounts": 10})
        self.assertEqual(DEFAULT_POLICY["adPolicy"], {})
        self.assertEqual(validate_policy(deepcopy(DEFAULT_POLICY))["adPolicy"], {})

    def test_invalid_policies_are_rejected_with_a_message(self):
        cases = [[], "x", {"unknown": 1}, {"approvedTrusts": "x"}, {"approvedTrusts": [""]}, {"approvedTrusts": ["A", "a"]}, {"approvedTrusts": [1]},
                 {"approvedTrusts": ["x" * 257]}, {"approvedTrusts": ["A\nB"]}, {"approvedTrusts": ["a"] * 201}, {"approvedDelegates": ["a"] * 501},
                 {"approvedPrivileged": []}, {"approvedPrivileged": {"unknown": []}}, {"approvedPrivileged": {"any": "x"}}, {"approvedPrivileged": {"any": [""]}},
                 {"minDomainLevel": -1}, {"minDomainLevel": 11}, {"minDomainLevel": "7"}, {"minForestLevel": True}, {"minForestLevel": 7.5},
                 {"inactiveUserDays": 100}, {"inactiveUserDays": "90"}, {"inactiveUserDays": 0}, {"inactiveComputerDays": 14}, {"inactiveAdminDays": 29},
                 {"inactiveAdminDays": 3651}, {"inactiveAdminDays": True}, {"maxPrivilegedAccounts": 0}, {"maxPrivilegedAccounts": 10001}]
        for value in cases:
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_ad_policy(value)
            with self.subTest(through="validate_policy", value=value), self.assertRaises(ValueError):
                validate_policy({**deepcopy(DEFAULT_POLICY), "adPolicy": value})

    def test_a_damaged_stored_policy_is_skipped_never_trusted(self):
        shot = snapshot()
        for rules in ({"unknown": 1}, {"inactiveUserDays": 100}, [], "x", {}):
            applied = deepcopy(shot)
            apply_ad_policy(applied, {"adPolicy": rules, "version": 2})
            self.assertEqual(applied, shot)


class WithoutPolicyTests(unittest.TestCase):
    def test_without_a_policy_nothing_is_called_excessive_or_compliant(self):
        shot = judged(snapshot(), {})
        self.assertEqual(policy_findings(shot), [])
        for identifier in ("AD-002", "AD-003", "AD-006", "AD-011", "AD-012", "AD-013", "AD-014", "AD-015", "AD-016", "AD-017", "AD-018", "AD-021", "AD-023", "AD-024"):
            self.assertEqual(control(shot, identifier)["outcome"], "observed", identifier)
            self.assertNotIn("policyCriterion", control(shot, identifier))

    def test_membership_alone_is_not_a_finding_even_with_a_policy_for_something_else(self):
        shot = judged(snapshot(), {"minDomainLevel": 7})
        self.assertEqual(control(shot, "AD-012")["outcome"], "observed")
        self.assertEqual(control(shot, "AD-011")["outcome"], "observed")
        self.assertEqual(control(shot, "AD-002")["outcome"], "pass")


class ApplicationTests(unittest.TestCase):
    def test_functional_level(self):
        low = judged(snapshot(), {"minDomainLevel": 10})
        self.assertEqual(control(low, "AD-002")["outcome"], "finding")
        self.assertEqual(len(policy_findings(low, "AD-POLICY-LEVEL")), 1)
        self.assertEqual(control(low, "AD-002")["policyCriterion"], {"fields": {"minDomainLevel": 10}, "policyVersion": 3})
        enough = judged(snapshot(), {"minDomainLevel": 7, "minForestLevel": 7})
        self.assertEqual(control(enough, "AD-002")["outcome"], "pass")
        self.assertEqual(policy_findings(enough), [])

    def test_unapproved_domain_controller(self):
        shot = judged(snapshot(), {"approvedDomainControllers": ["dc01", "ghost"]})
        self.assertEqual(control(shot, "AD-003")["outcome"], "finding")
        self.assertIn("dc02.corp.example.test", control(shot, "AD-003")["reason"])
        self.assertIn("ghost", control(shot, "AD-003")["reason"])
        self.assertEqual(len(policy_findings(shot, "AD-POLICY-DC-UNAPPROVED")), 1)
        ok = judged(snapshot(), {"approvedDomainControllers": ["DC01", "dc02.corp.example.test"]})
        self.assertEqual(control(ok, "AD-003")["outcome"], "pass")

    def test_unapproved_trust_and_forest_internal_trusts_are_not_judged(self):
        shot = judged(snapshot(), {"approvedTrusts": ["partner.test"]})
        self.assertEqual(control(shot, "AD-006")["outcome"], "finding")
        self.assertIn("sister.example.test", control(shot, "AD-006")["reason"])
        ok = judged(snapshot(), {"approvedTrusts": ["PARTNER", "sister.example.test"]})
        self.assertEqual(control(ok, "AD-006")["outcome"], "pass")

    def test_a_live_finding_is_never_turned_into_a_pass_by_a_policy(self):
        shot = snapshot(fx.forest())
        self.assertEqual(control(shot, "AD-006")["outcome"], "finding")
        after = judged(shot, {"approvedTrusts": ["partner.test", "sister.example.test"]})
        self.assertEqual(control(after, "AD-006")["outcome"], "finding")
        self.assertNotIn("policyCriterion", control(after, "AD-006"))

    def test_privileged_group_membership_against_the_approved_list(self):
        listed = judged(snapshot(), {"approvedPrivileged": {"domainAdmins": ALL}})
        self.assertEqual(control(listed, "AD-012")["outcome"], "pass")
        self.assertEqual(control(listed, "AD-013")["outcome"], "observed")
        short = judged(snapshot(), {"approvedPrivileged": {"domainAdmins": [name for name in ALL if name != "bob.ops"]}})
        self.assertEqual(control(short, "AD-012")["outcome"], "finding")
        self.assertIn("bob.ops", control(short, "AD-012")["reason"])
        self.assertEqual(len(policy_findings(short, "AD-POLICY-ADMIN-UNAPPROVED")), 1)

    def test_an_empty_list_approves_nobody_and_a_missing_list_judges_nothing(self):
        empty = judged(snapshot(), {"approvedPrivileged": {"enterpriseAdmins": []}})
        self.assertEqual(control(empty, "AD-013")["outcome"], "finding")
        self.assertEqual(control(empty, "AD-012")["outcome"], "observed")
        self.assertEqual(control(empty, "AD-014")["outcome"], "observed")

    def test_the_any_list_covers_groups_without_their_own_list(self):
        shot = judged(snapshot(), {"approvedPrivileged": {"any": ALL}})
        for identifier in ("AD-012", "AD-013", "AD-014", "AD-021", "AD-015"):
            self.assertEqual(control(shot, identifier)["outcome"], "pass", identifier)
        self.assertEqual(control(shot, "AD-011")["outcome"], "pass")
        self.assertEqual(policy_findings(shot), [])

    def test_accounts_are_matched_by_name_domain_name_or_sid(self):
        names = ["CORP\\Administrator", f"{fx.DOMAIN_SID}-1103", "STALE.ADMIN", "svc-sql", "BOB.OPS"]
        self.assertEqual(control(judged(snapshot(), {"approvedPrivileged": {"domainAdmins": names}}), "AD-012")["outcome"], "pass")
        other_domain = ["OTHER\\Administrator"] + names[1:]
        self.assertEqual(control(judged(snapshot(), {"approvedPrivileged": {"domainAdmins": other_domain}}), "AD-012")["outcome"], "finding")

    def test_the_number_of_privileged_accounts_and_the_list_for_excess_administrators(self):
        over = judged(snapshot(), {"maxPrivilegedAccounts": 3})
        self.assertEqual(control(over, "AD-011")["outcome"], "finding")
        self.assertIn("5 ta", control(over, "AD-011")["reason"])
        self.assertEqual(len(policy_findings(over, "AD-POLICY-EXCESS-ADMIN")), 1)
        within = judged(snapshot(), {"maxPrivilegedAccounts": 5})
        self.assertEqual(control(within, "AD-011")["outcome"], "pass")
        partial = judged(snapshot(), {"approvedPrivileged": {"domainAdmins": ALL}})
        self.assertEqual(control(partial, "AD-011")["outcome"], "observed")
        self.assertIn("faqat ba’zi guruhlar", control(partial, "AD-011")["reason"])
        both = judged(snapshot(), {"approvedPrivileged": {"any": ALL[:-1]}, "maxPrivilegedAccounts": 9})
        self.assertEqual(control(both, "AD-011")["outcome"], "finding")
        self.assertIn("bob.ops", control(both, "AD-011")["reason"])

    def test_nested_membership_is_judged_with_the_whole_chain_available(self):
        shot = judged(snapshot(), {"approvedPrivileged": {"any": ALL[:-1]}})
        self.assertEqual(control(shot, "AD-015")["outcome"], "finding")
        self.assertIn("bob.ops", control(shot, "AD-015")["reason"])
        self.assertEqual(len(policy_findings(shot, "AD-POLICY-INDIRECT-ADMIN")), 1)

    def test_a_service_account_in_a_privileged_group_needs_approval(self):
        shot = judged(snapshot(), {"approvedPrivileged": {"any": [name for name in ALL if name != "svc-sql"]}})
        self.assertEqual(control(shot, "AD-021")["outcome"], "finding")
        self.assertIn("svc-sql", control(shot, "AD-021")["reason"])
        self.assertEqual(len(policy_findings(shot, "AD-POLICY-SERVICE-ADMIN")), 1)

    def test_inactive_accounts_use_the_stored_cumulative_counts(self):
        shot = judged(snapshot(), {"inactiveUserDays": 90, "inactiveComputerDays": 365, "inactiveAdminDays": 90})
        self.assertEqual(control(shot, "AD-016")["outcome"], "finding")
        self.assertIn("3 ta faol foydalanuvchi", control(shot, "AD-016")["reason"])
        self.assertIn("old.user", control(shot, "AD-016")["reason"])
        self.assertEqual(control(shot, "AD-017")["outcome"], "finding")
        self.assertIn("WS02", control(shot, "AD-017")["reason"])
        self.assertEqual(control(shot, "AD-018")["outcome"], "finding")
        self.assertIn("stale.admin", control(shot, "AD-018")["reason"])
        self.assertEqual(sorted(item["checkId"] for item in policy_findings(shot)), ["AD-POLICY-INACTIVE-ADMINS", "AD-POLICY-INACTIVE-COMPUTERS", "AD-POLICY-INACTIVE-USERS"])
        calm = judged(snapshot(), {"inactiveUserDays": 730, "inactiveComputerDays": 730, "inactiveAdminDays": 365})
        for identifier in ("AD-016", "AD-017", "AD-018"):
            self.assertEqual(control(calm, identifier)["outcome"], "pass", identifier)

    def test_unknown_activity_is_never_a_pass(self):
        shot = snapshot()
        controls = {item["id"]: item for item in shot["devices"][0]["checks"]}
        controls["AD-DIR-USERS"]["evidence"]["details"]["unknown"] = 2
        derived = controls["AD-016"]["evidence"]
        derived["details"]["unknown"] = 2
        rehash(derived)
        after = judged(shot, {"inactiveUserDays": 730})
        self.assertEqual(control(after, "AD-016")["outcome"], "observed")
        self.assertIn("noma’lum", control(after, "AD-016")["reason"])

    def test_ou_delegation_against_the_approved_delegates(self):
        bad = judged(snapshot(), {"approvedDelegates": ["Someone else"]})
        self.assertEqual(control(bad, "AD-023")["outcome"], "finding")
        self.assertIn("Helpdesk", control(bad, "AD-023")["reason"])
        self.assertEqual(len(policy_findings(bad, "AD-POLICY-DELEGATE-UNAPPROVED")), 1)
        self.assertEqual(control(judged(snapshot(), {"approvedDelegates": ["helpdesk"]}), "AD-023")["outcome"], "pass")
        self.assertEqual(control(judged(snapshot(), {"approvedDelegates": [f"{fx.DOMAIN_SID}-2002"]}), "AD-023")["outcome"], "pass")
        self.assertEqual(control(judged(snapshot(), {"approvedDelegates": []}), "AD-023")["outcome"], "finding")

    def test_the_approved_authority_list_covers_accounts_and_delegations(self):
        full = judged(snapshot(), {"approvedPrivileged": {"any": ALL}, "approvedDelegates": ["Helpdesk"]})
        self.assertEqual(control(full, "AD-024")["outcome"], "pass")
        accounts = judged(snapshot(), {"approvedPrivileged": {"any": ALL[:-1]}, "approvedDelegates": ["Helpdesk"]})
        self.assertEqual(control(accounts, "AD-024")["outcome"], "finding")
        self.assertEqual(len(policy_findings(accounts, "AD-POLICY-UNAPPROVED-AUTHORITY")), 1)
        delegates = judged(snapshot(), {"approvedPrivileged": {"any": ALL}, "approvedDelegates": ["Nobody"]})
        self.assertEqual(control(delegates, "AD-024")["outcome"], "finding")
        self.assertIn("OU delegatsiyasi", control(delegates, "AD-024")["reason"])
        half = judged(snapshot(), {"approvedPrivileged": {"any": ALL}})
        self.assertEqual(control(half, "AD-024")["outcome"], "observed")
        self.assertIn("to‘liq emas", control(half, "AD-024")["reason"])
        nothing = judged(snapshot(), {"approvedDelegates": ["Helpdesk"]})
        self.assertEqual(control(nothing, "AD-024")["outcome"], "observed")


class SafetyTests(unittest.TestCase):
    def test_a_tampered_control_is_skipped(self):
        shot = snapshot()
        control(shot, "AD-012")["evidence"]["details"]["members"] = []
        control(shot, "AD-012")["evidence"]["details"]["memberCount"] = 0
        after = judged(shot, {"approvedPrivileged": {"any": []}})
        self.assertEqual(control(after, "AD-012")["outcome"], "observed")
        self.assertEqual(control(after, "AD-013")["outcome"], "finding")

    def test_a_control_that_was_not_observed_is_never_rewritten(self):
        shot = snapshot()
        derived = control(shot, "AD-012")
        derived["outcome"] = derived["status"] = "not_checked"
        after = judged(shot, {"approvedPrivileged": {"domainAdmins": ALL}})
        self.assertEqual(control(after, "AD-012")["outcome"], "not_checked")
        self.assertNotIn("policyCriterion", control(after, "AD-012"))

    def test_a_group_total_that_disagrees_with_its_members_is_not_judged(self):
        shot = snapshot()
        derived = control(shot, "AD-012")
        derived["evidence"]["details"]["memberCount"] = 99
        rehash(derived["evidence"])
        self.assertEqual(control(judged(shot, {"approvedPrivileged": {"domainAdmins": ALL}}), "AD-012")["outcome"], "observed")

    def test_the_live_snapshot_is_not_modified_and_the_result_is_stable(self):
        shot = snapshot()
        before = json.dumps(shot, sort_keys=True)
        first = judged(shot, {"approvedPrivileged": {"any": ALL[:-1]}, "inactiveUserDays": 90})
        self.assertEqual(json.dumps(shot, sort_keys=True), before)
        again = judged(shot, {"approvedPrivileged": {"any": ALL[:-1]}, "inactiveUserDays": 90})
        self.assertEqual([item["checkId"] for item in first["findings"]], [item["checkId"] for item in again["findings"]])
        reapplied = enrich(first, {"policy": first["policy"]})
        self.assertEqual(len(reapplied["findings"]), len(first["findings"]))

    def test_the_same_evidence_can_be_judged_again_under_another_version(self):
        shot = snapshot()
        one = judged(shot, {"minDomainLevel": 10}, version=1)
        two = judged(shot, {"minDomainLevel": 7}, version=2)
        self.assertEqual(control(one, "AD-002")["outcome"], "finding")
        self.assertEqual(control(two, "AD-002")["outcome"], "pass")
        self.assertEqual((control(one, "AD-002")["policyCriterion"]["policyVersion"], control(two, "AD-002")["policyCriterion"]["policyVersion"]), (1, 2))

    def test_imported_and_demo_snapshots_are_never_judged_by_the_ad_policy(self):
        for change in ({"demo": True}, {"source": "import"}, {"source": "fixture"}):
            shot = {**snapshot(), **change}
            applied = deepcopy(shot)
            apply_ad_policy(applied, {"adPolicy": {"minDomainLevel": 10}, "version": 2})
            self.assertEqual(applied, shot, change)

    def test_policy_findings_carry_the_derived_evidence_and_no_secret(self):
        shot = judged(snapshot(), {"approvedPrivileged": {"any": ALL[:-1]}, "minDomainLevel": 10})
        for item in policy_findings(shot):
            self.assertEqual(item["port"], 0)
            self.assertEqual(item["evidence"]["method"], ac.DERIVED_METHOD)
            self.assertEqual(item["policyCriterion"]["policyVersion"], 3)
        stored = json.dumps(shot)
        for secret in list(fx.SECRET_VALUES.values()) + ["TRUST-SECRET"]:
            self.assertNotIn(secret, stored)


if __name__ == "__main__":
    unittest.main()
