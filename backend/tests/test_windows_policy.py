"""Organisation Windows policy (WIN-04 9.1 lists, WIN-11, WIN-12, WIN-13): validation and application on stored evidence."""
from __future__ import annotations

from copy import deepcopy
from datetime import date
import hashlib
import json
import unittest
from unittest.mock import patch

from backend.arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from backend.arkon.imports import parse_import
from backend.arkon.storage import canonical
from backend.arkon.windows_controls import windows_checks
from backend.arkon.windows_policy import apply_windows_policy, validate_windows_policy
from backend.tests import windows_fixtures as fx

TODAY = date(2026, 12, 9)
PROGRAMS = [fx.software_row("Mozilla Firefox", "118.0.1"), fx.software_row("TeamViewer 15", "15.4.2", key="TV"), fx.software_row("7-Zip", "23.01", key="7Z"),
            fx.software_row("Microsoft Edge", None, key="EDGE")]


def snapshot(extended, base=None, name="PC1"):
    checks = fx.device_checks(base, extended)
    derived, findings = windows_checks(fx.IP, checks, None, TODAY)
    device = {"id": "dev-1", "ip": fx.IP, "name": name, "checks": checks + derived, "findings": list(findings)}
    return {"source": "network", "demo": False, "devices": [device], "findings": list(findings)}


def rehash(proof):
    body = {key: value for key, value in proof.items() if key != "sha256"}
    proof["sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def stored_with_rows(shot, raw_id, derived_id, rows):
    """Stored evidence whose raw answer holds ``rows`` but whose hashes are consistent, as an older run could have stored it."""
    checks = {item["id"]: item for item in shot["devices"][0]["checks"]}
    raw, derived = checks[raw_id]["evidence"], checks[derived_id]
    raw["details"]["records"] = rows
    rehash(raw)
    for ref in derived["evidence"]["details"]["sources"]:
        if ref["checkId"] == raw_id:
            ref["sha256"] = raw["sha256"]
    derived["outcome"] = derived["status"] = "observed"
    rehash(derived["evidence"])
    return shot


def judged(shot, rules, version=3):
    policy = validate_policy({**DEFAULT_POLICY, "version": version, "windowsPolicy": rules})
    return enrich(shot, {"policy": policy})


def control(shot, identifier):
    return {item["id"]: item for item in shot["devices"][0]["checks"]}[identifier]


def policy_findings(shot, code):
    return [item for item in shot["findings"] if item["checkId"] == code]


class ValidationTests(unittest.TestCase):
    def test_a_valid_policy_is_accepted_and_the_default_has_none(self):
        validate_windows_policy({})
        validate_windows_policy({"deniedSoftware": ["TeamViewer*", "Java|8"], "allowedSoftware": ["7-Zip"], "specialSoftware": ["TeamViewer*@PC1"], "allowedAdministrators": ["Administrator", "PC1\\alice", "S-1-5-21-1-2-3-500"],
                                 "inactiveAccountDays": 90, "passwordMinLength": 12, "passwordMaxAgeDays": 90, "passwordHistoryMin": 24, "lockoutThresholdMax": 5, "passwordComplexityRequired": True})
        self.assertEqual(DEFAULT_POLICY["windowsPolicy"], {})
        self.assertEqual(validate_policy(deepcopy(DEFAULT_POLICY))["windowsPolicy"], {})

    def test_invalid_policies_are_rejected_with_a_message(self):
        cases = [[], "x", {"unknown": 1}, {"deniedSoftware": "x"}, {"deniedSoftware": [""]}, {"deniedSoftware": ["a*b"]}, {"deniedSoftware": ["A", "a"]}, {"deniedSoftware": [1]},
                 {"deniedSoftware": ["x" * 129]}, {"deniedSoftware": ["A\nB"]}, {"deniedSoftware": ["*"]}, {"specialSoftware": ["NoDevice"]}, {"specialSoftware": ["A@"]}, {"specialSoftware": ["@PC1"]},
                 {"allowedAdministrators": [""]}, {"allowedAdministrators": ["a"] * 201}, {"deniedSoftware": ["a"] * 501},
                 {"inactiveAccountDays": 0}, {"inactiveAccountDays": 3651}, {"inactiveAccountDays": "90"}, {"inactiveAccountDays": True}, {"inactiveAccountDays": 9.5},
                 {"passwordMinLength": 0}, {"passwordMinLength": 129}, {"passwordMaxAgeDays": 1000}, {"passwordHistoryMin": 25}, {"passwordHistoryMin": -1}, {"lockoutThresholdMax": 0},
                 {"passwordComplexityRequired": 1}, {"passwordComplexityRequired": "true"}]
        for value in cases:
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_windows_policy(value)
            with self.subTest(through="validate_policy", value=value), self.assertRaises(ValueError):
                validate_policy({**DEFAULT_POLICY, "windowsPolicy": value})

    def test_a_rejection_names_the_field_by_the_label_the_user_sees(self):
        cases = [{"deniedSoftware": ["A", "a"]}, {"allowedSoftware": ["a*b"]}, {"specialSoftware": ["NoDevice"]}, {"allowedAdministrators": [""]}, {"deniedSoftware": "x"},
                 {"inactiveAccountDays": 0}, {"passwordMinLength": 129}, {"passwordComplexityRequired": 1}]
        for value in cases:
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as caught:
                    validate_windows_policy(value)
                message = str(caught.exception)
                self.assertIn("«", message)
                for name in ("deniedSoftware", "allowedSoftware", "specialSoftware", "allowedAdministrators", "inactiveAccountDays", "passwordMinLength", "passwordComplexityRequired"):
                    self.assertNotIn(name, message)

    def test_an_old_policy_document_without_the_field_still_validates(self):
        old = {key: value for key, value in DEFAULT_POLICY.items() if key != "windowsPolicy"}
        self.assertEqual(validate_policy(old)["windowsPolicy"], {})


class SoftwareListTests(unittest.TestCase):
    def shot(self):
        return snapshot([fx.software(*PROGRAMS)])

    def test_without_a_policy_the_programs_are_only_observed(self):
        for rules in ({}, {"inactiveAccountDays": 30}):
            result = judged(self.shot(), rules)
            self.assertEqual(control(result, "WIN-04")["outcome"], "observed")
            self.assertNotIn("policyCriterion", control(result, "WIN-04"))
            self.assertEqual(policy_findings(result, "WIN-POLICY-SOFTWARE-DENIED"), [])

    def test_a_denied_program_is_a_finding_and_the_live_snapshot_is_not_changed(self):
        shot = self.shot()
        before = json.dumps(shot, sort_keys=True)
        result = judged(shot, {"deniedSoftware": ["TeamViewer*"]})
        item = control(result, "WIN-04")
        self.assertEqual(item["outcome"], "finding")
        self.assertIn("TeamViewer 15 15.4.2", item["reason"])
        self.assertEqual(item["policyCriterion"]["policyVersion"], 3)
        found = policy_findings(result, "WIN-POLICY-SOFTWARE-DENIED")
        self.assertEqual((len(found), found[0]["deviceId"], found[0]["severity"]), (1, "dev-1", "O‘rta"))
        self.assertEqual(found[0]["evidence"]["sha256"], item["evidence"]["sha256"])
        self.assertEqual(json.dumps(shot, sort_keys=True), before)
        self.assertEqual(len(judged(shot, {"deniedSoftware": ["TeamViewer*"]})["findings"]), 1)

    def test_names_match_whole_or_by_prefix_and_versions_by_dotted_prefix(self):
        cases = [(["Mozilla Firefox"], "finding"), (["mozilla firefox"], "finding"), (["Mozilla"], "observed"), (["Mozilla*"], "finding"),
                 (["Mozilla Firefox|118"], "finding"), (["Mozilla Firefox|118.0"], "finding"), (["Mozilla Firefox|11"], "observed"), (["Mozilla Firefox|119"], "observed"),
                 (["Microsoft Edge|100"], "observed"), (["Microsoft Edge"], "finding")]
        for rules, outcome in cases:
            with self.subTest(rules=rules):
                self.assertEqual(control(judged(self.shot(), {"deniedSoftware": rules}), "WIN-04")["outcome"], outcome)

    def test_an_allow_list_passes_only_when_every_program_is_covered(self):
        everything = ["Mozilla Firefox", "TeamViewer*", "7-Zip", "Microsoft Edge"]
        result = judged(self.shot(), {"allowedSoftware": everything})
        self.assertEqual(control(result, "WIN-04")["outcome"], "pass")
        self.assertIn("portativ", control(result, "WIN-04")["reason"])
        partial = judged(self.shot(), {"allowedSoftware": everything[:2]})
        self.assertEqual(control(partial, "WIN-04")["outcome"], "finding")
        found = policy_findings(partial, "WIN-POLICY-SOFTWARE-UNLISTED")
        self.assertEqual((len(found), found[0]["severity"]), (1, "Past"))
        self.assertIn("7-Zip", control(partial, "WIN-04")["reason"])
        both = judged(self.shot(), {"allowedSoftware": everything[:2], "deniedSoftware": ["TeamViewer*"]})
        self.assertEqual([item["checkId"] for item in both["findings"] if item["checkId"].startswith("WIN-POLICY-SOFTWARE")], ["WIN-POLICY-SOFTWARE-DENIED"])

    def test_a_deny_list_with_no_match_is_not_a_pass(self):
        result = judged(self.shot(), {"deniedSoftware": ["Nothing Installed"]})
        self.assertEqual(control(result, "WIN-04")["outcome"], "observed")
        self.assertIn("isboti emas", control(result, "WIN-04")["reason"])

    def test_an_unknown_version_is_never_cleared_by_a_version_qualified_denied_rule(self):
        # TeamViewer has no DisplayVersion: "TeamViewer|15" can neither match nor clear it, so the control must not pass.
        for version in (None, ""):
            for rules in ({"allowedSoftware": ["TeamViewer*", "7-Zip"], "deniedSoftware": ["TeamViewer|15"]}, {"deniedSoftware": ["TeamViewer|15"]},
                          {"allowedSoftware": ["TeamViewer*", "7-Zip"], "deniedSoftware": ["TeamViewer|15", "Nothing Installed"]}):
                with self.subTest(version=version, rules=rules):
                    shot = snapshot([fx.software(fx.software_row("TeamViewer", version, key="TV"), fx.software_row("7-Zip", "23.01", key="7Z"))])
                    result = judged(shot, rules)
                    item = control(result, "WIN-04")
                    self.assertEqual(item["outcome"], "observed")
                    self.assertIn("versiyasi noma’lum", item["reason"])
                    self.assertIn("TeamViewer", item["reason"])
                    self.assertIn("O‘tdi deb belgilanmadi", item["reason"])
                    self.assertEqual(policy_findings(result, "WIN-POLICY-SOFTWARE-DENIED") + policy_findings(result, "WIN-POLICY-SOFTWARE-UNLISTED"), [])

    def test_a_known_version_is_still_judged_under_a_version_qualified_rule(self):
        rules = {"allowedSoftware": ["TeamViewer*", "7-Zip"], "deniedSoftware": ["TeamViewer|15"]}
        for version, outcome in (("14.7.1", "pass"), ("150.1", "pass"), ("15", "finding"), ("15.4.2", "finding")):
            with self.subTest(version=version):
                shot = snapshot([fx.software(fx.software_row("TeamViewer", version, key="TV"), fx.software_row("7-Zip", "23.01", key="7Z"))])
                self.assertEqual(control(judged(shot, rules), "WIN-04")["outcome"], outcome)

    def test_an_undecided_program_does_not_hide_a_real_finding(self):
        shot = snapshot([fx.software(fx.software_row("TeamViewer", None, key="TV"), fx.software_row("AnyDesk", "7.0", key="AD"), fx.software_row("7-Zip", "23.01", key="7Z"))])
        result = judged(shot, {"allowedSoftware": ["TeamViewer*", "7-Zip"], "deniedSoftware": ["TeamViewer|15"]})
        item = control(result, "WIN-04")
        self.assertEqual(item["outcome"], "finding")
        self.assertIn("AnyDesk", item["reason"])
        self.assertIn("versiyasi noma’lum", item["reason"])
        self.assertEqual(len(policy_findings(result, "WIN-POLICY-SOFTWARE-UNLISTED")), 1)
        hit = snapshot([fx.software(fx.software_row("TeamViewer", None, key="TV"), fx.software_row("AnyDesk", "7.0", key="AD"))])
        result = judged(hit, {"deniedSoftware": ["TeamViewer|15", "AnyDesk"]})
        self.assertEqual(control(result, "WIN-04")["outcome"], "finding")
        self.assertIn("versiyasi noma’lum", control(result, "WIN-04")["reason"])

    def test_an_unknown_version_is_not_listed_as_unallowed_when_the_allow_rule_needs_a_version(self):
        shot = snapshot([fx.software(fx.software_row("7-Zip", None, key="7Z"), fx.software_row("Firefox", "118.0", key="FF"))])
        result = judged(shot, {"allowedSoftware": ["7-Zip|23", "Firefox"]})
        self.assertEqual(control(result, "WIN-04")["outcome"], "observed")
        self.assertEqual(policy_findings(result, "WIN-POLICY-SOFTWARE-UNLISTED"), [])
        known = snapshot([fx.software(fx.software_row("7-Zip", "22.01", key="7Z"), fx.software_row("Firefox", "118.0", key="FF"))])
        self.assertEqual(control(judged(known, {"allowedSoftware": ["7-Zip|23", "Firefox"]}), "WIN-04")["outcome"], "finding")

    def test_a_version_qualified_special_rule_cannot_exempt_an_unknown_version(self):
        shot = snapshot([fx.software(fx.software_row("TeamViewer", None, key="TV"))])
        result = judged(shot, {"deniedSoftware": ["TeamViewer*"], "specialSoftware": ["TeamViewer|15@PC1"]})
        self.assertEqual(control(result, "WIN-04")["outcome"], "observed")
        self.assertEqual(policy_findings(result, "WIN-POLICY-SOFTWARE-DENIED"), [])
        known = snapshot([fx.software(fx.software_row("TeamViewer", "15.4.2", key="TV"))])
        self.assertEqual(control(judged(known, {"deniedSoftware": ["TeamViewer*"], "specialSoftware": ["TeamViewer|15@PC1"]}), "WIN-04")["outcome"], "observed")
        self.assertEqual(control(judged(known, {"deniedSoftware": ["TeamViewer*"], "specialSoftware": ["TeamViewer|14@PC1"]}), "WIN-04")["outcome"], "finding")

    def test_special_allow_exempts_one_named_device_only(self):
        rules = {"deniedSoftware": ["TeamViewer*"], "specialSoftware": ["TeamViewer*@pc1"]}
        exempt = judged(self.shot(), rules)
        self.assertEqual(control(exempt, "WIN-04")["outcome"], "observed")
        self.assertIn("Maxsus ruxsat", control(exempt, "WIN-04")["reason"])
        self.assertEqual(policy_findings(exempt, "WIN-POLICY-SOFTWARE-DENIED"), [])
        by_ip = judged(self.shot(), {**rules, "specialSoftware": [f"TeamViewer*@{fx.IP}"]})
        self.assertEqual(control(by_ip, "WIN-04")["outcome"], "observed")
        self.assertEqual(control(judged(self.shot(), {**rules, "specialSoftware": ["TeamViewer*@PC7"]}), "WIN-04")["outcome"], "finding")
        allow = judged(self.shot(), {"allowedSoftware": ["Mozilla Firefox", "7-Zip", "Microsoft Edge"], "specialSoftware": ["TeamViewer*@PC1"]})
        self.assertEqual(control(allow, "WIN-04")["outcome"], "pass")

    def test_incomplete_or_tampered_inventory_is_never_judged(self):
        rules = {"deniedSoftware": ["TeamViewer*"], "allowedSoftware": ["7-Zip"]}
        truncated = judged(snapshot([fx.software(*PROGRAMS, truncated=True)]), rules)
        self.assertEqual(control(truncated, "WIN-04")["outcome"], "not_checked")
        self.assertEqual(truncated["findings"], [])
        shot = self.shot()
        for item in shot["devices"][0]["checks"]:
            if item["id"] == "WIN-SOFTWARE":
                item["evidence"]["details"]["records"] = [fx.software_row("TeamViewer 15", "15.4.2")]  # content changed, hash not
        result = judged(shot, rules)
        self.assertEqual(control(result, "WIN-04")["outcome"], "observed")
        self.assertEqual(result["findings"], [])
        removed = self.shot()
        removed["devices"][0]["checks"] = [item for item in removed["devices"][0]["checks"] if item["id"] != "WIN-SOFTWARE"]
        self.assertEqual(control(judged(removed, rules), "WIN-04")["outcome"], "observed")

    def test_an_empty_inventory_is_never_a_pass_under_any_list(self):
        rules = {"allowedSoftware": ["Foo"], "deniedSoftware": ["Bar"]}
        for record in (fx.observed("software", [], truncated=False, readErrors=0, hivesRead=0), fx.observed("software", [], truncated=False, readErrors=0, hivesRead=2),
                       fx.software(fx.software_row("Old Tool", hive="32"))):
            with self.subTest(record=record):
                result = judged(snapshot([record]), rules)
                self.assertEqual(control(result, "WIN-04")["outcome"], "not_checked")
                self.assertNotIn("policyCriterion", control(result, "WIN-04"))
                self.assertEqual(result["findings"], [])
                self.assertEqual(control(judged(snapshot([record]), {}), "WIN-04")["outcome"], "not_checked")

    def test_a_stored_observed_control_over_zero_rows_is_not_judged_either(self):
        # Evidence stored by an older run (or altered after the fact) can say "observed" for an empty list; the policy still refuses to pass it.
        shot = stored_with_rows(snapshot([fx.software(fx.software_row("Foo"))]), "WIN-SOFTWARE", "WIN-04", [])
        self.assertEqual(control(shot, "WIN-04")["outcome"], "observed")
        result = judged(shot, {"allowedSoftware": ["Foo"]})
        self.assertEqual(control(result, "WIN-04")["outcome"], "observed")
        self.assertNotIn("policyCriterion", control(result, "WIN-04"))
        self.assertEqual(result["findings"], [])
        rows = [fx.software_row("Foo")]
        result = judged(stored_with_rows(snapshot([fx.software(fx.software_row("Foo"))]), "WIN-SOFTWARE", "WIN-04", rows), {"allowedSoftware": ["Foo"]})
        self.assertEqual(control(result, "WIN-04")["outcome"], "pass")

    def test_a_damaged_stored_policy_is_skipped_not_trusted(self):
        for rules in ({"deniedSoftware": "TeamViewer*"}, {"deniedSoftware": ["a*b"]}, {"unknown": 1}, [], "x"):
            shot = self.shot()
            apply_windows_policy(shot, {"windowsPolicy": rules, "version": 2})
            self.assertEqual(control(shot, "WIN-04")["outcome"], "observed")
        for source in ("import", "demo"):
            shot = self.shot()
            shot["source" if source == "import" else "demo"] = "import" if source == "import" else True
            apply_windows_policy(shot, {"windowsPolicy": {"deniedSoftware": ["TeamViewer*"]}, "version": 2})
            self.assertEqual(control(shot, "WIN-04")["outcome"], "observed")

    def test_no_secret_or_credential_text_reaches_the_policy_result(self):
        result = judged(self.shot(), {"deniedSoftware": ["TeamViewer*"], "allowedSoftware": ["7-Zip"]})
        text = json.dumps(result).lower()
        for word in ("secret", "token", "recoverykey", "hash\"", "lapspassword", "credential"):
            self.assertNotIn(word, text)


class AdministratorTests(unittest.TestCase):
    def shot(self, *rows):
        return snapshot([fx.admins(*(rows or (fx.member("Administrator", "S-1-5-21-1-2-3-500"), fx.member("alice", "S-1-5-21-1-2-3-1001"),
                                             fx.member("Domain Admins", "S-1-5-21-9-9-9-512", domain="CORP", kind="Win32_Group"))))])

    def test_without_a_list_members_are_never_approved(self):
        self.assertEqual(control(judged(self.shot(), {"inactiveAccountDays": 30}), "WIN-11")["outcome"], "observed")

    def test_members_outside_the_list_are_a_finding_and_a_full_list_passes(self):
        result = judged(self.shot(), {"allowedAdministrators": ["Administrator", "PC1\\alice"]})
        self.assertEqual(control(result, "WIN-11")["outcome"], "finding")
        self.assertIn("CORP\\Domain Admins", control(result, "WIN-11")["reason"])
        self.assertEqual(len(policy_findings(result, "WIN-POLICY-ADMINISTRATORS")), 1)
        full = judged(self.shot(), {"allowedAdministrators": ["administrator", "alice", "CORP\\DOMAIN ADMINS"]})
        self.assertEqual(control(full, "WIN-11")["outcome"], "pass")
        by_sid = judged(self.shot(), {"allowedAdministrators": ["S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-1001", "S-1-5-21-9-9-9-512"]})
        self.assertEqual(control(by_sid, "WIN-11")["outcome"], "pass")

    def test_a_list_cannot_approve_a_broad_member(self):
        shot = self.shot(fx.member("Everyone", "S-1-1-0", domain=""))
        result = judged(shot, {"allowedAdministrators": ["Everyone"]})
        self.assertEqual(control(result, "WIN-11")["outcome"], "finding")
        self.assertEqual(policy_findings(result, "WIN-POLICY-ADMINISTRATORS"), [])
        self.assertEqual(len(policy_findings(result, "WIN-11")), 1)

    def test_an_unreadable_group_is_not_judged(self):
        shot = snapshot([fx.admins(fx.member("alice", "S-1-5-21-1-2-3-1001"), groups=2)])
        result = judged(shot, {"allowedAdministrators": ["alice"]})
        self.assertEqual(control(result, "WIN-11")["outcome"], "not_checked")

    def test_a_group_with_no_member_is_never_a_pass_under_a_list(self):
        shot = snapshot([fx.admins(groups=1)])
        for rules in ({"allowedAdministrators": ["alice"]}, {}):
            with self.subTest(rules=rules):
                result = judged(shot, rules)
                self.assertEqual(control(result, "WIN-11")["outcome"], "not_checked")
                self.assertNotIn("policyCriterion", control(result, "WIN-11"))
                self.assertEqual(result["findings"], [])

    def test_a_stored_observed_control_over_zero_members_is_not_judged_either(self):
        shot = stored_with_rows(snapshot([fx.admins(fx.member("alice", "S-1-5-21-1-2-3-1001"))]), "WIN-LOCALADMINS", "WIN-11", [])
        self.assertEqual(control(shot, "WIN-11")["outcome"], "observed")
        result = judged(shot, {"allowedAdministrators": ["alice"]})
        self.assertEqual(control(result, "WIN-11")["outcome"], "observed")
        self.assertNotIn("policyCriterion", control(result, "WIN-11"))
        self.assertEqual(result["findings"], [])
        rows = [fx.member("alice", "S-1-5-21-1-2-3-1001")]
        result = judged(stored_with_rows(snapshot([fx.admins(*rows)]), "WIN-LOCALADMINS", "WIN-11", rows), {"allowedAdministrators": ["alice"]})
        self.assertEqual(control(result, "WIN-11")["outcome"], "pass")


class InactiveAccountTests(unittest.TestCase):
    def shot(self, *profiles):
        return snapshot([fx.observed("loginProfiles", list(profiles))])

    def test_a_stale_enabled_account_is_a_finding_and_a_disabled_one_is_not(self):
        shot = self.shot(fx.profile("PC1\\alice", 200), fx.profile("PC1\\Administrator", 3), fx.profile("PC1\\Guest", 900))
        result = judged(shot, {"inactiveAccountDays": 90})
        self.assertEqual(control(result, "WIN-12")["outcome"], "finding")
        self.assertIn("alice", control(result, "WIN-12")["reason"])
        self.assertNotIn("Guest (", control(result, "WIN-12")["reason"])
        self.assertEqual(len(policy_findings(result, "WIN-POLICY-INACTIVE-ACCOUNTS")), 1)

    def test_every_enabled_account_recently_used_passes_and_unknown_logon_never_does(self):
        recent = judged(self.shot(fx.profile("PC1\\alice", 5), fx.profile("PC1\\Administrator", 3)), {"inactiveAccountDays": 90})
        self.assertEqual(control(recent, "WIN-12")["outcome"], "pass")
        unknown = judged(self.shot(fx.profile("PC1\\alice", 5)), {"inactiveAccountDays": 90})
        self.assertEqual(control(unknown, "WIN-12")["outcome"], "observed")
        self.assertIn("Administrator", control(unknown, "WIN-12")["reason"])
        self.assertEqual(unknown["findings"], [])

    def test_when_every_local_account_is_disabled_the_text_says_so_without_a_zero_count(self):
        disabled = [{**row, "Disabled": True} for row in fx.ACCOUNT_ROWS]
        shot = snapshot([fx.observed("loginProfiles", [fx.profile("PC1\\alice", 5)])], base=fx.base_records(accounts=disabled))
        result = judged(shot, {"inactiveAccountDays": 90})
        self.assertEqual(control(result, "WIN-12")["outcome"], "pass")
        self.assertNotIn("Barcha 0", control(result, "WIN-12")["reason"])
        self.assertIn("Faol lokal hisob yo‘q", control(result, "WIN-12")["reason"])

    def test_a_stale_account_is_reported_even_when_other_logons_are_unknown(self):
        result = judged(self.shot(fx.profile("PC1\\alice", 200)), {"inactiveAccountDays": 90})
        self.assertEqual(control(result, "WIN-12")["outcome"], "finding")
        self.assertIn("noma’lum", control(result, "WIN-12")["reason"])

    def test_without_last_logon_evidence_no_policy_is_applied(self):
        shot = snapshot([])
        self.assertEqual(control(judged(shot, {"inactiveAccountDays": 90}), "WIN-12")["outcome"], "observed")
        self.assertNotIn("policyCriterion", control(judged(shot, {"inactiveAccountDays": 90}), "WIN-12"))


def import_file(settings):
    data = canonical({"format": "arkon-platform-evidence-v1", "devices": [{"ip": "192.0.2.2", "windows": settings}]})
    with (patch("socket.getaddrinfo", side_effect=AssertionError("resolution")), patch("socket.create_connection", side_effect=AssertionError("connect"))):
        return parse_import("platform.json", data, "192.0.2.0/24")


def password_check(shot):
    return {item["id"]: item for item in shot["devices"][0]["checks"]}["WIN-13"]


PASSWORD = {"minimumPasswordLength": 12, "maximumPasswordAge": 60, "minimumPasswordAge": 1, "passwordHistorySize": 24, "lockoutBadCount": 5, "passwordComplexity": 1, "clearTextPassword": 0}


class PasswordPolicyImportTests(unittest.TestCase):
    def test_the_secedit_values_are_stored_as_facts_and_never_judged_without_a_policy(self):
        shot = enrich(import_file({"passwordPolicy": PASSWORD}), {})
        item = password_check(shot)
        self.assertEqual((item["outcome"], item["assessment"]), ("observed", "observed"))
        values = item["evidence"]["details"]["passwordPolicy"]
        self.assertEqual((values["minimumPasswordLength"], values["passwordComplexity"], values["clearTextPassword"]), (12, True, False))
        self.assertEqual(item["evidence"]["source"], "import")
        self.assertEqual(shot["coverage"]["checked"], 0)
        self.assertEqual(shot["findings"], [])
        self.assertEqual(password_check(judged_import({"passwordPolicy": PASSWORD}, {}))["assessment"], "observed")

    def test_the_organisation_minimums_decide_pass_or_finding(self):
        good = {"passwordMinLength": 12, "passwordMaxAgeDays": 90, "passwordHistoryMin": 24, "lockoutThresholdMax": 10, "passwordComplexityRequired": True}
        item = password_check(judged_import({"passwordPolicy": PASSWORD}, good))
        self.assertEqual(item["assessment"], "pass")
        self.assertEqual(item["policyCriterion"]["policyVersion"], 3)
        for change, field in (({"minimumPasswordLength": 8}, "uzunligi"), ({"maximumPasswordAge": 0}, "amal qilish"), ({"maximumPasswordAge": -1}, "amal qilish"),
                              ({"maximumPasswordAge": 120}, "amal qilish"), ({"passwordHistorySize": 5}, "tarixi"), ({"lockoutBadCount": 0}, "bloklash"),
                              ({"lockoutBadCount": 50}, "bloklash"), ({"passwordComplexity": 0}, "murakkabligi")):
            with self.subTest(change=change):
                item = password_check(judged_import({"passwordPolicy": {**PASSWORD, **change}}, good))
                self.assertEqual(item["assessment"], "finding")
                self.assertIn(field, item["reason"])

    def test_a_missing_value_is_never_a_pass(self):
        without_length = {key: value for key, value in PASSWORD.items() if key != "minimumPasswordLength"}
        item = password_check(judged_import({"passwordPolicy": without_length}, {"passwordMinLength": 12}))
        self.assertEqual(item["assessment"], "not_checked")
        self.assertIn("eng qisqa parol uzunligi", item["reason"])
        mixed = password_check(judged_import({"passwordPolicy": {**without_length, "lockoutBadCount": 50}}, {"passwordMinLength": 12, "lockoutThresholdMax": 10}))
        self.assertEqual(mixed["assessment"], "finding")

    def test_malformed_values_are_not_coerced_into_a_policy(self):
        for value in ("12", 12.0, True, -5, 10_000, None, [12]):
            with self.subTest(value=value):
                shot = import_file({"passwordPolicy": {"minimumPasswordLength": value, "passwordHistorySize": 24}})
                values = password_check(shot)["evidence"]["details"]["passwordPolicy"]
                self.assertIsNone(values["minimumPasswordLength"])
        for section in ({}, [], "x", {"minimumPasswordLength": "x"}):
            with self.subTest(section=section):
                self.assertEqual(password_check(import_file({"passwordPolicy": section}))["outcome"], "not_checked")
        self.assertNotIn("WIN-13", {item["id"] for item in import_file({"enableLua": 1})["devices"][0]["checks"]})

    def test_a_live_snapshot_is_not_touched_by_the_import_rule(self):
        shot = snapshot([fx.rdp()])
        result = judged(shot, {"passwordMinLength": 12})
        self.assertEqual(control(result, "WIN-13")["outcome"], "not_checked")
        self.assertNotIn("policyCriterion", control(result, "WIN-13"))

    def test_a_forged_import_check_without_import_evidence_is_ignored(self):
        shot = import_file({"passwordPolicy": PASSWORD})
        item = password_check(shot)
        item["evidence"]["source"] = "network"
        policy = {"windowsPolicy": {"passwordMinLength": 20}, "version": 2}
        apply_windows_policy(shot, policy)
        self.assertEqual(item["assessment"], "observed")


def judged_import(settings, rules, version=3):
    policy = validate_policy({**DEFAULT_POLICY, "version": version, "windowsPolicy": rules})
    return enrich(import_file(settings), {"policy": policy})


if __name__ == "__main__":
    unittest.main()
