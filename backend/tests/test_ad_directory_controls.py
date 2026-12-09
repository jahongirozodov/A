"""AD-035, AD-039, AD-040, AD-042, AD-043: Kerberos, AD CS, LAPS and Group Policy judged from the stored directory sections."""
from __future__ import annotations

import copy
import json
import unittest

from backend.arkon import ad_controls as ac
from backend.arkon.network import check, evidence
from backend.tests import ad_fixtures as fx
from backend.tests import test_ad_controls as base


def edit(checks, identifier, mutate):
    checks = copy.deepcopy(checks)
    mutate(base.get(checks, identifier)["evidence"]["details"])
    return checks


def finding_ids(findings):
    return [item["checkId"] for item in findings]


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = base.collect()

    def run_with(self, checks=None, *extra):
        return base.run((checks if checks is not None else self.lab) + list(extra), base.Knowledge())


class KerberosTests(Fixture):
    def clean(self):
        def zero(details):
            for name in ("desOnly", "noPreauth"):
                details["flags"][name] = {"count": 0, "service": 0, "samples": []}
        return edit(edit(self.lab, "AD-DIR-USERS", zero), "AD-DIR-COMPUTERS", zero)

    def test_the_lab_is_a_finding_whose_cause_is_recorded_once_under_ad_020(self):
        results, findings = self.run_with()
        self.assertEqual(results["AD-035"]["outcome"], "finding")
        self.assertIn("AD-020 da qayd etilgan", results["AD-035"]["reason"])
        self.assertIn("AD-020", finding_ids(findings))
        self.assertNotIn("AD-035", finding_ids(findings))
        details = results["AD-035"]["evidence"]["details"]
        self.assertEqual((details["krbtgtAgeDays"], details["krbtgtDisabled"], details["noPreauth"]["users"]), (400, True, 1))
        self.assertIn("Hech qanday Kerberos bileti so‘ralmadi", results["AD-035"]["reason"])

    def test_a_clean_forest_is_observed_never_a_pass(self):
        results, findings = self.run_with(self.clean())
        self.assertEqual(results["AD-035"]["outcome"], "observed")
        self.assertIn("o‘tdi deb belgilanmadi", results["AD-035"]["reason"])
        self.assertNotIn("AD-035", finding_ids(findings))
        self.assertEqual(results["AD-035"]["evidence"]["details"]["krbtgtAgeDays"], 400)

    def test_des_and_rc4_only_controllers_and_des_services_are_findings_of_their_own(self):
        def des_dc(details):
            details["controllers"][0].update(etypes=3, **{"class": "des"})

        def rc4_dc(details):
            details["controllers"][1].update(etypes=4, **{"class": "rc4_only"})

        def des_service(details):
            details["services"]["classes"]["des"] = 1
            details["services"]["samples"]["des"] = [{"sam": "svc-old", "sid": "S-1-5-21-111-222-333-1999", "etypes": 3}]
        for label, mutate, text in (("des dc", des_dc, "DES ruxsat etilgan (DC01$)"), ("rc4 dc", rc4_dc, "faqat RC4"), ("des service", des_service, "svc-old")):
            results, findings = self.run_with(edit(self.clean(), "AD-DIR-KERBEROS", mutate))
            self.assertEqual(results["AD-035"]["outcome"], "finding", label)
            self.assertIn(text, results["AD-035"]["reason"], label)
            self.assertEqual(finding_ids(findings).count("AD-035"), 1, label)

    def test_use_des_key_only_and_no_preauth_flags_are_listed_not_requested(self):
        def flagged(details):
            details["flags"]["desOnly"] = {"count": 2, "service": 0, "samples": [{"sam": "legacy1"}, {"sam": "legacy2"}]}
        checks = edit(self.clean(), "AD-DIR-USERS", flagged)
        results, _ = self.run_with(checks)
        self.assertEqual(results["AD-035"]["outcome"], "finding")
        self.assertEqual(results["AD-035"]["evidence"]["details"]["desOnlyFlag"]["users"], 2)
        self.assertIn("USE_DES_KEY_ONLY", results["AD-035"]["reason"])

    def test_unread_or_incomplete_data_is_never_clean(self):
        incomplete = base.alter(self.clean(), "AD-DIR-KERBEROS", complete=False, outcome="permission_denied")
        results, _ = self.run_with(incomplete)
        self.assertEqual(results["AD-035"]["outcome"], "permission_denied")
        results, _ = self.run_with(base.drop(self.clean(), "AD-DIR-KERBEROS"))
        self.assertEqual(results["AD-035"]["outcome"], "not_checked")
        results, _ = self.run_with(edit(self.clean(), "AD-DIR-KERBEROS", lambda details: details.update(krbtgt=None)))
        self.assertEqual(results["AD-035"]["outcome"], "observed")
        self.assertIn("krbtgt hisobi o‘qilmadi", results["AD-035"]["reason"])
        results, _ = self.run_with(edit(self.clean(), "AD-DIR-KERBEROS", lambda details: details["services"].update(unknown=2)))
        self.assertEqual(results["AD-035"]["outcome"], "observed")

    def test_a_weak_value_is_reported_even_when_the_section_is_incomplete(self):
        def des_dc(details):
            details["controllers"][0].update(etypes=3, **{"class": "des"})
            details["complete"] = False
        results, findings = self.run_with(edit(self.clean(), "AD-DIR-KERBEROS", des_dc))
        self.assertEqual(results["AD-035"]["outcome"], "finding")
        self.assertIn("to‘liq o‘qilmadi", results["AD-035"]["reason"])

    def test_malformed_rows_are_dropped_not_trusted(self):
        results, _ = self.run_with(edit(self.clean(), "AD-DIR-KERBEROS", lambda details: details.update(controllers=["x", 5, None], services="bad", krbtgt="bad")))
        self.assertNotEqual(results["AD-035"]["outcome"], "pass")
        self.assertIn(results["AD-035"]["outcome"], {"observed", "not_checked"})


class AdcsTests(Fixture):
    def test_the_lab_candidates_are_tentative_and_say_nothing_was_requested(self):
        results, findings = self.run_with()
        item = results["AD-039"]
        self.assertEqual(item["outcome"], "tentative")
        details = item["evidence"]["details"]
        self.assertEqual({row["name"]: row["patterns"] for row in details["candidates"]}, {"OpenWrite": ["esc4"], "WebServer-ESC1": ["esc1"]})
        self.assertIs(details["certificateRequested"], False)
        self.assertIn("sertifikat so‘ralmadi", item["reason"])
        records = [record for record in findings if record["checkId"] == "AD-039"]
        self.assertEqual((len(records), records[0]["confidence"]), (1, "tentative"))

    def test_templates_that_need_approval_or_are_unpublished_or_narrow_are_not_candidates(self):
        names = {row["name"] for row in self.run_with()[0]["AD-039"]["evidence"]["details"]["candidates"]}
        self.assertFalse(names & {"ManagerApproval", "AnyPurpose", "User", "Machine"})

    def test_each_pattern_needs_its_own_conditions(self):
        def template(name):
            def pick(details):
                return next(row for row in details["templates"] if row["name"] == name)
            return pick

        def run_edit(mutate):
            def apply(details):
                mutate(details)
            results, _ = self.run_with(edit(self.lab, "AD-DIR-ADCS", apply))
            return {row["name"]: row["patterns"] for row in results["AD-039"]["evidence"]["details"]["candidates"]}

        def esc2(details):
            row = template("AnyPurpose")(details)
            row["published"] = True
        self.assertEqual(run_edit(esc2)["AnyPurpose"], ["esc2"])

        def esc3(details):
            row = template("Machine")(details)
            row["agentEku"] = True
        self.assertEqual(run_edit(esc3)["Machine"], ["esc3"])

        def approval(details):
            row = template("WebServer-ESC1")(details)
            row["managerApproval"] = True
        self.assertNotIn("WebServer-ESC1", run_edit(approval))

        def ra(details):
            template("WebServer-ESC1")(details)["raSignatures"] = 1
        self.assertNotIn("WebServer-ESC1", run_edit(ra))

        def narrow(details):
            template("WebServer-ESC1")(details)["acl"]["broadEnroll"] = []
        self.assertNotIn("WebServer-ESC1", run_edit(narrow))

        def write_only(details):
            row = template("User")(details)
            row["acl"]["broadWrite"] = ["S-1-5-11"]
        self.assertEqual(run_edit(write_only)["User"], ["esc4"])

    def test_without_a_ca_the_control_is_not_applicable(self):
        results, findings = self.run_with(base.collect(adcs=False))
        self.assertEqual(results["AD-039"]["outcome"], "not_applicable")
        self.assertNotIn("AD-039", finding_ids(findings))

    def test_a_clean_directory_is_observed_never_a_pass(self):
        def clean(details):
            for row in details["templates"]:
                row["acl"]["broadWrite"] = []
                row["acl"]["broadEnroll"] = []
        results, findings = self.run_with(edit(self.lab, "AD-DIR-ADCS", clean))
        self.assertEqual(results["AD-039"]["outcome"], "observed")
        self.assertIn("o‘tdi deb belgilanmadi", results["AD-039"]["reason"])
        self.assertNotIn("AD-039", finding_ids(findings))

    def test_unreadable_or_damaged_acls_never_become_a_clean_answer(self):
        def unreadable(details):
            for row in details["templates"]:
                row["acl"] = None
        results, _ = self.run_with(edit(self.lab, "AD-DIR-ADCS", unreadable))
        self.assertEqual(results["AD-039"]["outcome"], "observed")
        self.assertIn("baholanmadi", results["AD-039"]["reason"])
        self.assertEqual(results["AD-039"]["evidence"]["details"]["undecided"], 6)
        incomplete = base.alter(self.lab, "AD-DIR-ADCS", outcome="permission_denied", complete=False)
        self.assertEqual(self.run_with(edit(incomplete, "AD-DIR-ADCS", unreadable))[0]["AD-039"]["outcome"], "permission_denied")
        damaged = edit(self.lab, "AD-DIR-ADCS", lambda details: details.update(templates=["x", None, 5]))
        self.assertEqual(self.run_with(damaged)[0]["AD-039"]["outcome"], "observed")

    def test_a_template_with_an_unread_flag_is_not_judged(self):
        def flag(details):
            next(row for row in details["templates"] if row["name"] == "WebServer-ESC1")["unknown"] = ["nameFlag"]
        results, _ = self.run_with(edit(self.lab, "AD-DIR-ADCS", flag))
        self.assertNotIn("WebServer-ESC1", {row["name"] for row in results["AD-039"]["evidence"]["details"]["candidates"]})

    def test_candidates_are_reported_even_when_other_templates_are_undecided(self):
        def mixed(details):
            next(row for row in details["templates"] if row["name"] == "User")["acl"] = None
            details["complete"] = False
        results, _ = self.run_with(edit(self.lab, "AD-DIR-ADCS", mixed))
        self.assertEqual(results["AD-039"]["outcome"], "tentative")
        self.assertIn("nomzodlar ko‘proq bo‘lishi mumkin", results["AD-039"]["reason"])

    def test_missing_denied_and_empty_sections(self):
        self.assertEqual(self.run_with(base.drop(self.lab, "AD-DIR-ADCS"))[0]["AD-039"]["outcome"], "not_checked")
        self.assertEqual(self.run_with(base.alter(self.lab, "AD-DIR-ADCS", outcome="permission_denied", complete=False, cas=[], templates=[]))[0]["AD-039"]["outcome"], "permission_denied")
        self.assertEqual(self.run_with(base.alter(self.lab, "AD-DIR-ADCS", complete=False, templates=[]))[0]["AD-039"]["outcome"], "not_checked")


class LapsTests(Fixture):
    def test_the_lab_coverage_is_counted_from_expiry_timestamps_only(self):
        results, findings = self.run_with()
        item = results["AD-040"]
        details = item["evidence"]["details"]
        self.assertEqual(item["outcome"], "observed")
        self.assertEqual((details["eligible"], details["covered"], details["uncovered"], details["overdue"], details["coveragePercent"]), (5, 3, 2, 1, 60.0))
        self.assertIs(details["passwordRead"], False)
        self.assertIn("Parol atributlari hech qachon o‘qilmaydi", item["reason"])
        self.assertNotIn("AD-040", finding_ids(findings))
        stored = json.dumps([results, findings])
        for secret in ("LAPS-SECRET-LEGACY", "LAPS-SECRET-NEW"):
            self.assertNotIn(secret, stored)

    def test_a_schema_without_laps_is_a_suspected_finding(self):
        results, findings = self.run_with(base.collect(laps_schema=False))
        self.assertEqual(results["AD-040"]["outcome"], "finding")
        records = [record for record in findings if record["checkId"] == "AD-040"]
        self.assertEqual((len(records), records[0]["confidence"]), (1, "suspected"))
        self.assertIn("taxmin", results["AD-040"]["reason"])

    def test_no_visible_expiry_anywhere_is_a_suspected_finding_not_a_confirmed_one(self):
        def none(details):
            details["laps"].update(covered=0, uncovered=5, overdue=0, samples=[])
        results, findings = self.run_with(edit(self.lab, "AD-DIR-COMPUTERS", none))
        self.assertEqual(results["AD-040"]["outcome"], "finding")
        self.assertEqual([record["confidence"] for record in findings if record["checkId"] == "AD-040"], ["suspected"])
        self.assertIn("farqlanmaydi", results["AD-040"]["reason"])

    def test_unreadable_computers_or_an_incomplete_list_give_no_coverage_figure(self):
        results, _ = self.run_with(edit(self.lab, "AD-DIR-COMPUTERS", lambda details: details["laps"].update(unreadable=2)))
        self.assertEqual(results["AD-040"]["outcome"], "observed")
        self.assertIn("Qamrov aniqlanmadi", results["AD-040"]["reason"])
        results, _ = self.run_with(base.alter(self.lab, "AD-DIR-COMPUTERS", complete=False))
        self.assertIn("Qamrov aniqlanmadi", results["AD-040"]["reason"])
        results, findings = self.run_with(edit(self.lab, "AD-DIR-COMPUTERS", lambda details: details["laps"].update(eligible=0, covered=0, uncovered=0, overdue=0)))
        self.assertEqual(results["AD-040"]["outcome"], "not_checked")
        self.assertNotIn("AD-040", finding_ids(findings))

    def test_computers_left_out_of_the_count_are_named(self):
        results, _ = self.run_with(edit(self.lab, "AD-DIR-COMPUTERS", lambda details: details["laps"].update(osUnknown=3, otherOs=2)))
        reason = results["AD-040"]["reason"]
        self.assertIn("Operatsion tizimi noma’lum 3 ta kompyuter qamrovga kiritilmadi", reason)
        self.assertIn("Windows bo‘lmagan 2 ta kompyuter", reason)
        self.assertEqual((results["AD-040"]["evidence"]["details"]["osUnknown"], results["AD-040"]["evidence"]["details"]["otherOs"]), (3, 2))
        results, _ = self.run_with(edit(self.lab, "AD-DIR-COMPUTERS", lambda details: details["laps"].update(osUnknown=1, unreadable=1)))
        self.assertIn("Operatsion tizimi noma’lum 1 ta kompyuter", results["AD-040"]["reason"], "the note is also given when the coverage could not be decided")
        def none(details):
            details["laps"].update(covered=0, uncovered=5, overdue=0, samples=[], osUnknown=4)
        results, _ = self.run_with(edit(self.lab, "AD-DIR-COMPUTERS", none))
        self.assertEqual(results["AD-040"]["outcome"], "finding")
        self.assertIn("Operatsion tizimi noma’lum 4 ta kompyuter", results["AD-040"]["reason"])

    def test_nothing_is_said_about_left_out_computers_when_there_are_none(self):
        results, _ = self.run_with(edit(self.lab, "AD-DIR-COMPUTERS", lambda details: details["laps"].update(osUnknown=0, otherOs=0)))
        self.assertNotIn("qamrovga kiritilmadi", results["AD-040"]["reason"])
        self.assertNotIn("Windows bo‘lmagan", results["AD-040"]["reason"])

    def test_an_unusable_aggregate_is_not_checked(self):
        for bad in (None, "x", {"eligible": 5}, {"eligible": "5", "covered": 3, "uncovered": 2, "unreadable": 0, "overdue": 0}):
            checks = edit(self.lab, "AD-DIR-COMPUTERS", lambda details, bad=bad: details.update(laps=bad))
            self.assertEqual(self.run_with(checks)[0]["AD-040"]["outcome"], "not_checked", bad)

    def test_the_schema_section_decides_what_a_missing_or_denied_read_means(self):
        self.assertEqual(self.run_with(base.drop(self.lab, "AD-DIR-LAPS"))[0]["AD-040"]["outcome"], "not_checked")
        for outcome in ("permission_denied", "error", "not_checked"):
            checks = base.alter(self.lab, "AD-DIR-LAPS", outcome=outcome, complete=False)
            results, findings = self.run_with(checks)
            self.assertEqual(results["AD-040"]["outcome"], outcome)
            self.assertNotIn("AD-040", finding_ids(findings))

    def test_both_schemas_are_named(self):
        results, _ = self.run_with(base.alter(self.lab, "AD-DIR-LAPS", windowsSchema=True))
        self.assertIn("Windows LAPS va eski Microsoft LAPS", results["AD-040"]["reason"])

    def test_the_audit_never_reads_a_password(self):
        results, _ = self.run_with()
        self.assertIs(results["AD-040"]["evidence"]["details"]["passwordRead"], False)
        for row in results["AD-040"]["evidence"]["details"]["samples"]:
            self.assertEqual(set(row), {"sam", "sid", "os"})


class GroupPolicyTests(Fixture):
    def test_the_lab_gpos_and_links_are_listed_without_settings(self):
        results, findings = self.run_with()
        item = results["AD-042"]
        details = item["evidence"]["details"]
        self.assertEqual(item["outcome"], "observed")
        self.assertEqual((details["count"], details["linkCount"], details["unlinkedCount"], details["settingsRead"]), (4, 3, 1, False))
        self.assertEqual({row["name"] for row in details["gpos"]}, {"Default Domain Policy", "Default Domain Controllers Policy", "Workstation hardening", "Old test GPO"})
        finance = next(point for point in details["linkPoints"] if point["container"].startswith("OU=Finance"))
        self.assertEqual((finance["blockInheritance"], finance["links"][0]["name"], finance["links"][0]["enforced"]), (True, "Workstation hardening", True))
        self.assertEqual(details["unlinked"], ["Old test GPO"])
        hardening = next(row for row in details["gpos"] if row["name"] == "Workstation hardening")
        self.assertIn("B1B2C3D4", hardening["wmiFilter"])
        self.assertTrue(hardening["userDisabled"])
        self.assertIn("SYSVOL da saqlanadi va o‘qilmaydi", item["reason"])
        self.assertNotIn("AD-042", finding_ids(findings))

    def test_a_link_to_a_missing_gpo_is_a_low_finding(self):
        def broken(details):
            details["brokenLinks"] = ["{DEADBEEF-0000-4000-8000-000000000000}"]
        results, findings = self.run_with(edit(self.lab, "AD-DIR-GPO", broken))
        self.assertEqual(results["AD-042"]["outcome"], "finding")
        records = [record for record in findings if record["checkId"] == "AD-042"]
        self.assertEqual((len(records), records[0]["severity"]), (1, "Past"))

    def test_an_unusable_section_gives_no_verdict(self):
        for outcome in ("permission_denied", "error", "not_checked"):
            results, findings = self.run_with(base.alter(self.lab, "AD-DIR-GPO", outcome=outcome, complete=False))
            self.assertEqual(results["AD-042"]["outcome"], outcome)
            self.assertNotIn("AD-042", finding_ids(findings))
        self.assertEqual(self.run_with(base.drop(self.lab, "AD-DIR-GPO"))[0]["AD-042"]["outcome"], "not_checked")

    def test_malformed_rows_are_dropped(self):
        results, _ = self.run_with(edit(self.lab, "AD-DIR-GPO", lambda details: details.update(gpos=["x", None], linkPoints=[5, "y"])))
        self.assertEqual(results["AD-042"]["outcome"], "observed")
        self.assertEqual(results["AD-042"]["evidence"]["details"]["gpos"], [])


class GpoRequirementsTests(Fixture):
    def test_live_it_is_always_not_checked_and_names_the_import_and_the_machine_state(self):
        results, findings = self.run_with()
        item = results["AD-043"]
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIs(item["evidence"]["details"]["declaredSettingsRead"], False)
        self.assertIs(item["evidence"]["details"]["importRequired"], True)
        self.assertIn("SYSVOL ni o‘qimaydi", item["reason"])
        self.assertIn("oflayn import", item["reason"])
        self.assertNotIn("AD-043", finding_ids(findings))

    def test_the_machine_state_is_listed_apart_from_the_declaration(self):
        usb = check("WIN-19", "USB", "finding", evidence("winrm_https_cim", "127.0.0.1", {"x": 1}), "USB ochiq.")
        results, _ = self.run_with(self.lab, usb)
        rows = results["AD-043"]["evidence"]["details"]["effectiveFromDevice"]
        self.assertEqual(rows, [{"control": "WIN-19", "label": "USB saqlash qurilmalari", "outcome": "finding"}])
        self.assertEqual(results["AD-043"]["outcome"], "not_checked")
        self.assertIn("USB saqlash qurilmalari — finding", results["AD-043"]["reason"])

    def test_it_never_passes_whatever_the_machine_says(self):
        passing = [check(identifier, identifier, "pass", evidence("winrm_https_cim", "127.0.0.1", {"x": 1}), "OK.") for identifier in ("WIN-19", "WIN-20", "WIN-21", "WIN-32")]
        results, _ = self.run_with(self.lab, *passing)
        self.assertEqual(results["AD-043"]["outcome"], "not_checked")


class WholeLabTests(Fixture):
    def test_the_derived_controls_open_no_connection_and_change_nothing(self):
        before = json.dumps(self.lab, sort_keys=True)
        results, findings = ac.ad_checks("127.0.0.1", self.lab, base.Knowledge(), base.TODAY)
        self.assertEqual(json.dumps(self.lab, sort_keys=True), before)
        self.assertTrue({"AD-035", "AD-039", "AD-040", "AD-042", "AD-043"} <= {item["id"] for item in results})
        self.assertTrue(all(item["port"] == 0 for item in results))

    def test_nothing_secret_reaches_a_result(self):
        results, findings = self.run_with()
        stored = json.dumps([results, findings])
        for secret in list(fx.SECRET_VALUES.values()) + ["TRUST-SECRET"]:
            self.assertNotIn(secret, stored)


if __name__ == "__main__":
    unittest.main()
