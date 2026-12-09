"""AD-033, AD-034, AD-036, AD-037, AD-038, AD-041, AD-044: the controller's own registry and service evidence, never an exploit and never a guess."""
from __future__ import annotations

import copy
import json
import unittest
from datetime import date
from unittest.mock import patch

from backend.arkon import ad_controls as ac
from backend.arkon.network import check
from backend.arkon.windows_dc_read import IDENTIFIER, TITLE, interpret_dc_record
from backend.arkon.windows_dc_scripts import DC_SETTINGS
from backend.tests import test_ad_controls as base
from backend.tests import windows_fixtures as wx
from backend.tests.test_windows_derived import services

TODAY = date(2026, 12, 9)
UNSET, DENIED = wx.UNSET, wx.DENIED


def dc_record(**values):
    """The ``dcSettings`` answer: every value is not set unless given (names use ``_`` for the first ``.``: ``dc_ldapSigning=2``)."""
    given = {name.replace("_", ".", 1): value for name, value in values.items()}
    unknown = set(given) - set(DC_SETTINGS)
    assert not unknown, unknown
    return {"key": "dcSettings", "status": "observed", "data": [wx.setting(identifier, given.get(identifier, UNSET)) for identifier in DC_SETTINGS], "truncated": False}


def dc_check(record=None):
    outcome, proof, reason = interpret_dc_record(wx.IP, record if record is not None else dc_record())
    return check(IDENTIFIER, TITLE, outcome, proof, reason)


def win_checks(*, spooler=None, smb=None, lm=UNSET, extra=()):
    """Windows checks of the same device built by the real interpreters; ``spooler`` is a (state, start mode) tuple."""
    records = wx.base_records(services=services(*([("Spooler", *spooler)] if spooler else [("W32Time", "Running")])))
    if smb is not None:
        records.append(wx.observed("smb", smb))
    checks = wx.device_checks(records, extended=[])
    checks += wx.hardening_checks_for(wx.settings_with({"legacy.lmCompat": lm} if lm is not UNSET else {}))
    return checks + list(extra)


def run(extra, checks=None):
    results, findings = ac.ad_checks("127.0.0.1", (checks if checks is not None else base.Base.checks) + list(extra), base.Knowledge(), TODAY)
    return {item["id"]: item for item in results}, findings


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base.Base.checks = base.collect()
        cls.directory = base.Base.checks

    def results(self, extra=(), **kwargs):
        return run(extra, **kwargs)

    def outcomes(self, extra, *identifiers):
        results, findings = run(extra)
        return {identifier: results[identifier]["outcome"] for identifier in identifiers}, findings, results


class WithoutWindowsEvidenceTests(Fixture):
    def test_every_host_control_says_the_values_were_not_read(self):
        results, findings = run([])
        for identifier in ("AD-033", "AD-034", "AD-036", "AD-037", "AD-038", "AD-041", "AD-044"):
            self.assertEqual(results[identifier]["outcome"], "not_checked", identifier)
            self.assertIn("WinRM", results[identifier]["reason"], identifier)
        self.assertFalse({"AD-033", "AD-034", "AD-036", "AD-037", "AD-038", "AD-041", "AD-044"} & {item["checkId"] for item in findings})

    def test_a_ldap_only_audit_never_passes_a_host_control(self):
        results, _ = run([])
        self.assertNotIn("pass", {results[identifier]["outcome"] for identifier in ("AD-033", "AD-034", "AD-036", "AD-037", "AD-038", "AD-041", "AD-044")})


class ZeroLogonTests(Fixture):
    def result(self, **values):
        results, findings = run([dc_check(dc_record(**values))])
        return results["AD-033"], [item for item in findings if item["checkId"] == "AD-033"]

    def test_a_disabled_enforcement_is_a_suspected_finding_and_the_cve_stays_a_candidate(self):
        result, findings = self.result(dc_fullSecureChannel=0)
        self.assertEqual(result["outcome"], "finding")
        details = result["evidence"]["details"]
        self.assertEqual((details["cve"], details["candidate"], details["patchConfirmed"], details["exploitAttempted"], details["netlogonAuthenticated"]),
                         ("CVE-2020-1472", True, False, False, False))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "suspected")
        self.assertIn("tasdiqlanmagan nomzod", result["reason"])

    def test_an_enabled_enforcement_is_observed_never_a_pass(self):
        result, findings = self.result(dc_fullSecureChannel=1)
        self.assertEqual((result["outcome"], findings), ("observed", []))
        self.assertIn("CVE-2020-1472 tasdiqlanmagan nomzod", result["reason"])

    def test_not_set_is_not_a_safe_value(self):
        result, findings = self.result()
        self.assertEqual((result["outcome"], findings), ("observed", []))
        self.assertIn("belgilanmagan", result["reason"])

    def test_denied_and_invalid_values_give_no_verdict(self):
        self.assertEqual(self.result(dc_fullSecureChannel=DENIED)[0]["outcome"], "permission_denied")
        self.assertEqual(self.result(dc_fullSecureChannel=7)[0]["outcome"], "not_checked")

    def test_missing_updates_are_named_but_do_not_change_the_candidate(self):
        result, _ = run([dc_check(dc_record(dc_fullSecureChannel=1))] + win_checks())
        self.assertFalse(result["AD-033"]["evidence"]["details"]["patchEvidence"]["mapsToCve"])
        self.assertFalse(result["AD-033"]["evidence"]["details"]["patchConfirmed"])

    def test_the_other_values_do_not_matter_for_the_decision(self):
        result, _ = self.result(dc_ldapSigning=0, dc_dsrmLogon=2, dc_fullSecureChannel=1)
        self.assertEqual(result["outcome"], "observed")


class PrintSpoolerTests(Fixture):
    def run_for(self, spooler, **values):
        results, findings = run(win_checks(spooler=spooler) + ([dc_check(dc_record(**values))] if values is not None else []))
        return results["AD-034"], [item for item in findings if item["checkId"] == "AD-034"]

    def test_a_running_or_automatic_spooler_is_a_suspected_finding(self):
        for spooler in (("Running", "Auto"), ("Stopped", "Auto"), ("Running", "Disabled")):
            result, findings = self.run_for(spooler)
            self.assertEqual(result["outcome"], "finding", spooler)
            self.assertEqual((len(findings), findings[0]["confidence"]), (1, "suspected"), spooler)
            self.assertEqual(result["evidence"]["details"]["spoolerState"], "enabled")
            self.assertFalse(result["evidence"]["details"]["driverInstalled"])

    def test_a_stopped_and_disabled_spooler_is_the_only_pass(self):
        result, findings = self.run_for(("Stopped", "Disabled"))
        self.assertEqual((result["outcome"], findings), ("pass", []))
        self.assertIn("yamoq", result["reason"])
        self.assertFalse(result["evidence"]["details"]["patchConfirmed"])

    def test_a_manual_stopped_spooler_is_observed(self):
        result, findings = self.run_for(("Stopped", "Manual"))
        self.assertEqual((result["outcome"], findings, result["evidence"]["details"]["spoolerState"]), ("observed", [], "manual"))

    def test_weak_point_and_print_values_are_named(self):
        result, _ = self.run_for(("Stopped", "Manual"), print_noWarning=1, print_updatePrompt=2, print_restrictDrivers=0)
        self.assertEqual(sorted(result["evidence"]["details"]["weakPointAndPrint"]),
                         ["NoWarningNoElevationOnInstall=1", "RestrictDriverInstallationToAdministrators=0", "UpdatePromptSettings=2"])
        self.assertEqual(result["outcome"], "observed")
        self.assertTrue(result["evidence"]["details"]["gpoDeclarationSeparate"])

    def test_not_set_point_and_print_is_not_weak(self):
        result, _ = self.run_for(("Stopped", "Manual"))
        self.assertEqual(result["evidence"]["details"]["weakPointAndPrint"], [])

    def test_a_service_list_without_the_spooler_or_with_two_is_not_a_verdict(self):
        results, _ = run(win_checks() + [dc_check()])
        self.assertEqual(results["AD-034"]["outcome"], "observed")
        self.assertEqual(results["AD-034"]["evidence"]["details"]["spoolerState"], "unknown")
        twice = wx.base_records(services=services(("Spooler", "Stopped", "Disabled"), ("Spooler", "Stopped", "Disabled")))
        results, _ = run(wx.device_checks(twice) + [dc_check()])
        self.assertEqual(results["AD-034"]["outcome"], "observed")

    def test_a_truncated_service_list_is_not_a_pass(self):
        records = wx.base_records(services=services(("Spooler", "Stopped", "Disabled")))
        records[-1] = wx.observed("services", services(("Spooler", "Stopped", "Disabled")), truncated=True)
        results, _ = run(wx.device_checks(records) + [dc_check()])
        self.assertNotEqual(results["AD-034"]["outcome"], "pass")

    def test_only_the_registry_pass_available_is_observed_with_a_note(self):
        results, _ = run([dc_check(dc_record(print_noWarning=1))])
        self.assertEqual(results["AD-034"]["outcome"], "observed")
        self.assertFalse(results["AD-034"]["evidence"]["details"]["spoolerRead"])
        self.assertIn("xizmatlar ro‘yxati o‘qilmadi", results["AD-034"]["reason"])

    def test_only_the_service_list_available_still_judges_the_spooler(self):
        results, findings = run(win_checks(spooler=("Running", "Auto")))
        self.assertEqual(results["AD-034"]["outcome"], "finding")
        self.assertFalse(results["AD-034"]["evidence"]["details"]["pointAndPrintRead"])


class NtlmTests(Fixture):
    def test_an_old_level_is_a_finding(self):
        for level in (0, 1, 2):
            results, findings = run(win_checks(lm=level) + [dc_check()])
            self.assertEqual(results["AD-036"]["outcome"], "finding", level)
            self.assertEqual([item["checkId"] for item in findings].count("AD-036"), 1, level)

    def test_level_three_and_above_is_observed_without_an_organisation_criterion(self):
        for level in (3, 4, 5):
            results, findings = run(win_checks(lm=level) + [dc_check(dc_record(ntlm_restrictReceiving=2))])
            self.assertEqual(results["AD-036"]["outcome"], "observed", level)
            self.assertNotIn("AD-036", [item["checkId"] for item in findings])
            self.assertIn("o‘tdi deb belgilanmadi", results["AD-036"]["reason"])

    def test_the_cause_already_recorded_by_the_windows_check_is_not_recorded_twice(self):
        held = check("WIN-33", "Eski protokollar", "finding", base.evidence("winrm_https_cim", "127.0.0.1", {"components": [{"name": "NTLMv1 / LM", "state": "enabled"}]}), "NTLMv1 yoqilgan")
        results, findings = run(win_checks(lm=1) + [dc_check(), held])
        self.assertEqual(results["AD-036"]["outcome"], "finding")
        self.assertNotIn("AD-036", [item["checkId"] for item in findings])

    def test_the_registry_values_are_listed_with_their_documented_meaning(self):
        results, _ = run([dc_check(dc_record(ntlm_restrictSending=2, ntlm_restrictReceiving=1, dc_restrictNtlmInDomain=7))])
        rows = results["AD-036"]["evidence"]["details"]["registry"]
        self.assertEqual((rows["restrictSending"]["value"], rows["restrictReceiving"]["meaning"], rows["restrictNtlmInDomain"]["meaning"]),
                         (2, "domen hisoblari taqiqlangan", "barcha NTLM taqiqlangan"))
        self.assertEqual(results["AD-036"]["outcome"], "observed")

    def test_unusable_values_are_not_a_verdict(self):
        results, _ = run(win_checks(lm=9))
        self.assertEqual(results["AD-036"]["outcome"], "not_checked")
        results, _ = run(win_checks(lm=DENIED))
        self.assertEqual(results["AD-036"]["outcome"], "permission_denied")
        results, _ = run(win_checks(lm=UNSET))
        self.assertEqual(results["AD-036"]["outcome"], "observed")


class LdapProtectionTests(Fixture):
    def result(self, **values):
        results, findings = run([dc_check(dc_record(**values))])
        return results["AD-037"], [item for item in findings if item["checkId"] == "AD-037"]

    def test_weak_values_are_findings(self):
        for values in ({"dc_ldapSigning": 0}, {"dc_ldapSigning": 1}, {"dc_ldapChannelBinding": 0}, {"dc_ldapSigning": 2, "dc_ldapChannelBinding": 0}):
            result, findings = self.result(**values)
            self.assertEqual((result["outcome"], len(findings)), ("finding", 1), values)

    def test_both_required_is_the_only_pass(self):
        result, findings = self.result(dc_ldapSigning=2, dc_ldapChannelBinding=2)
        self.assertEqual((result["outcome"], findings), ("pass", []))
        self.assertFalse(result["evidence"]["details"]["unsignedBindAttempted"])
        self.assertTrue(result["evidence"]["details"]["auditConnectionSeparate"])

    def test_partial_strength_is_observed(self):
        for values in ({"dc_ldapSigning": 2, "dc_ldapChannelBinding": 1}, {"dc_ldapSigning": 2}, {"dc_ldapChannelBinding": 2}, {}):
            result, findings = self.result(**values)
            self.assertEqual((result["outcome"], findings), ("observed", []), values)

    def test_denied_unknown_and_out_of_range_values(self):
        self.assertEqual(self.result(dc_ldapSigning=DENIED, dc_ldapChannelBinding=DENIED)[0]["outcome"], "permission_denied")
        self.assertEqual(self.result(dc_ldapSigning=9, dc_ldapChannelBinding=9)[0]["outcome"], "not_checked")
        self.assertEqual(self.result(dc_ldapSigning=9, dc_ldapChannelBinding=2)[0]["outcome"], "observed")
        self.assertEqual(self.result(dc_ldapSigning=DENIED, dc_ldapChannelBinding=2)[0]["outcome"], "observed")

    def test_a_weak_value_is_reported_even_when_the_other_one_was_denied(self):
        result, findings = self.result(dc_ldapSigning=1, dc_ldapChannelBinding=DENIED)
        self.assertEqual((result["outcome"], len(findings)), ("finding", 1))

    def test_a_repeated_row_is_unknown_not_a_value(self):
        record = dc_record(dc_ldapSigning=2, dc_ldapChannelBinding=2)
        record["data"].append(copy.deepcopy(next(row for row in record["data"] if row["Id"] == "dc.ldapSigning")))
        result, findings = run([dc_check(record)])
        self.assertNotEqual(result["AD-037"]["outcome"], "pass")


class IncompleteDcAnswerTests(Fixture):
    """A truncated, invalid, repeated or short ``WIN-DCSETTINGS`` answer is never a pass, whatever the two LDAP values say (TZ section 14: unknown or broken evidence)."""

    @staticmethod
    def strong(**values):
        return dc_record(dc_ldapSigning=2, dc_ldapChannelBinding=2, **values)

    def damaged(self):
        """(label, record) pairs: the two LDAP rows are strong and valid, the answer as a whole is not clean."""
        truncated = self.strong()
        truncated["truncated"] = True
        unconfirmed = self.strong()
        unconfirmed["truncated"] = None
        invalid = self.strong()
        invalid["data"] = [row if row["Id"] != "dc.dsrmLogon" else {"Id": "dc.dsrmLogon", "Result": 0, "Value": "not-a-number"} for row in invalid["data"]]
        repeated = self.strong()
        repeated["data"].append(copy.deepcopy(next(row for row in repeated["data"] if row["Id"] == "dc.dsrmLogon")))
        short = self.strong()
        short["data"] = [row for row in short["data"] if row["Id"] != "print.remoteRpc"]
        unknown_row = self.strong()
        unknown_row["data"].append({"Id": "dc.somethingElse", "Result": 0, "Value": 1})
        return [("truncated", truncated), ("unconfirmed", unconfirmed), ("invalid row", invalid), ("repeated row", repeated), ("missing row", short), ("unknown row", unknown_row)]

    def test_a_clean_answer_with_two_strong_values_is_still_a_pass(self):
        result, findings = run([dc_check(self.strong())])
        self.assertEqual(result["AD-037"]["outcome"], "pass")
        self.assertNotIn("AD-037", [entry["checkId"] for entry in findings])
        self.assertTrue(result["AD-037"]["evidence"]["details"]["listComplete"])

    def test_two_strong_values_in_a_damaged_answer_are_not_a_pass(self):
        for label, record in self.damaged():
            item = dc_check(record)
            self.assertEqual(item["outcome"], "observed", label)
            self.assertTrue(item["reason"], label)  # the collector itself said the answer is not complete
            results, findings = run([item])
            self.assertEqual(results["AD-037"]["outcome"], "observed", label)
            self.assertNotIn("AD-037", [entry["checkId"] for entry in findings], label)
            self.assertFalse(results["AD-037"]["evidence"]["details"]["listComplete"], label)
            self.assertIn("to‘liq emas", results["AD-037"]["reason"], label)
            self.assertIn("o‘tdi deb belgilanmadi", results["AD-037"]["reason"].casefold(), label)

    def test_a_weak_value_on_a_valid_row_is_still_a_finding_in_a_damaged_answer(self):
        # one definite weak setting is a fact even when the rest of the answer is incomplete; the text says what is missing
        for label, record in self.damaged():
            for row in record["data"]:
                if row["Id"] == "dc.ldapSigning":
                    row["Value"] = 1
            results, findings = run([dc_check(record)])
            self.assertEqual(results["AD-037"]["outcome"], "finding", label)
            self.assertEqual([entry["checkId"] for entry in findings].count("AD-037"), 1, label)
            self.assertIn("to‘liq emas", results["AD-037"]["reason"], label)

    def test_a_weak_value_on_a_repeated_row_is_not_a_finding(self):
        record = self.strong()
        weak = copy.deepcopy(next(row for row in record["data"] if row["Id"] == "dc.ldapSigning"))
        weak["Value"] = 0
        record["data"].append(weak)  # the same value read twice with two answers: neither is trusted
        results, findings = run([dc_check(record)])
        self.assertEqual(results["AD-037"]["outcome"], "observed")
        self.assertNotIn("AD-037", [entry["checkId"] for entry in findings])

    def test_an_invalid_ldap_row_is_not_a_value(self):
        record = self.strong()
        record["data"] = [row if row["Id"] != "dc.ldapChannelBinding" else {"Id": row["Id"], "Result": 0, "Value": -1} for row in record["data"]]
        results, _ = run([dc_check(record)])
        self.assertEqual(results["AD-037"]["outcome"], "observed")
        self.assertIn("LdapEnforceChannelBinding", results["AD-037"]["reason"])

    def test_a_missing_check_or_a_failed_read_is_not_a_pass(self):
        self.assertEqual(run([])[0]["AD-037"]["outcome"], "not_checked")
        failed = check(IDENTIFIER, TITLE, "error", None, "Xato")
        self.assertEqual(run([failed])[0]["AD-037"]["outcome"], "error")

    def test_the_other_registry_controls_report_the_answer_as_incomplete_and_never_pass(self):
        for label, record in self.damaged():
            results, _ = run([dc_check(record)])
            for identifier in ("AD-033", "AD-036", "AD-044"):
                self.assertNotEqual(results[identifier]["outcome"], "pass", (label, identifier))
                self.assertFalse(results[identifier]["evidence"]["details"]["listComplete"], (label, identifier))
                self.assertIn("to‘liq emas", results[identifier]["reason"], (label, identifier))
        results, _ = run(win_checks(spooler=("Stopped", "Disabled")) + [dc_check(self.damaged()[0][1])])
        self.assertEqual(results["AD-034"]["outcome"], "pass")  # the spooler state itself comes from the complete service list
        self.assertFalse(results["AD-034"]["evidence"]["details"]["pointAndPrintComplete"])
        self.assertIn("to‘liq emas", results["AD-034"]["reason"])

    def test_a_complete_answer_reports_listComplete_true(self):
        results, _ = run([dc_check(dc_record())])
        for identifier in ("AD-033", "AD-036", "AD-044"):
            self.assertTrue(results[identifier]["evidence"]["details"]["listComplete"], identifier)
            self.assertNotIn("to‘liq emas", results[identifier]["reason"], identifier)


class SmbTests(Fixture):
    def result(self, smb):
        results, findings = run(win_checks(smb=smb))
        return results["AD-038"], findings

    def test_the_findings_of_the_windows_checks_are_relayed_once(self):
        result, findings = self.result([{"EnableSMB1Protocol": True, "EnableSMB2Protocol": True, "RequireSecuritySignature": False, "EncryptData": False}])
        self.assertEqual(result["outcome"], "finding")
        self.assertEqual([item["checkId"] for item in findings if item["checkId"] == "AD-038"], [])

    def test_both_passing_is_a_pass(self):
        result, _ = self.result([{"EnableSMB1Protocol": False, "EnableSMB2Protocol": True, "RequireSecuritySignature": True, "EncryptData": False}])
        self.assertEqual(result["outcome"], "pass")
        self.assertEqual({row["control"] for row in result["evidence"]["details"]["sources"]}, {"WIN-SMB1", "WIN-SMB-SIGNING"})

    def test_a_missing_half_is_observed(self):
        checks = [item for item in win_checks(smb=[{"EnableSMB1Protocol": False, "EnableSMB2Protocol": True, "RequireSecuritySignature": True, "EncryptData": False}])
                  if item["id"] != "WIN-SMB-SIGNING"]
        results, _ = run(checks)
        self.assertEqual(results["AD-038"]["outcome"], "observed")

    def test_without_the_windows_checks_it_is_not_checked(self):
        self.assertEqual(run([])[0]["AD-038"]["outcome"], "not_checked")


class CredentialGuardTests(Fixture):
    def test_the_state_is_relayed_and_never_a_finding(self):
        for outcome in ("finding", "pass", "observed", "error"):
            relay = check("WIN-28", "Credential Guard", outcome, base.evidence("winrm_https_cim", "127.0.0.1", {"state": "x"}), "Holat: x.")
            results, findings = run([relay])
            self.assertEqual(results["AD-041"]["outcome"], "observed", outcome)
            self.assertNotIn("AD-041", [item["checkId"] for item in findings])
            self.assertFalse(results["AD-041"]["evidence"]["details"]["domainControllerSupported"])
            self.assertIn("qo‘llab-quvvatlanmaydi", results["AD-041"]["reason"])

    def test_without_the_windows_check_it_is_not_checked(self):
        self.assertEqual(run([])[0]["AD-041"]["outcome"], "not_checked")


class ControllerConfigurationTests(Fixture):
    def result(self, extra=(), **values):
        results, findings = run([dc_check(dc_record(**values))] + list(extra))
        return results["AD-044"], [item for item in findings if item["checkId"] == "AD-044"]

    def test_dsrm_always_allowed_is_a_finding(self):
        result, findings = self.result(dc_dsrmLogon=2)
        self.assertEqual((result["outcome"], len(findings)), ("finding", 1))
        self.assertEqual(result["evidence"]["details"]["dsrmAdminLogonBehavior"], 2)

    def test_other_values_are_observed_never_a_pass(self):
        for values in ({"dc_dsrmLogon": 0}, {"dc_dsrmLogon": 1}, {}):
            result, findings = self.result(**values)
            self.assertEqual((result["outcome"], findings), ("observed", []), values)
        self.assertIn("o‘tdi deb belgilanmadi", result["reason"])

    def test_paths_are_listed_when_read(self):
        result, _ = self.result(dc_sysvolPath=r"C:\Windows\SYSVOL\sysvol", dc_ntdsDatabase=r"C:\Windows\NTDS\ntds.dit", dc_ntdsLogs=r"C:\Windows\NTDS")
        self.assertEqual(result["evidence"]["details"]["paths"], {"sysvol": r"C:\Windows\SYSVOL\sysvol", "ntdsDatabase": r"C:\Windows\NTDS\ntds.dit", "ntdsLogs": r"C:\Windows\NTDS"})
        self.assertFalse(result["evidence"]["details"]["auditPolicyRead"])
        self.assertFalse(result["evidence"]["details"]["eventsRead"])

    def test_denied_and_invalid_values(self):
        denied = {"dc_dsrmLogon": DENIED, "dc_sysvolPath": DENIED, "dc_ntdsDatabase": DENIED, "dc_ntdsLogs": DENIED}
        self.assertEqual(self.result(**denied)[0]["outcome"], "permission_denied")
        self.assertEqual(self.result(dc_dsrmLogon=9)[0]["outcome"], "observed")

    def test_the_security_log_facts_come_from_the_windows_check_only_when_it_was_observed(self):
        details = {"maxFileSizeMB": 1024, "overwritePolicy": "Retain", "overwriteOutDatedDays": 0}
        log = check("WIN-21", "Jurnallar", "observed", base.evidence("winrm_https_cim", "127.0.0.1", details), "")
        result, _ = self.result([log])
        self.assertEqual(result["evidence"]["details"]["securityLog"]["sizeMB"], 1024)
        failed = check("WIN-21", "Jurnallar", "error", None, "Xato")
        result, _ = self.result([failed])
        self.assertIsNone(result["evidence"]["details"]["securityLog"])


class NoNetworkAndNoSecretTests(Fixture):
    def test_the_controls_open_no_connection_and_leave_the_stored_checks_alone(self):
        checks = base.Base.checks + win_checks(spooler=("Running", "Auto"), lm=1) + [dc_check(dc_record(dc_fullSecureChannel=0, dc_ldapSigning=1, dc_dsrmLogon=2))]
        before = json.dumps(checks, sort_keys=True)
        with (patch("socket.create_connection", side_effect=AssertionError("network")), patch("socket.socket", side_effect=AssertionError("network")),
              patch("subprocess.Popen", side_effect=AssertionError("process"))):
            results, findings = ac.ad_checks("127.0.0.1", checks, base.Knowledge(), TODAY)
        self.assertEqual(json.dumps(checks, sort_keys=True), before)
        self.assertEqual({item["id"]: item["outcome"] for item in results if item["id"] in {"AD-033", "AD-034", "AD-036", "AD-037", "AD-044"}},
                         {"AD-033": "finding", "AD-034": "finding", "AD-036": "finding", "AD-037": "finding", "AD-044": "finding"})
        self.assertTrue(all(item["port"] == 0 for item in results))
        self.assertTrue(findings)


if __name__ == "__main__":
    unittest.main()
