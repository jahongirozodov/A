"""Organisation criteria for WIN-19 ... WIN-32 and the offline exports (gpresult, auditpol, LAPS attribute, backup): validation and application."""
from __future__ import annotations

from copy import deepcopy
from datetime import date
import json
import unittest

from backend.arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from backend.arkon.windows_controls import Context
from backend.arkon.windows_hardening import TITLES, hardening_checks
from backend.arkon.windows_import_evidence import evaluate_audit_policy, evaluate_backup, evaluate_gpresult, evaluate_laps, parse_gpresult
from backend.arkon.windows_policy import validate_windows_policy
from backend.tests import windows_fixtures as fx
from backend.tests.test_windows_hardening import SERVICE_RULES, service
from backend.tests.test_windows_derived import Pinned
from backend.tests.test_windows_policy import control, import_file, judged, policy_findings

TODAY = date(2026, 12, 9)


def snapshot(*hardening, base=None, knowledge=None):
    checks = fx.device_checks(base, ()) + fx.hardening_checks_for(*hardening)
    derived, findings = hardening_checks(fx.IP, checks, knowledge, TODAY)
    device = {"id": "dev-1", "ip": fx.IP, "name": "PC1", "checks": checks + derived, "findings": list(findings)}
    return {"source": "network", "demo": False, "devices": [device], "findings": list(findings)}


def imported(settings, rules=None, version=3):
    policy = validate_policy({**DEFAULT_POLICY, "version": version, "windowsPolicy": rules or {}})
    return enrich(import_file(settings), {"policy": policy})


def named(shot, identifier):
    return {item["id"]: item for item in shot["devices"][0]["checks"]}[identifier]


class ValidationTests(unittest.TestCase):
    def test_the_new_criteria_are_accepted(self):
        validate_windows_policy({"usbStoragePolicy": "block", "requiredGpos": ["Default Domain Policy"], "securityLogMinMB": 128, "requiredAuditSettings": ["Logon=Success and Failure", "Process Creation=Success"],
                                 "forbiddenServices": ["RemoteRegistry"], "allowedServices": ["Spooler"], "allowedAutoruns": ["C:\\Program Files\\Vendor\\*"], "allowedScheduledTasks": ["\\Vendor\\Backup"],
                                 "tpmRequired": True, "credentialGuardRequired": False, "backupMaxAgeDays": 7, "screenLockMaxSeconds": 600})

    def test_bad_values_are_rejected_with_the_label_the_user_sees(self):
        cases = [({"usbStoragePolicy": "allow"}, "USB saqlash qurilmalari siyosati"), ({"screenLockMaxSeconds": 10}, "Ekran bloklash muddati"), ({"screenLockMaxSeconds": 86401}, "Ekran bloklash"),
                 ({"securityLogMinMB": 0}, "Security jurnali hajmi"), ({"securityLogMinMB": "128"}, "Security jurnali"), ({"backupMaxAgeDays": 366}, "Oxirgi zaxira"),
                 ({"tpmRequired": "yes"}, "TPM talab qilinadi"), ({"credentialGuardRequired": 1}, "Credential Guard"),
                 ({"requiredAuditSettings": ["Logon"]}, "talab qilingan audit"), ({"requiredAuditSettings": ["Logon=Maybe"]}, "audit sozlamalari"), ({"requiredAuditSettings": ["=Success"]}, "audit"),
                 ({"forbiddenServices": ["a"] * 201}, "taqiqlangan xizmatlar"), ({"forbiddenServices": ["A", "a"]}, "takroriy"), ({"allowedAutoruns": ["x" * 261]}, "avtomatik"),
                 ({"allowedScheduledTasks": [""]}, "rejalashtirilgan"), ({"requiredGpos": [5]}, "GPO"), ({"forbiddenServices": ["A\nB"]}, "xizmatlar")]
        for rules, label in cases:
            with self.subTest(rules=rules):
                with self.assertRaises(ValueError) as caught:
                    validate_windows_policy(rules)
                self.assertIn(label.casefold(), str(caught.exception).casefold())

    def test_long_paths_are_allowed_where_paths_are_expected(self):
        validate_windows_policy({"allowedAutoruns": ["C:\\" + "a" * 200], "allowedScheduledTasks": ["\\" + "b" * 200]})
        with self.assertRaises(ValueError):
            validate_windows_policy({"forbiddenServices": ["C:\\" + "a" * 200]})


class UsbPolicyTests(unittest.TestCase):
    def outcome(self, wanted, **values):
        result = judged(snapshot(fx.settings(**values)), {"usbStoragePolicy": wanted})
        return control(result, "WIN-19")

    def test_block_requires_a_blocked_state(self):
        self.assertEqual(self.outcome("block", usb_start=4)["outcome"], "pass")
        self.assertEqual(self.outcome("block", usb_start=3)["outcome"], "finding")
        self.assertEqual(self.outcome("block", usb_start=3, usb_denyWrite=1)["outcome"], "finding")
        self.assertEqual(self.outcome("block", usb_start=3, usb_denyWrite=1, usb_denyAll=fx.DENIED)["outcome"], "observed")
        self.assertEqual(self.outcome("block")["outcome"], "observed")

    def test_read_only_accepts_blocked_and_write_protected(self):
        self.assertEqual(self.outcome("readOnly", usb_start=3, usb_denyWrite=1)["outcome"], "pass")
        self.assertEqual(self.outcome("readOnly", usb_start=4)["outcome"], "pass")
        self.assertEqual(self.outcome("readOnly", usb_start=3)["outcome"], "finding")

    def test_a_finding_carries_the_policy_version_and_the_live_snapshot_is_unchanged(self):
        shot = snapshot(fx.settings(usb_start=3))
        before = deepcopy(shot)
        result = judged(shot, {"usbStoragePolicy": "block"}, version=5)
        self.assertEqual(control(result, "WIN-19")["policyCriterion"]["policyVersion"], 5)
        self.assertEqual([item["severity"] for item in policy_findings(result, "WIN-POLICY-USB")], ["O‘rta"])
        self.assertEqual(shot, before)

    def test_without_the_criterion_nothing_changes(self):
        self.assertEqual(control(judged(snapshot(fx.settings(usb_start=4)), {"tpmRequired": True}), "WIN-19")["outcome"], "observed")


class GpoLogPolicyTests(unittest.TestCase):
    GPO = {"Name": "Default Domain Policy", "Guid": "{31B2F340-016D-11D2-945F-00C04FB984F9}", "Enabled": True, "AccessDenied": False, "FilterAllowed": True, "Version": 7}

    def test_required_gpos_must_all_be_applied(self):
        record = fx.observed("gpo", [self.GPO])
        self.assertEqual(control(judged(snapshot(record), {"requiredGpos": ["default domain policy"]}), "WIN-20")["outcome"], "pass")
        result = judged(snapshot(record), {"requiredGpos": ["Default Domain Policy", "Workstation Hardening"]})
        self.assertEqual(control(result, "WIN-20")["outcome"], "finding")
        self.assertEqual(len(policy_findings(result, "WIN-POLICY-GPO")), 1)

    def test_a_blocked_gpo_does_not_count_as_applied(self):
        blocked = {**self.GPO, "FilterAllowed": False}
        result = judged(snapshot(fx.observed("gpo", [blocked])), {"requiredGpos": ["Default Domain Policy"]})
        self.assertEqual(control(result, "WIN-20")["outcome"], "finding")

    def test_an_incomplete_list_is_never_judged(self):
        result = judged(snapshot(fx.observed("gpo", [self.GPO], truncated=True)), {"requiredGpos": ["Default Domain Policy"]})
        self.assertEqual(control(result, "WIN-20")["outcome"], "observed")

    def test_the_security_log_size_and_overwrite_mode(self):
        def row(size, policy="WhenNeeded"):
            return fx.observed("eventLog", [{"LogfileName": "Security", "MaxFileSize": size * 1024 * 1024, "OverWritePolicy": policy, "OverWriteOutDated": 0}])
        self.assertEqual(control(judged(snapshot(row(128)), {"securityLogMinMB": 100}), "WIN-21")["outcome"], "pass")
        result = judged(snapshot(row(20)), {"securityLogMinMB": 100})
        self.assertEqual((control(result, "WIN-21")["outcome"], len(policy_findings(result, "WIN-POLICY-SECURITY-LOG"))), ("finding", 1))
        self.assertEqual(control(judged(snapshot(row(128, "Never")), {"securityLogMinMB": 100}), "WIN-21")["outcome"], "finding")


class ServicePolicyTests(unittest.TestCase):
    def shot(self, services, signed=True):
        return snapshot(base=fx.base_records(services=services), knowledge=Pinned(*SERVICE_RULES) if signed else None)

    def test_a_forbidden_service_that_runs_is_a_finding(self):
        result = judged(self.shot([service("Telnet"), service("Spooler")], signed=False), {"forbiddenServices": ["Telnet"]})
        self.assertEqual(control(result, "WIN-23")["outcome"], "finding")
        self.assertEqual(len(policy_findings(result, "WIN-POLICY-SERVICES")), 1)

    def test_no_forbidden_service_running_passes_only_with_a_complete_list_and_no_signed_list(self):
        result = judged(self.shot([service("Spooler"), service("Telnet", "Disabled", "Stopped")], signed=False), {"forbiddenServices": ["Telnet"]})
        self.assertEqual(control(result, "WIN-23")["outcome"], "pass")
        unclear = judged(self.shot([service("Telnet", "Manual", "Start Pending")], signed=False), {"forbiddenServices": ["Telnet"]})
        self.assertEqual(control(unclear, "WIN-23")["outcome"], "observed")

    def test_an_accepted_service_withdraws_the_signed_finding_but_is_not_a_pass(self):
        shot = self.shot([service("RemoteRegistry")])
        self.assertEqual(control(shot, "WIN-23")["outcome"], "finding")
        result = judged(shot, {"allowedServices": ["RemoteRegistry"]})
        self.assertEqual(control(result, "WIN-23")["outcome"], "observed")
        self.assertEqual([item for item in result["findings"] if item["checkId"] == "WIN-23"], [])
        self.assertEqual(control(shot, "WIN-23")["outcome"], "finding")

    def test_one_accepted_and_one_not_keeps_the_finding(self):
        result = judged(self.shot([service("RemoteRegistry"), service("Fax")]), {"allowedServices": ["RemoteRegistry"]})
        self.assertEqual(control(result, "WIN-23")["outcome"], "finding")
        self.assertEqual(len([item for item in result["findings"] if item["checkId"] == "WIN-23"]), 1)

    def test_a_forbidden_service_is_a_finding_even_when_the_signed_list_passes(self):
        result = judged(self.shot([service("Telnet")]), {"forbiddenServices": ["Telnet"]})
        self.assertEqual(control(result, "WIN-23")["outcome"], "finding")

    def test_an_incomplete_service_list_is_not_judged(self):
        base = [fx.observed("services", [service("Telnet")], truncated=True) if item["key"] == "services" else item for item in fx.base_records(services=[service("Telnet")])]
        result = judged(snapshot(base=base), {"forbiddenServices": ["Telnet"]})
        self.assertEqual(control(result, "WIN-23")["outcome"], "observed")


    def test_an_empty_service_list_is_never_judged_by_the_organisation_list(self):
        for signed in (True, False):
            for rules in ({"forbiddenServices": ["Telnet"]}, {"allowedServices": ["Telnet"]}, {"forbiddenServices": ["Telnet"], "allowedServices": ["Spooler"]}):
                result = judged(self.shot([], signed=signed), rules)
                self.assertEqual(control(result, "WIN-23")["outcome"], "not_checked", (signed, rules))
                self.assertEqual(result["findings"], [])

    def test_a_pass_that_an_older_build_stored_for_an_empty_list_is_withdrawn(self):
        # Snapshots written before the empty-list guard may hold a pass for an empty service list; applying the criterion must not keep it.
        checks = fx.device_checks(fx.base_records(services=[]), ()) + fx.hardening_checks_for()
        raw = [item for item in checks if item["id"] == "WIN-SERVICES"]
        self.assertEqual(len(raw), 1)
        old = Context(fx.IP, checks, None, TODAY, TITLES)
        old.derive("WIN-23", "pass", "Eski sinov: xizmatlar ro‘yxati to‘liq.", raw, {"signedListRead": False, "hits": [], "unclear": [], "serviceCount": 0, "listComplete": True})
        derived, _findings = hardening_checks(fx.IP, checks, None, TODAY)
        device = {"id": "dev-1", "ip": fx.IP, "name": "PC1", "checks": checks + [item for item in derived if item["id"] != "WIN-23"] + old.results, "findings": []}
        shot = {"source": "network", "demo": False, "devices": [device], "findings": []}
        self.assertEqual(control(shot, "WIN-23")["outcome"], "pass")
        result = judged(shot, {"forbiddenServices": ["Telnet"]})
        self.assertEqual(control(result, "WIN-23")["outcome"], "observed")
        self.assertEqual(control(result, "WIN-23")["policyCriterion"]["policyVersion"], 3)

    def test_only_exceptions_are_not_a_judgement_of_the_whole_list(self):
        result = judged(self.shot([service("Spooler"), service("Fax", "Manual", "Start Pending")]), {"allowedServices": ["Spooler"]})
        item = control(result, "WIN-23")
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("ro‘yxati berilmagan", item["reason"])
        self.assertNotIn("topilmadi", item["reason"])


class StartupPolicyTests(unittest.TestCase):
    def shot(self, keys, commands, tasks=None):
        records = [fx.observed("autorunKeys", keys), fx.observed("startupCommands", commands)]
        if tasks is not None:
            records.append(fx.observed("scheduledTasks", tasks))
        return snapshot(*records)

    def test_entries_outside_the_allowed_list_are_a_low_finding_and_a_full_list_passes(self):
        keys = [fx.autorun_key("Tool", "C:\\Program Files\\Vendor\\t.exe"), fx.autorun_key("Other", "C:\\Program Files\\Other\\o.exe")]
        result = judged(self.shot(keys, []), {"allowedAutoruns": ["Tool"]})
        self.assertEqual((control(result, "WIN-24")["outcome"], [item["severity"] for item in policy_findings(result, "WIN-POLICY-AUTORUNS")]), ("finding", ["Past"]))
        result = judged(self.shot(keys, []), {"allowedAutoruns": ["tool", "C:\\Program Files\\Other\\*"]})
        self.assertEqual(control(result, "WIN-24")["outcome"], "pass")

    def test_a_missing_start_up_source_or_a_writable_entry_is_never_a_pass(self):
        records = [fx.observed("autorunKeys", [fx.autorun_key("Tool", "C:\\Program Files\\V\\t.exe")])]
        self.assertEqual(control(judged(snapshot(*records), {"allowedAutoruns": ["Tool"]}), "WIN-24")["outcome"], "observed")
        risky = self.shot([fx.autorun_key("Evil", "C:\\Users\\bob\\AppData\\e.exe")], [])
        result = judged(risky, {"allowedAutoruns": ["Evil"]})
        self.assertEqual(control(result, "WIN-24")["outcome"], "finding")
        self.assertEqual(policy_findings(result, "WIN-POLICY-AUTORUNS"), [])

    def test_tasks_under_microsoft_are_not_compared_and_others_must_be_listed(self):
        tasks = [fx.task("Backup", "\\Vendor\\"), fx.task("Defrag", "\\Microsoft\\Windows\\Defrag\\", programs=["C:\\Windows\\System32\\defrag.exe"])]
        result = judged(self.shot([], [], tasks), {"allowedScheduledTasks": ["\\Vendor\\Backup"]})
        self.assertEqual(control(result, "WIN-25")["outcome"], "pass")
        result = judged(self.shot([], [], tasks), {"allowedScheduledTasks": ["\\Vendor\\Other"]})
        self.assertEqual((control(result, "WIN-25")["outcome"], len(policy_findings(result, "WIN-POLICY-TASKS"))), ("finding", 1))

    def test_an_empty_start_up_list_or_task_list_is_never_a_pass(self):
        result = judged(self.shot([], []), {"allowedAutoruns": ["Tool"]})
        item = control(result, "WIN-24")
        self.assertEqual((item["outcome"], item["policyCriterion"]["policyVersion"]), ("observed", 3))
        self.assertIn("bo‘sh", item["reason"])
        self.assertEqual(policy_findings(result, "WIN-POLICY-AUTORUNS"), [])
        result = judged(self.shot([], [], []), {"allowedScheduledTasks": ["\\Vendor\\Backup"]})
        item = control(result, "WIN-25")
        self.assertEqual((item["outcome"], item["policyCriterion"]["policyVersion"]), ("observed", 3))
        self.assertIn("bo‘sh", item["reason"])
        self.assertEqual(policy_findings(result, "WIN-POLICY-TASKS"), [])
        # The two lists are judged separately: one empty source (no Run key and no start-up command) does not hide a real entry of the other.
        keys = [fx.autorun_key("Tool", "C:\\Program Files\\Vendor\\t.exe")]
        self.assertEqual(control(judged(self.shot(keys, []), {"allowedAutoruns": ["Tool"]}), "WIN-24")["outcome"], "pass")

    def test_a_complete_list_with_only_microsoft_tasks_has_nothing_outside_to_compare(self):
        tasks = [fx.task("Defrag", "\\Microsoft\\Windows\\Defrag\\", programs=["C:\\Windows\\System32\\defrag.exe"])]
        item = control(judged(self.shot([], [], tasks), {"allowedScheduledTasks": ["\\Vendor\\Backup"]}), "WIN-25")
        self.assertEqual(item["outcome"], "pass")
        self.assertIn("Microsoft papkasida", item["reason"])
        self.assertNotIn(" 0 ta", item["reason"])

    def test_a_system_task_from_a_writable_path_keeps_its_finding_under_any_list(self):
        tasks = [fx.task("Evil", "\\Vendor\\", programs=["C:\\Users\\Public\\e.exe"])]
        result = judged(self.shot([], [], tasks), {"allowedScheduledTasks": ["\\Vendor\\Evil"]})
        self.assertEqual(control(result, "WIN-25")["outcome"], "finding")


class RequiredFeatureTests(unittest.TestCase):
    def test_a_required_tpm_that_is_absent_is_a_finding_and_a_present_one_is_untouched(self):
        result = judged(snapshot(fx.observed("tpm", [])), {"tpmRequired": True})
        self.assertEqual((control(result, "WIN-27")["outcome"], len(policy_findings(result, "WIN-POLICY-TPM"))), ("finding", 1))
        self.assertEqual(control(judged(snapshot(fx.observed("tpm", [])), {"tpmRequired": False, "securityLogMinMB": 1}), "WIN-27")["outcome"], "observed")
        self.assertEqual(control(judged(snapshot(fx.observed("tpm", [fx.tpm_row()])), {"tpmRequired": True}), "WIN-27")["outcome"], "pass")
        self.assertEqual(control(judged(snapshot(fx.failed("tpm", "not_present")), {"tpmRequired": True}), "WIN-27")["outcome"], "not_checked")

    def test_a_required_credential_guard_that_does_not_run_is_a_finding(self):
        off = fx.observed("deviceGuard", [{"VbsStatus": 0, "Running": [], "Configured": []}])
        result = judged(snapshot(off), {"credentialGuardRequired": True})
        self.assertEqual((control(result, "WIN-28")["outcome"], len(policy_findings(result, "WIN-POLICY-CREDENTIAL-GUARD"))), ("finding", 1))
        on = fx.observed("deviceGuard", [{"VbsStatus": 2, "Running": [1], "Configured": [1]}])
        self.assertEqual(control(judged(snapshot(on), {"credentialGuardRequired": True}), "WIN-28")["outcome"], "pass")


class ScreenLockPolicyTests(unittest.TestCase):
    def shot(self, users=(), **values):
        records = [fx.settings(**values)] + ([fx.user_settings(*users)] if users else [])
        return snapshot(*records)

    def locking(self, seconds):
        return [fx.user_row("user", "ScreenSaveActive", "1"), fx.user_row("user", "ScreenSaverIsSecure", "1"), fx.user_row("user", "ScreenSaveTimeOut", str(seconds))]

    def test_a_machine_wide_timeout_within_the_limit_passes_and_beyond_it_is_a_finding(self):
        self.assertEqual(control(judged(self.shot(lock_inactivity=600), {"screenLockMaxSeconds": 900}), "WIN-32")["outcome"], "pass")
        result = judged(self.shot(lock_inactivity=1800), {"screenLockMaxSeconds": 900})
        self.assertEqual((control(result, "WIN-32")["outcome"], len(policy_findings(result, "WIN-POLICY-SCREEN-LOCK"))), ("finding", 1))

    def test_users_alone_never_pass_but_a_user_without_a_lock_is_a_finding(self):
        result = judged(self.shot(self.locking(300)), {"screenLockMaxSeconds": 900})
        self.assertEqual(control(result, "WIN-32")["outcome"], "observed")
        off = [fx.user_row("user", "ScreenSaveActive", "0")]
        self.assertEqual(control(judged(self.shot(off), {"screenLockMaxSeconds": 900}), "WIN-32")["outcome"], "finding")
        self.assertEqual(control(judged(self.shot(self.locking(3600)), {"screenLockMaxSeconds": 900}), "WIN-32")["outcome"], "finding")

    def test_a_long_machine_timeout_with_every_loaded_user_locking_in_time_is_observed(self):
        result = judged(self.shot(self.locking(300), lock_inactivity=1800), {"screenLockMaxSeconds": 900})
        self.assertEqual(control(result, "WIN-32")["outcome"], "observed")

    def test_unreadable_user_values_are_never_a_finding(self):
        denied = [fx.user_row("user", "ScreenSaveActive", None, result=5)]
        self.assertEqual(control(judged(self.shot(denied), {"screenLockMaxSeconds": 900}), "WIN-32")["outcome"], "observed")


class TamperTests(unittest.TestCase):
    def test_a_changed_derived_record_is_never_judged(self):
        shot = snapshot(fx.settings(usb_start=3))
        item = control(shot, "WIN-19")
        item["evidence"]["details"]["state"] = "blocked"
        result = judged(shot, {"usbStoragePolicy": "block"})
        self.assertEqual(control(result, "WIN-19")["outcome"], "observed")
        self.assertNotIn("policyCriterion", control(result, "WIN-19"))

    def test_a_demo_or_import_snapshot_is_not_judged_by_the_live_rules(self):
        shot = snapshot(fx.settings(usb_start=3))
        shot["demo"] = True
        self.assertEqual(control(judged(shot, {"usbStoragePolicy": "block"}), "WIN-19")["outcome"], "observed")


# ---- offline exports -------------------------------------------------------------------------------------------------

GPRESULT = """<?xml version="1.0" encoding="utf-16"?>
<Rsop xmlns="http://www.microsoft.com/GroupPolicy/Rsop">
  <ComputerResults>
    <Name>PC1</Name>
    <GPO><Name>Default Domain Policy</Name><Path><Identifier>{31B2F340-016D-11D2-945F-00C04FB984F9}</Identifier></Path>
      <IsValid>true</IsValid><FilterAllowed>true</FilterAllowed><AccessDenied>false</AccessDenied><Enabled>true</Enabled></GPO>
    <GPO><Name>Kiosk Lockdown</Name><Path><Identifier>{AAAAAAAA-0000-0000-0000-000000000001}</Identifier></Path>
      <IsValid>true</IsValid><FilterAllowed>false</FilterAllowed><AccessDenied>false</AccessDenied><Enabled>true</Enabled></GPO>
    <GPO><Name>Old Policy</Name><IsValid>true</IsValid><FilterAllowed>true</FilterAllowed><AccessDenied>false</AccessDenied><Enabled>false</Enabled></GPO>
  </ComputerResults>
  <UserResults><Name>CORP\\alice</Name>
    <GPO><Name>User Settings</Name><IsValid>true</IsValid><FilterAllowed>true</FilterAllowed><AccessDenied>false</AccessDenied><Enabled>true</Enabled></GPO>
  </UserResults>
</Rsop>"""
AUDIT = ("Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\n"
         "PC1,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3\n"
         "PC1,System,Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},Success,,1\n"
         "PC1,System,File Share,{0CCE9224-69AE-11D9-BED3-505054503030},No Auditing,,0\n")


class GpresultTests(unittest.TestCase):
    def test_applied_and_not_applied_gpos_are_read_by_name_only(self):
        item = evaluate_gpresult(GPRESULT)
        self.assertEqual(item[0:3], ("WIN-20", item[1], "observed"))
        details = item[3]
        self.assertEqual(details["applied"], ["Default Domain Policy"])
        self.assertEqual({row["name"]: row["reason"] for row in details["notApplied"]}, {"Kiosk Lockdown": "filtr", "Old Policy": "o‘chirilgan"})
        self.assertEqual(details["userApplied"], ["User Settings"])
        self.assertNotIn("alice", json.dumps(item))

    def test_a_document_type_declaration_or_entity_is_never_parsed(self):
        bomb = '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><Rsop><ComputerResults><GPO><Name>&b;</Name></GPO></ComputerResults></Rsop>'
        external = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><Rsop><ComputerResults><GPO><Name>&x;</Name></GPO></ComputerResults></Rsop>'
        for text in (bomb, external, '<!doctype html><Rsop/>', '<?xml-stylesheet href="x"?><Rsop><ComputerResults/></Rsop>'):
            self.assertIsNone(parse_gpresult(text))
            self.assertEqual(evaluate_gpresult(text)[2], "not_checked")

    def test_other_or_broken_documents_are_not_results(self):
        for text in (None, 5, "", "   ", "<Rsop>", "<other><ComputerResults><GPO><Name>x</Name></GPO></ComputerResults></other>", "<Rsop><ComputerResults/></Rsop>", "x" * 3_000_000,
                     "<Rsop><UserResults><GPO><Name>x</Name></GPO></UserResults></Rsop>"):
            self.assertEqual(evaluate_gpresult(text)[2], "not_checked", repr(text)[:30])

    def test_a_gpo_with_an_unusable_name_is_skipped_and_many_gpos_are_cut(self):
        many = "<Rsop><ComputerResults>" + "".join(f"<GPO><Name>G{index}</Name><Enabled>true</Enabled><AccessDenied>false</AccessDenied><FilterAllowed>true</FilterAllowed></GPO>" for index in range(520)) + "</ComputerResults></Rsop>"
        details = evaluate_gpresult(many)[3]
        self.assertEqual(details["appliedCount"], 500)
        self.assertFalse(details["listComplete"])
        self.assertEqual(evaluate_gpresult("<Rsop><ComputerResults><GPO><Name></Name></GPO></ComputerResults></Rsop>")[2], "not_checked")

    def test_the_import_stores_the_assessment_and_the_organisation_list_decides(self):
        shot = imported({"gpresultXml": GPRESULT})
        item = named(shot, "WIN-20")
        self.assertEqual((item["assessment"], item["evidence"]["source"], item["evidence"]["method"]), ("observed", "import", "offline_platform_configuration"))
        self.assertEqual(shot["findings"], [])
        passed = named(imported({"gpresultXml": GPRESULT}, {"requiredGpos": ["default domain policy"]}), "WIN-20")
        self.assertEqual((passed["assessment"], passed["policyCriterion"]["policyVersion"]), ("pass", 3))
        missing = named(imported({"gpresultXml": GPRESULT}, {"requiredGpos": ["Default Domain Policy", "Kiosk Lockdown"]}), "WIN-20")
        self.assertEqual(missing["assessment"], "finding")
        self.assertIn("Kiosk Lockdown", missing["reason"])


class AuditPolicyTests(unittest.TestCase):
    def test_the_csv_is_read_by_subcategory_and_guid_only(self):
        item = evaluate_audit_policy(AUDIT)
        self.assertEqual((item[0], item[2], item[3]["subcategoryCount"], item[3]["auditedCount"]), ("WIN-21", "observed", 3, 2))
        self.assertNotIn("PC1", json.dumps(item))

    def test_damaged_files_are_not_results(self):
        header = AUDIT.splitlines()[0]
        for text in (None, "", "a,b\n1,2\n", header + "\nPC1,System,Logon,{not-a-guid},x,,3\n", header + "\nPC1,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},x,,7\n",
                     header + "\nPC1,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},x,,3\nPC1,System,Logon2,{0CCE9215-69AE-11D9-BED3-505054503030},x,,3\n",
                     header + "\nPC1,User,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},x,,3\n", "x" * 300_000):
            self.assertEqual(evaluate_audit_policy(text)[2], "not_checked", repr(text)[:40])

    def test_required_settings_are_minimums_and_a_missing_subcategory_is_not_a_pass(self):
        rules = {"requiredAuditSettings": ["Logon=Success and Failure", "Process Creation=Success"]}
        self.assertEqual(named(imported({"auditPolicyCsv": AUDIT}, rules), "WIN-21")["assessment"], "pass")
        stronger = {"requiredAuditSettings": ["Process Creation=Success and Failure"]}
        result = named(imported({"auditPolicyCsv": AUDIT}, stronger), "WIN-21")
        self.assertEqual(result["assessment"], "finding")
        self.assertIn("Process Creation", result["reason"])
        missing = named(imported({"auditPolicyCsv": AUDIT}, {"requiredAuditSettings": ["Registry=Success"]}), "WIN-21")
        self.assertEqual(missing["assessment"], "not_checked")
        by_guid = named(imported({"auditPolicyCsv": AUDIT}, {"requiredAuditSettings": ["{0CCE9215-69AE-11D9-BED3-505054503030}=Failure"]}), "WIN-21")
        self.assertEqual(by_guid["assessment"], "pass")
        self.assertEqual(named(imported({"auditPolicyCsv": AUDIT}), "WIN-21")["assessment"], "observed")


class LapsAndBackupTests(unittest.TestCase):
    def test_the_attribute_decides_and_a_password_field_is_refused(self):
        fresh = evaluate_laps({"passwordExpirationTimePresent": True, "expiresUtc": "2026-12-20T08:00:00Z", "collectedAtUtc": "2026-12-09T08:00:00Z"})
        self.assertEqual((fresh[2], fresh[3]["expiryCompared"]), ("pass", True))
        self.assertEqual(evaluate_laps({"passwordExpirationTimePresent": False})[2], "finding")
        overdue = evaluate_laps({"passwordExpirationTimePresent": True, "expiresUtc": "2026-11-01T00:00:00Z", "collectedAtUtc": "2026-12-01T00:00:00Z"})
        self.assertEqual((overdue[2], overdue[3]["overdueDays"]), ("finding", 30))
        for value in (None, [], {}, {"passwordExpirationTimePresent": "yes"}, {"passwordExpirationTimePresent": 1}):
            self.assertEqual(evaluate_laps(value)[2], "not_checked", repr(value))
        refused = evaluate_laps({"passwordExpirationTimePresent": True, "msLAPS-Password": "{\"p\":\"hunter2\"}"})
        self.assertEqual((refused[2], refused[3]), ("not_checked", {}))
        self.assertNotIn("hunter2", json.dumps(refused))

    def test_the_attribute_alone_is_not_a_pass_without_an_expiry_that_was_compared(self):
        # Present attribute, but the expiry and/or the moment of collection are missing: the password may be long overdue, so nothing is passed.
        for value in ({"passwordExpirationTimePresent": True},
                      {"passwordExpirationTimePresent": True, "expiresUtc": "2026-12-20T08:00:00Z"},
                      {"passwordExpirationTimePresent": True, "collectedAtUtc": "2026-12-09T08:00:00Z"},
                      {"passwordExpirationTimePresent": True, "expiresUtc": None, "collectedAtUtc": None}):
            item = evaluate_laps(value)
            self.assertEqual(item[2], "observed", value)
            self.assertFalse(item[3]["expiryCompared"], value)
            self.assertIn("O‘tdi deb belgilanmadi", item[4])
        # An absent attribute is a finding whatever the time fields say (they are not needed).
        self.assertEqual(evaluate_laps({"passwordExpirationTimePresent": False})[2], "finding")

    def test_a_damaged_time_field_makes_the_whole_laps_section_unusable(self):
        good = {"passwordExpirationTimePresent": True, "expiresUtc": "2026-12-20T08:00:00Z", "collectedAtUtc": "2026-12-09T08:00:00Z"}
        for field in ("expiresUtc", "collectedAtUtc"):
            for bad in ("garbage", "", "2026-12-20", "2026-13-40T00:00:00Z", "2026-12-20T08:00:00", 5, True, ["2026-12-20T08:00:00Z"], {"a": 1}):
                for present in (True, False):
                    item = evaluate_laps({**good, "passwordExpirationTimePresent": present, field: bad})
                    self.assertEqual((item[2], item[3]), ("not_checked", {}), (field, bad, present))
                    self.assertIn(field, item[4])
        # Both damaged: both fields are named. A damaged expiry is not rescued by a valid collection time (and the other way round).
        both = evaluate_laps({**good, "expiresUtc": "x", "collectedAtUtc": "y"})
        self.assertEqual(both[2], "not_checked")
        self.assertIn("expiresUtc", both[4])
        self.assertIn("collectedAtUtc", both[4])
        # The same through the import path: the stored check is not_checked and no finding or pass is created.
        for bad in ({**good, "expiresUtc": "garbage"}, {**good, "collectedAtUtc": "garbage"}):
            shot = imported({"laps": bad})
            self.assertEqual(named(shot, "WIN-29")["assessment"], "not_checked")
            self.assertEqual(shot["findings"], [])
        self.assertEqual(named(imported({"laps": good}), "WIN-29")["assessment"], "pass")
        self.assertEqual(named(imported({"laps": {"passwordExpirationTimePresent": True}}), "WIN-29")["assessment"], "observed")

    def test_the_expiry_is_compared_with_the_moment_of_collection_not_with_today(self):
        # The expiry equal to the collection moment is not yet overdue; one second earlier is.
        edge = {"passwordExpirationTimePresent": True, "expiresUtc": "2026-12-09T08:00:00Z", "collectedAtUtc": "2026-12-09T08:00:00Z"}
        self.assertEqual(evaluate_laps(edge)[2], "pass")
        self.assertEqual(evaluate_laps({**edge, "expiresUtc": "2026-12-09T07:59:59Z"})[2], "finding")
        # An offset is honoured: 10:00+05:00 is 05:00Z, earlier than 06:00Z.
        self.assertEqual(evaluate_laps({**edge, "expiresUtc": "2026-12-09T10:00:00+05:00", "collectedAtUtc": "2026-12-09T06:00:00Z"})[2], "finding")

    def test_the_stored_import_never_carries_a_password(self):
        shot = imported({"laps": {"passwordExpirationTimePresent": True, "Password": "hunter2"}})
        self.assertNotIn("hunter2", json.dumps(shot))
        self.assertEqual(named(shot, "WIN-29")["assessment"], "not_checked")

    def test_backup_age_comes_from_the_file_and_the_policy_limit(self):
        evidence = {"tool": "Windows Server Backup", "lastSuccessfulBackupUtc": "2026-12-01T02:00:00Z", "collectedAtUtc": "2026-12-09T08:00:00Z"}
        item = evaluate_backup(evidence)
        self.assertEqual((item[2], item[3]["ageDays"]), ("observed", 8))
        self.assertEqual(named(imported({"backup": evidence}), "WIN-30")["assessment"], "observed")
        self.assertEqual(named(imported({"backup": evidence}, {"backupMaxAgeDays": 14}), "WIN-30")["assessment"], "pass")
        self.assertEqual(named(imported({"backup": evidence}, {"backupMaxAgeDays": 7}), "WIN-30")["assessment"], "finding")

    def test_a_bad_backup_file_is_never_a_result(self):
        good = {"tool": "Veeam", "lastSuccessfulBackupUtc": "2026-12-01T02:00:00Z", "collectedAtUtc": "2026-12-09T08:00:00Z"}
        for bad in (None, [], {}, {**good, "tool": ""}, {**good, "tool": "x" * 65}, {**good, "lastSuccessfulBackupUtc": "yesterday"}, {**good, "collectedAtUtc": "2026-11-01T00:00:00Z"},
                    {**good, "lastSuccessfulBackupUtc": "2026-12-09"}):
            self.assertEqual(evaluate_backup(bad)[2], "not_checked", repr(bad)[:40])
        self.assertEqual(named(imported({"backup": {**good, "collectedAtUtc": "x"}}, {"backupMaxAgeDays": 7}), "WIN-30")["assessment"], "not_checked")

    def test_a_live_snapshot_is_not_touched_by_the_import_rules(self):
        result = judged(snapshot(fx.settings()), {"backupMaxAgeDays": 7, "requiredGpos": ["x"], "requiredAuditSettings": ["Logon=Success"]})
        self.assertEqual(control(result, "WIN-30")["outcome"], "not_checked")


if __name__ == "__main__":
    unittest.main()
