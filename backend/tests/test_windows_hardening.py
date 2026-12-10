"""WIN-18 ... WIN-33 judged from stored Windows evidence: positive, negative, unknown or incomplete, and access-denied cases."""
from __future__ import annotations

from datetime import date
import json
import unittest

from backend.arkon.windows_controls import DERIVED_METHOD
from backend.arkon.windows_hardening import HARDENING_CONTROL_IDS, hardening_checks, user_writable
from backend.arkon.windows_knowledge import WindowsRecords
from backend.tests import windows_fixtures as fx
from backend.tests.test_windows_derived import Pinned

TODAY = date(2026, 12, 9)
SERVICE_RULES = [
    {"kind": "windows-service", "serviceName": "RemoteRegistry", "classification": "dangerous", "severity": "O‘rta", "rationale": "Reyestrni masofadan o‘qishga imkon beradi.", "source": "Fixture services 1"},
    {"kind": "windows-service", "serviceName": "Fax", "classification": "unnecessary", "severity": "Past", "rationale": "Faks xizmati ofis kompyuterida kerak emas.", "source": "Fixture services 1"},
]


def service(name, mode="Auto", state="Running"):
    return {"Name": name, "DisplayName": name, "StartMode": mode, "State": state}


def derive(*hardening, base=None, knowledge=None):
    checks = fx.device_checks(base, ()) + fx.hardening_checks_for(*hardening)
    results, findings = hardening_checks(fx.IP, checks, knowledge, TODAY)
    return fx.by_id(results), findings, checks


def with_bitlocker(rows, failed=None):
    records = fx.base_records()
    records.append(fx.failed("bitlocker", failed) if failed else fx.observed("bitlocker", rows))
    return records


class ApplicabilityTests(unittest.TestCase):
    def test_a_device_without_windows_evidence_has_no_hardening_control(self):
        self.assertEqual(hardening_checks(fx.IP, [], None, TODAY), ([], []))
        self.assertEqual(hardening_checks(fx.IP, [{"id": "TCP-22", "outcome": "observed"}], None, TODAY), ([], []))

    def test_every_control_is_reported_and_none_passes_without_evidence(self):
        derived, findings, _checks = derive()
        self.assertEqual(set(derived), set(HARDENING_CONTROL_IDS))
        self.assertEqual(len(HARDENING_CONTROL_IDS), 16)
        self.assertEqual(findings, [])
        for identifier, item in derived.items():
            self.assertNotIn(item["outcome"], ("pass", "finding"), identifier)
            self.assertEqual(item["port"], 0)

    def test_a_derived_check_names_its_sources_by_sha256(self):
        first, second = fx.bitlocker_pair()
        derived, _findings, checks = derive(*second, base=fx.base_records() + [first])
        proof = derived["WIN-18"]["evidence"]
        self.assertEqual(proof["method"], DERIVED_METHOD)
        refs = {ref["checkId"]: ref["sha256"] for ref in proof["details"]["sources"]}
        self.assertEqual(set(refs), {"WIN-BITLOCKER", "WIN-BITLOCKERMETHOD", "WIN-SYSTEMDRIVE"})
        for check in checks:
            if check["id"] in refs:
                self.assertEqual(check["evidence"]["sha256"], refs[check["id"]])

    def test_a_damaged_stored_check_leaves_the_control_without_a_verdict(self):
        checks = fx.device_checks(None, ()) + fx.hardening_checks_for(fx.settings(uac_enableLua=1, uac_adminPrompt=2))
        for item in checks:
            if item["id"] == "WIN-SETTINGS":
                item["evidence"]["details"]["records"] = [None]
        results, _findings = hardening_checks(fx.IP, checks, None, TODAY)
        self.assertEqual(fx.by_id(results)["WIN-22"]["outcome"], "not_checked")


class BitLockerTests(unittest.TestCase):
    def verdict(self, **options):
        first, second = fx.bitlocker_pair(**options)
        derived, findings, _checks = derive(*second, base=fx.base_records() + [first])
        return derived["WIN-18"], findings

    def test_a_protected_fully_encrypted_system_volume_with_a_strong_method_passes(self):
        for method in (3, 4, 6, 7):
            item, findings = self.verdict(method=method)
            self.assertEqual(item["outcome"], "pass", method)
            self.assertEqual(findings, [])
        self.assertFalse(item["evidence"]["details"]["keysRead"])

    def test_an_unprotected_system_volume_is_a_finding(self):
        item, findings = self.verdict(protection=0, conversion=0, method=0)
        self.assertEqual(item["outcome"], "finding")
        self.assertEqual([record["checkId"] for record in findings], ["WIN-18"])
        suspended, _ = self.verdict(protection=0, conversion=1)
        self.assertEqual(suspended["outcome"], "finding")

    def test_unclear_states_and_methods_never_pass(self):
        for options in ({"method": 5}, {"method": 1}, {"method": 2}, {"method": 0}, {"conversion": 2}, {"conversion": 4}, {"protection": 2}):
            with self.subTest(options=options):
                item, findings = self.verdict(**options)
                self.assertEqual(item["outcome"], "observed")
                self.assertEqual(findings, [])

    def test_a_method_that_could_not_be_read_never_passes(self):
        first, _second = fx.bitlocker_pair()
        methods = fx.observed("bitlockerMethod", [{"DriveLetter": "C:", "Result": 5, "Method": None}])
        derived, _findings, _checks = derive(methods, fx.observed("systemDrive", [{"SystemDrive": "C:"}]), base=fx.base_records() + [first])
        self.assertEqual(derived["WIN-18"]["outcome"], "observed")
        derived, _findings, _checks = derive(fx.observed("systemDrive", [{"SystemDrive": "C:"}]), base=fx.base_records() + [first])
        self.assertEqual(derived["WIN-18"]["outcome"], "observed")

    def test_an_unknown_system_drive_or_a_volume_missing_from_the_list_is_not_judged(self):
        first, second = fx.bitlocker_pair()
        derived, _f, _c = derive(second[0], base=fx.base_records() + [first])
        self.assertEqual(derived["WIN-18"]["outcome"], "observed")
        derived, _f, _c = derive(*second, base=fx.base_records() + [fx.observed("bitlocker", [fx.volume("D:")])])
        self.assertEqual(derived["WIN-18"]["outcome"], "not_checked")

    def test_a_truncated_list_does_not_pass(self):
        first, second = fx.bitlocker_pair()
        truncated = fx.observed("bitlocker", first["data"], truncated=True)
        derived, _f, _c = derive(*second, base=fx.base_records() + [truncated])
        self.assertEqual(derived["WIN-18"]["outcome"], "observed")

    def test_access_denied_and_a_missing_class_are_not_a_pass(self):
        derived, _f, _c = derive(base=with_bitlocker([], failed="permission_denied"))
        self.assertEqual(derived["WIN-18"]["outcome"], "permission_denied")
        derived, _f, _c = derive(base=with_bitlocker([], failed="error"))
        self.assertEqual(derived["WIN-18"]["outcome"], "error")
        derived, _f, _c = derive()
        self.assertEqual(derived["WIN-18"]["outcome"], "not_checked")

    def test_no_key_material_reaches_the_evidence(self):
        first, second = fx.bitlocker_pair()
        second[0]["data"][0].update(KeyProtector="SECRET-PROTECTOR", RecoveryPassword="111111-222222")
        derived, _f, checks = derive(*second, base=fx.base_records() + [first])
        text = json.dumps([derived, checks])
        for word in ("SECRET-PROTECTOR", "111111", "RecoveryPassword"):
            self.assertNotIn(word, text)


class UsbTests(unittest.TestCase):
    def state(self, **values):
        derived, _findings, _checks = derive(fx.settings(**values))
        item = derived["WIN-19"]
        self.assertEqual(item["outcome"], "observed")
        return item["evidence"]["details"]["state"], item["evidence"]["details"]["exact"]

    def test_the_states_come_from_the_usbstor_start_value_and_the_restriction_policies(self):
        self.assertEqual(self.state(usb_start=4), ("blocked", True))
        self.assertEqual(self.state(usb_start=3, usb_denyAll=1), ("blocked", True))
        self.assertEqual(self.state(usb_start=3, usb_denyRead=1), ("blocked", True))
        self.assertEqual(self.state(usb_start=3, usb_denyWrite=1), ("readOnly", True))
        self.assertEqual(self.state(usb_start=3, usb_writeProtect=1), ("readOnly", True))
        self.assertEqual(self.state(usb_start=3), ("allowed", True))

    def test_a_value_that_could_not_be_read_makes_the_state_unknown_or_inexact(self):
        self.assertEqual(self.state(usb_start=3, usb_denyAll=fx.DENIED), ("unknown", False))
        self.assertEqual(self.state(usb_start=fx.DENIED), ("unknown", False))
        self.assertEqual(self.state(), ("unknown", False))
        self.assertEqual(self.state(usb_start=9), ("unknown", False))
        self.assertEqual(self.state(usb_start=3, usb_denyWrite=1, usb_denyAll=fx.DENIED), ("readOnly", False))

    def test_without_a_policy_the_control_only_observes(self):
        derived, findings, _c = derive(fx.settings(usb_start=3))
        self.assertEqual(derived["WIN-19"]["outcome"], "observed")
        self.assertEqual(findings, [])

    def test_a_missing_or_failed_registry_read_gives_no_verdict(self):
        derived, _f, _c = derive(fx.failed("settings", "permission_denied"))
        self.assertEqual(derived["WIN-19"]["outcome"], "permission_denied")
        derived, _f, _c = derive(fx.failed("settings", "error"))
        self.assertEqual(derived["WIN-19"]["outcome"], "error")


class GroupPolicyTests(unittest.TestCase):
    GPO = {"Name": "Default Domain Policy", "Guid": "{31B2F340-016D-11D2-945F-00C04FB984F9}", "Enabled": True, "AccessDenied": False, "FilterAllowed": True, "Version": 7}

    def test_applied_and_not_applied_gpos_are_listed_but_never_judged_without_a_policy(self):
        blocked = {**self.GPO, "Name": "Kiosk", "Guid": "{AAAAAAAA-0000-0000-0000-000000000001}", "FilterAllowed": False}
        derived, findings, _c = derive(fx.observed("gpo", [self.GPO, blocked]))
        item = derived["WIN-20"]
        self.assertEqual(item["outcome"], "observed")
        details = item["evidence"]["details"]
        self.assertEqual((details["applied"], details["denied"], details["origin"]), (["Default Domain Policy"], ["Kiosk"], "rsop"))
        self.assertEqual(findings, [])

    def test_an_empty_or_incomplete_list_is_not_a_result(self):
        derived, _f, _c = derive(fx.observed("gpo", []))
        self.assertEqual(derived["WIN-20"]["outcome"], "not_checked")
        derived, _f, _c = derive(fx.observed("gpo", [self.GPO], truncated=True))
        self.assertFalse(derived["WIN-20"]["evidence"]["details"]["listComplete"])
        derived, _f, _c = derive(fx.failed("gpo", "not_present"))
        self.assertEqual(derived["WIN-20"]["outcome"], "not_checked")
        derived, _f, _c = derive(fx.failed("gpo", "permission_denied"))
        self.assertEqual(derived["WIN-20"]["outcome"], "permission_denied")

    def test_no_credential_or_user_name_is_stored(self):
        text = json.dumps(derive(fx.observed("gpo", [self.GPO]))[0])
        for word in ("password", "Password", "username"):
            self.assertNotIn(word, text)


class SecurityLogTests(unittest.TestCase):
    def row(self, size=20 * 1024 * 1024, policy="WhenNeeded", name="Security"):
        return {"LogfileName": name, "MaxFileSize": size, "OverWritePolicy": policy, "OverWriteOutDated": 0}

    def test_the_log_size_and_overwrite_policy_are_facts_and_no_event_is_read(self):
        derived, findings, _c = derive(fx.observed("eventLog", [self.row()]))
        item = derived["WIN-21"]
        self.assertEqual(item["outcome"], "observed")
        details = item["evidence"]["details"]
        self.assertEqual((details["maxFileSizeMB"], details["overwritePolicy"], details["eventsRead"]), (20, "whenneeded", False))
        self.assertEqual(findings, [])

    def test_a_missing_duplicated_or_incomplete_security_row_is_not_judged(self):
        for records in ([], [self.row(name="Application")], [self.row(), self.row()], [self.row(size=0)]):
            with self.subTest(records=len(records)):
                derived, _f, _c = derive(fx.observed("eventLog", records))
                self.assertEqual(derived["WIN-21"]["outcome"], "not_checked")
        derived, _f, _c = derive(fx.observed("eventLog", [self.row()], truncated=True))
        self.assertEqual(derived["WIN-21"]["outcome"], "not_checked")

    def test_a_failed_read_is_reported_with_its_outcome(self):
        for status, outcome in (("permission_denied", "permission_denied"), ("error", "error"), ("not_present", "not_checked")):
            derived, _f, _c = derive(fx.failed("eventLog", status))
            self.assertEqual(derived["WIN-21"]["outcome"], outcome)


class UacTests(unittest.TestCase):
    def verdict(self, lua, prompt=fx.UNSET):
        derived, findings, _c = derive(fx.settings(uac_enableLua=lua, uac_adminPrompt=prompt))
        return derived["WIN-22"], findings

    def test_enabled_uac_with_a_prompt_passes(self):
        for prompt in (1, 2, 3, 4):
            item, findings = self.verdict(1, prompt)
            self.assertEqual((item["outcome"], findings), ("pass", []), prompt)

    def test_a_disabled_uac_or_a_silent_elevation_is_a_finding(self):
        item, findings = self.verdict(0, 2)
        self.assertEqual((item["outcome"], [record["checkId"] for record in findings]), ("finding", ["WIN-22"]))
        item, findings = self.verdict(1, 0)
        self.assertEqual((item["outcome"], len(findings)), ("finding", 1))

    def test_the_default_prompt_and_unread_values_do_not_pass(self):
        self.assertEqual(self.verdict(1, 5)[0]["outcome"], "observed")
        self.assertEqual(self.verdict(1)[0]["outcome"], "observed")
        self.assertEqual(self.verdict(1, 9)[0]["outcome"], "observed")
        self.assertEqual(self.verdict(fx.UNSET)[0]["outcome"], "not_checked")
        self.assertEqual(self.verdict(7)[0]["outcome"], "not_checked")

    def test_access_denied_is_reported_as_such(self):
        self.assertEqual(self.verdict(fx.DENIED)[0]["outcome"], "permission_denied")
        self.assertEqual(self.verdict(1, fx.DENIED)[0]["outcome"], "permission_denied")


class ServiceTests(unittest.TestCase):
    def verdict(self, services, rules=SERVICE_RULES, truncated=False):
        base = fx.base_records(services=services)
        if truncated:
            base = [fx.observed("services", services, truncated=True) if item["key"] == "services" else item for item in base]
        derived, findings, _c = derive(base=base, knowledge=Pinned(*rules) if rules else None)
        return derived["WIN-23"], findings

    def test_a_running_service_of_the_signed_list_is_a_finding_with_the_list_severity(self):
        item, findings = self.verdict([service("RemoteRegistry"), service("Spooler")])
        self.assertEqual(item["outcome"], "finding")
        self.assertEqual([(record["checkId"], record["severity"]) for record in findings], [("WIN-23", "O‘rta")])
        self.assertEqual(item["evidence"]["details"]["hits"][0]["service"], "RemoteRegistry")
        self.assertEqual(item["evidence"]["details"]["knowledgeSequence"], 7)

    def test_an_auto_start_service_that_is_stopped_is_enabled_too(self):
        item, _f = self.verdict([service("Fax", "Auto", "Stopped")])
        self.assertEqual(item["outcome"], "finding")

    def test_stopped_manual_and_disabled_services_are_not_enabled(self):
        item, findings = self.verdict([service("RemoteRegistry", "Manual", "Stopped"), service("Fax", "Disabled", "Stopped")])
        self.assertEqual((item["outcome"], findings), ("pass", []))

    def test_a_service_in_a_transitional_state_is_unclear_and_blocks_the_pass(self):
        item, _f = self.verdict([service("RemoteRegistry", "Manual", "Start Pending")])
        self.assertEqual(item["outcome"], "observed")
        self.assertEqual(len(item["evidence"]["details"]["unclear"]), 1)

    def test_a_truncated_list_does_not_pass_and_no_signed_list_means_no_judgement(self):
        item, _f = self.verdict([service("Spooler")], truncated=True)
        self.assertEqual(item["outcome"], "observed")
        item, findings = self.verdict([service("RemoteRegistry")], rules=None)
        self.assertEqual((item["outcome"], findings), ("observed", []))
        self.assertFalse(item["evidence"]["details"]["signedListRead"])

    def test_an_empty_service_list_is_never_a_pass(self):
        # A host that returned no service at all has not been read; "no risky service" must not be concluded from it, with or without the signed list.
        for rules in (SERVICE_RULES, None):
            item, findings = self.verdict([], rules=rules)
            self.assertEqual((item["outcome"], findings), ("not_checked", []), rules)
            self.assertIn("bo‘sh", item["reason"])
            self.assertNotEqual(item["outcome"], "pass")
        item, _f = self.verdict([], truncated=True)
        self.assertEqual(item["outcome"], "not_checked")
        # The same list with one benign service is judged as before: the guard only stops the empty answer.
        item, _f = self.verdict([service("Spooler")])
        self.assertEqual(item["outcome"], "pass")

    def test_a_missing_services_read_is_not_a_pass(self):
        derived, _f, _c = derive(base=[fx.failed("services", "permission_denied")] + fx.base_records())
        self.assertIn(derived["WIN-23"]["outcome"], ("permission_denied", "not_checked"))

    def test_the_signed_record_compiler_rejects_bad_records(self):
        records = WindowsRecords()
        for bad in ({**SERVICE_RULES[0], "classification": "evil"}, {**SERVICE_RULES[0], "severity": "Critical"}, {**SERVICE_RULES[0], "extra": 1},
                    {**SERVICE_RULES[0], "serviceName": " padded "}, {**SERVICE_RULES[0], "rationale": ""}, {**SERVICE_RULES[0], "serviceName": ""}):
            with self.assertRaises(ValueError):
                records.add(dict(bad))
        records.add(dict(SERVICE_RULES[0]))
        with self.assertRaises(ValueError):
            records.add(dict(SERVICE_RULES[0]))
        self.assertEqual(records.service_for("remoteregistry")["classification"], "dangerous")
        self.assertIsNone(records.service_for("Spooler"))
        self.assertIsNone(records.service_for(None))


class AutorunAndTaskTests(unittest.TestCase):
    def test_the_path_rule_calls_only_clear_user_writable_places_writable(self):
        for path in ("C:\\Users\\bob\\AppData\\Local\\x.exe", "C:\\Users\\Public\\x.exe", "C:\\Windows\\Temp\\x.exe", "D:\\Temp\\x.exe", "%TEMP%\\x.exe",
                     "C:\\Users\\bob\\Downloads\\x.exe", "%APPDATA%\\Vendor\\x.exe", "C:\\Users\\bob\\Desktop\\x.exe"):
            self.assertTrue(user_writable(path), path)
        for path in ("C:\\Program Files\\Vendor\\x.exe", "C:\\Windows\\System32\\x.exe", "C:\\ProgramData\\Vendor\\x.exe", "x.exe", "relative\\Temp\\x.exe", "", None, "C:\\Users"):
            self.assertFalse(user_writable(path), path)

    def test_dot_dot_segments_are_resolved_before_the_path_is_judged(self):
        self.assertTrue(user_writable("C:\\Program Files\\..\\Users\\bob\\AppData\\x.exe"))
        self.assertTrue(user_writable("C:\\Users\\bob\\AppData\\Local\\..\\Roaming\\x.exe"))
        self.assertFalse(user_writable("C:\\Users\\bob\\AppData\\..\\..\\..\\Windows\\System32\\x.exe"))
        self.assertFalse(user_writable("C:\\Users\\Public\\..\\..\\Program Files\\V\\x.exe"))
        # After an unexpanded variable the real folder cannot be placed, so it is not called writable; the same path without ".." still is.
        self.assertTrue(user_writable("%TEMP%\\x.exe"))
        self.assertFalse(user_writable("%TEMP%\\..\\..\\Windows\\x.exe"))

    def test_a_machine_wide_run_entry_from_a_user_writable_path_is_a_finding(self):
        derived, findings, _c = derive(fx.observed("autorunKeys", [fx.autorun_key("Updater", "C:\\Users\\bob\\AppData\\Roaming\\u.exe --silent")]),
                                       fx.observed("startupCommands", []))
        item = derived["WIN-24"]
        self.assertEqual((item["outcome"], [record["checkId"] for record in findings], findings[0]["confidence"]), ("finding", ["WIN-24"], "suspected"))
        self.assertTrue(item["evidence"]["details"]["entries"][0]["hasArguments"])
        self.assertNotIn("--silent", json.dumps(derived))

    def test_clean_entries_are_observed_never_a_pass(self):
        derived, findings, _c = derive(fx.observed("autorunKeys", [fx.autorun_key("Tool", "C:\\Program Files\\V\\t.exe")]), fx.observed("startupCommands", [fx.startup_command("Tool", "C:\\Program Files\\V\\t.exe")]))
        self.assertEqual((derived["WIN-24"]["outcome"], findings), ("observed", []))
        self.assertEqual(derived["WIN-24"]["evidence"]["details"]["entryCount"], 1)

    def test_a_user_entry_from_the_users_own_folder_is_a_fact_not_a_finding(self):
        derived, findings, _c = derive(fx.observed("autorunKeys", []), fx.observed("startupCommands", [fx.startup_command("OneDrive", "C:\\Users\\bob\\AppData\\Local\\OneDrive\\o.exe", location="HKU\\S-1-5-21-1-2-3-1001\\Run")]))
        self.assertEqual((derived["WIN-24"]["outcome"], findings), ("observed", []))

    def test_an_incomplete_or_missing_source_is_never_complete(self):
        derived, _f, _c = derive(fx.observed("autorunKeys", [], truncated=True))
        self.assertFalse(derived["WIN-24"]["evidence"]["details"]["listComplete"])
        derived, _f, _c = derive(fx.failed("autorunKeys", "permission_denied"), fx.failed("startupCommands", "error"))
        self.assertIn(derived["WIN-24"]["outcome"], ("permission_denied", "error"))
        derived, _f, _c = derive()
        self.assertEqual(derived["WIN-24"]["outcome"], "not_checked")

    def test_a_system_task_from_a_user_writable_path_is_a_finding(self):
        derived, findings, _c = derive(fx.observed("scheduledTasks", [fx.task("Evil", programs=['"C:\\Users\\bob\\AppData\\x.exe" /s'])]))
        self.assertEqual((derived["WIN-25"]["outcome"], [record["checkId"] for record in findings]), ("finding", ["WIN-25"]))
        self.assertEqual(findings[0]["severity"], "Yuqori")

    def test_other_tasks_are_observed_not_passed(self):
        tasks = [fx.task("User task", user="bob", programs=["C:\\Users\\bob\\AppData\\x.exe"]), fx.task("Off", state="Disabled", programs=["C:\\Users\\Public\\x.exe"]),
                 fx.task("Fine", programs=["C:\\Program Files\\V\\x.exe"]), fx.task("Com", programs=[""])]
        derived, findings, _c = derive(fx.observed("scheduledTasks", tasks))
        self.assertEqual((derived["WIN-25"]["outcome"], findings), ("observed", []))
        self.assertEqual(derived["WIN-25"]["evidence"]["details"]["taskCount"], 4)

    def test_task_arguments_are_never_stored(self):
        derived, _f, checks = derive(fx.observed("scheduledTasks", [fx.task("T", programs=['"C:\\Tools\\b.exe" /key:SECRET'])]))
        self.assertNotIn("SECRET", json.dumps([derived, checks]))

    def test_empty_start_up_and_task_lists_are_observed_never_a_pass(self):
        derived, findings, _c = derive(fx.observed("autorunKeys", []), fx.observed("startupCommands", []), fx.observed("scheduledTasks", []))
        for identifier in ("WIN-24", "WIN-25"):
            self.assertEqual(derived[identifier]["outcome"], "observed", identifier)
        self.assertEqual(findings, [])
        self.assertEqual(derived["WIN-24"]["evidence"]["details"]["entryCount"], 0)
        self.assertEqual(derived["WIN-25"]["evidence"]["details"]["taskCount"], 0)

    def test_a_missing_task_class_or_access_denial_is_reported(self):
        for status, outcome in (("permission_denied", "permission_denied"), ("not_present", "not_checked"), ("error", "error")):
            derived, _f, _c = derive(fx.failed("scheduledTasks", status))
            self.assertEqual(derived["WIN-25"]["outcome"], outcome)


class SecureBootTpmGuardTests(unittest.TestCase):
    def test_secure_boot_states(self):
        derived, findings, _c = derive(fx.settings(boot_secureBoot=1))
        self.assertEqual((derived["WIN-26"]["outcome"], findings), ("pass", []))
        derived, findings, _c = derive(fx.settings(boot_secureBoot=0))
        self.assertEqual((derived["WIN-26"]["outcome"], [record["checkId"] for record in findings]), ("finding", ["WIN-26"]))
        for value, outcome in ((fx.UNSET, "not_checked"), (fx.DENIED, "permission_denied"), (2, "not_checked")):
            derived, _f, _c = derive(fx.settings(boot_secureBoot=value))
            self.assertEqual(derived["WIN-26"]["outcome"], outcome, value)

    def tpm(self, *rows, **options):
        derived, findings, _c = derive(fx.observed("tpm", list(rows), **options))
        return derived["WIN-27"], findings

    def test_an_enabled_and_activated_tpm_2_passes(self):
        item, findings = self.tpm(fx.tpm_row())
        self.assertEqual((item["outcome"], findings), ("pass", []))
        self.assertEqual(item["evidence"]["details"]["specMajor"], 2)

    def test_a_disabled_or_inactive_tpm_is_a_finding(self):
        for row in (fx.tpm_row(enabled=False), fx.tpm_row(active=False)):
            item, findings = self.tpm(row)
            self.assertEqual((item["outcome"], [record["checkId"] for record in findings]), ("finding", ["WIN-27"]))

    def test_an_old_or_unreadable_tpm_is_observed_and_no_instance_is_a_fact(self):
        self.assertEqual(self.tpm(fx.tpm_row(spec="1.2, 2, 3"))[0]["outcome"], "observed")
        self.assertEqual(self.tpm({**fx.tpm_row(), "IsEnabledResult": 5})[0]["outcome"], "observed")
        item, _f = self.tpm()
        self.assertEqual((item["outcome"], item["evidence"]["details"]["present"]), ("observed", False))

    def test_two_instances_a_truncated_answer_and_a_missing_class_are_not_judged(self):
        self.assertEqual(self.tpm(fx.tpm_row(), fx.tpm_row(spec="2.0, 1"))[0]["outcome"], "not_checked")
        derived, _f, _c = derive(fx.failed("tpm", "not_present"))
        self.assertEqual(derived["WIN-27"]["outcome"], "not_checked")
        derived, _f, _c = derive(fx.failed("tpm", "permission_denied"))
        self.assertEqual(derived["WIN-27"]["outcome"], "permission_denied")

    def guard(self, running, configured, status=2):
        derived, findings, _c = derive(fx.observed("deviceGuard", [{"VbsStatus": status, "Running": running, "Configured": configured}]))
        return derived["WIN-28"], findings

    def test_credential_guard_states(self):
        self.assertEqual(self.guard([1, 2], [1, 2])[0]["outcome"], "pass")
        item, findings = self.guard([2], [1, 2])
        self.assertEqual((item["outcome"], [record["checkId"] for record in findings]), ("finding", ["WIN-28"]))
        item, findings = self.guard([], [])
        self.assertEqual((item["outcome"], findings), ("observed", []))
        self.assertFalse(item["evidence"]["details"]["credentialGuardRunning"])

    def test_device_guard_unavailable_or_duplicated_is_not_judged(self):
        derived, _f, _c = derive(fx.failed("deviceGuard", "not_present"))
        self.assertEqual(derived["WIN-28"]["outcome"], "not_checked")
        derived, _f, _c = derive(fx.observed("deviceGuard", []))
        self.assertEqual(derived["WIN-28"]["outcome"], "not_checked")
        derived, _f, _c = derive(fx.failed("deviceGuard", "permission_denied"))
        self.assertEqual(derived["WIN-28"]["outcome"], "permission_denied")


class LapsBackupTimeTests(unittest.TestCase):
    def laps(self, base=None, **values):
        derived, findings, _c = derive(fx.settings(**values), base=base)
        return derived["WIN-29"], findings

    def test_a_configured_policy_is_observed_never_a_pass_and_no_password_is_read(self):
        item, findings = self.laps(laps_gpoBackup=2)
        self.assertEqual((item["outcome"], findings), ("observed", []))
        self.assertFalse(item["evidence"]["details"]["passwordRead"])
        self.assertFalse(item["evidence"]["details"]["attributeChecked"])
        self.assertEqual(item["evidence"]["details"]["backupDirectory"], 2)

    def test_the_gpo_value_overrides_the_csp_and_a_higher_value_that_was_not_read_stops_the_search(self):
        item, _f = self.laps(laps_gpoBackup=0, laps_cspBackup=2)
        self.assertEqual(item["outcome"], "finding")
        item, _f = self.laps(laps_gpoBackup=fx.DENIED, laps_cspBackup=2)
        self.assertEqual(item["outcome"], "permission_denied")

    def test_a_policy_that_turns_laps_off_is_a_finding(self):
        item, findings = self.laps(laps_cspBackup=0)
        self.assertEqual((item["outcome"], [record["checkId"] for record in findings]), ("finding", ["WIN-29"]))

    def test_no_policy_on_a_domain_computer_is_a_suspected_finding_and_otherwise_only_observed(self):
        domain = {**fx.COMPUTER_ROW, "PartOfDomain": True, "Domain": "corp.example"}
        base = [fx.observed("computer", [domain]) if item["key"] == "computer" else item for item in fx.base_records()]
        item, findings = self.laps(base=base)
        self.assertEqual((item["outcome"], findings[0]["confidence"]), ("finding", "suspected"))
        item, findings = self.laps()
        self.assertEqual((item["outcome"], findings), ("observed", []))

    def test_the_legacy_policy_and_unreadable_keys(self):
        self.assertEqual(self.laps(laps_legacy=1)[0]["outcome"], "observed")
        self.assertEqual(self.laps(laps_configBackup=fx.DENIED)[0]["outcome"], "permission_denied")
        self.assertEqual(self.laps(laps_gpoBackup=9)[0]["outcome"], "not_checked")

    def test_backup_is_never_decided_by_shadow_copies(self):
        rows = [{"InstallDate": f"/Date({fx.logon_ms(2)})/", "VolumeName": "\\\\?\\Volume{a}\\"}]
        derived, findings, _c = derive(fx.observed("shadowCopies", rows))
        item = derived["WIN-30"]
        self.assertEqual((item["outcome"], findings), ("observed", []))
        self.assertEqual(item["evidence"]["details"]["shadowCopyCount"], 1)
        self.assertIn(item["evidence"]["details"]["newestShadowCopyAgeDays"], (1, 2))
        derived, _f, _c = derive(fx.observed("shadowCopies", []))
        self.assertEqual(derived["WIN-30"]["outcome"], "observed")
        self.assertIn("zaxira yo‘qligining isboti emas", derived["WIN-30"]["reason"])
        derived, _f, _c = derive(fx.failed("shadowCopies", "error"))
        self.assertEqual(derived["WIN-30"]["outcome"], "error")

    def time(self, services, clock=None, **values):
        records = [fx.settings(**values)] + ([clock] if clock else [])
        derived, findings, _c = derive(*records, base=fx.base_records(services=services))
        return derived["WIN-31"], findings

    def test_a_running_time_service_with_a_configured_source_passes(self):
        running = [service("W32Time", "Manual", "Running")]
        self.assertEqual(self.time(running, time_type="NT5DS")[0]["outcome"], "pass")
        self.assertEqual(self.time(running, time_type="NTP", time_server="time.example.org,0x9")[0]["outcome"], "pass")
        self.assertEqual(self.time(running, time_type=fx.UNSET, time_policyType="AllSync")[0]["outcome"], "pass")

    def test_no_source_a_stopped_service_or_an_unknown_type_does_not_pass(self):
        running = [service("W32Time", "Manual", "Running")]
        self.assertEqual(self.time(running, time_type="NTP")[0]["outcome"], "observed")
        self.assertEqual(self.time(running)[0]["outcome"], "observed")
        self.assertEqual(self.time([service("W32Time", "Manual", "Stopped")], time_type="NT5DS")[0]["outcome"], "observed")
        self.assertEqual(self.time([service("Spooler")], time_type="NT5DS")[0]["outcome"], "observed")
        self.assertEqual(self.time(running, time_type="Strange")[0]["outcome"], "observed")

    def test_nosync_a_disabled_service_and_a_stopped_automatic_service_are_findings(self):
        item, findings = self.time([service("W32Time", "Manual", "Running")], time_type="NoSync")
        self.assertEqual((item["outcome"], [record["checkId"] for record in findings]), ("finding", ["WIN-31"]))
        self.assertEqual(self.time([service("W32Time", "Disabled", "Stopped")], time_type="NT5DS")[0]["outcome"], "finding")
        self.assertEqual(self.time([service("W32Time", "Auto", "Stopped")], time_type="NT5DS")[0]["outcome"], "finding")

    def test_the_policy_type_overrides_the_local_one_and_an_unreadable_policy_stops_the_search(self):
        running = [service("W32Time", "Manual", "Running")]
        self.assertEqual(self.time(running, time_type="NT5DS", time_policyType="NoSync")[0]["outcome"], "finding")
        self.assertEqual(self.time(running, time_type="NT5DS", time_policyType=fx.DENIED)[0]["outcome"], "permission_denied")

    def test_the_clock_difference_is_information_and_never_changes_the_verdict(self):
        clock = fx.observed("clock", [{"RemoteUtc": "2026-12-09T10:10:00.0000000Z", "ProbeStartUtc": "2026-12-09T10:00:00.0000000Z", "ProbeEndUtc": "2026-12-09T10:00:01.0000000Z"}])
        item, _f = self.time([service("W32Time", "Manual", "Running")], clock, time_type="NT5DS")
        self.assertEqual(item["outcome"], "pass")
        self.assertGreater(item["evidence"]["details"]["clockSkewSeconds"], 500)
        self.assertIn("Kerberos", item["evidence"]["details"]["clockSkewNote"])
        slow = fx.observed("clock", [{"RemoteUtc": "2026-12-09T10:00:00.0000000Z", "ProbeStartUtc": "2026-12-09T10:00:00.0000000Z", "ProbeEndUtc": "2026-12-09T10:00:30.0000000Z"}])
        self.assertIsNone(self.time([service("W32Time", "Manual", "Running")], slow, time_type="NT5DS")[0]["evidence"]["details"]["clockSkewSeconds"])


class ScreenLockTests(unittest.TestCase):
    def lock(self, rows=(), users=1, **values):
        records = [fx.settings(**values)] + ([fx.user_settings(*rows, users=users)] if rows is not None else [])
        derived, findings, _c = derive(*records)
        return derived["WIN-32"], findings

    def test_machine_and_user_values_are_facts_and_nothing_is_judged_without_a_policy(self):
        rows = [fx.user_row("user", "ScreenSaveActive", "1"), fx.user_row("user", "ScreenSaverIsSecure", "1"), fx.user_row("user", "ScreenSaveTimeOut", "600"),
                fx.user_row("policy", "ScreenSaveActive", None, result=2), fx.user_row("policy", "ScreenSaverIsSecure", None, result=2), fx.user_row("policy", "ScreenSaveTimeOut", None, result=2)]
        item, findings = self.lock(rows, lock_inactivity=900)
        self.assertEqual((item["outcome"], findings), ("observed", []))
        details = item["evidence"]["details"]
        self.assertEqual(details["machineInactivitySeconds"], 900)
        self.assertEqual((details["users"][0]["state"], details["users"][0]["timeoutSeconds"]), ("locks", 600))

    def test_the_policy_copy_of_a_user_value_overrides_the_user_own_value(self):
        rows = [fx.user_row("user", "ScreenSaveActive", "0"), fx.user_row("policy", "ScreenSaveActive", "1"), fx.user_row("policy", "ScreenSaverIsSecure", "1"), fx.user_row("policy", "ScreenSaveTimeOut", "300")]
        self.assertEqual(self.lock(rows)[0]["evidence"]["details"]["users"][0]["state"], "locks")

    def test_user_states_noLock_and_unknown(self):
        off = [fx.user_row("user", "ScreenSaveActive", "0"), fx.user_row("user", "ScreenSaverIsSecure", "1"), fx.user_row("user", "ScreenSaveTimeOut", "600")]
        self.assertEqual(self.lock(off)[0]["evidence"]["details"]["users"][0]["state"], "noLock")
        no_time = [fx.user_row("user", "ScreenSaveActive", "1"), fx.user_row("user", "ScreenSaverIsSecure", "1"), fx.user_row("user", "ScreenSaveTimeOut", None, result=2)]
        self.assertEqual(self.lock(no_time)[0]["evidence"]["details"]["users"][0]["state"], "unknown")
        denied = [fx.user_row("user", "ScreenSaveActive", None, result=5)]
        self.assertEqual(self.lock(denied)[0]["evidence"]["details"]["users"][0]["state"], "unknown")
        weird = [fx.user_row("user", "ScreenSaveActive", "1"), fx.user_row("user", "ScreenSaverIsSecure", "1"), fx.user_row("user", "ScreenSaveTimeOut", "abc")]
        self.assertEqual(self.lock(weird)[0]["evidence"]["details"]["users"][0]["state"], "unknown")

    def test_no_machine_value_and_no_loaded_user_is_not_a_result(self):
        self.assertEqual(self.lock(rows=[])[0]["outcome"], "not_checked")
        self.assertEqual(self.lock(rows=None)[0]["outcome"], "not_checked")

    def test_access_denied_to_the_machine_value_is_reported(self):
        self.assertEqual(self.lock(rows=[], lock_inactivity=fx.DENIED)[0]["outcome"], "permission_denied")


class LegacyProtocolTests(unittest.TestCase):
    SAFE = {"legacy.llmnr": 0, "legacy.smb1Client": 4, "legacy.wpadOff": 1, "legacy.lmCompat": 5,
            **fx.tls("TLS 1.0", "Server", 0), **fx.tls("TLS 1.0", "Client", 0), **fx.tls("TLS 1.1", "Server", 0), **fx.tls("TLS 1.1", "Client", 0)}
    NETBIOS_OFF = [{"Index": 1, "Description": "Ethernet", "TcpipNetbiosOptions": 2, "DHCPEnabled": True}]
    SMB_OFF = {"EnableSMB1Protocol": False, "EnableSMB2Protocol": True, "RequireSecuritySignature": True, "EncryptData": False}

    def verdict(self, values=None, netbios=NETBIOS_OFF, smb=SMB_OFF, **extra):
        base = fx.base_records()
        if smb is not None:
            base.append(fx.observed("smb", [smb]))
        merged = {**self.SAFE, **(values or {})}
        derived, findings, _c = derive(fx.settings_with(merged), *([fx.observed("netbios", netbios)] if netbios is not None else []), base=base)
        return derived["WIN-33"], findings

    def test_everything_explicitly_disabled_passes(self):
        item, findings = self.verdict()
        self.assertEqual((item["outcome"], findings), ("pass", []))
        self.assertTrue(all(row["state"] != "enabled" for row in item["evidence"]["details"]["components"]))

    def test_each_explicitly_enabled_protocol_is_a_finding(self):
        cases = {"SMBv1 server": {"smb": {**self.SMB_OFF, "EnableSMB1Protocol": True}}, "SMBv1 mijoz": {"values": {"legacy.smb1Client": 3}}, "LLMNR": {"values": {"legacy.llmnr": 1}},
                 "NetBIOS": {"netbios": [{**self.NETBIOS_OFF[0], "TcpipNetbiosOptions": 1}]}, "WPAD": {"values": {"legacy.wpadOff": 0}},
                 "NTLMv1": {"values": {"legacy.lmCompat": 1}}, "TLS 1.0": {"values": fx.tls("TLS 1.0", "Server", 1, 0)},
                 "SSL 3.0": {"values": fx.tls("SSL 3.0", "Client", 1)}}
        for name, options in cases.items():
            with self.subTest(name=name):
                item, findings = self.verdict(**options)
                self.assertEqual((item["outcome"], [record["checkId"] for record in findings]), ("finding", ["WIN-33"]), name)

    def test_the_severity_follows_the_worst_enabled_protocol(self):
        self.assertEqual(self.verdict({"legacy.llmnr": 1})[1][0]["severity"], "O‘rta")
        self.assertEqual(self.verdict({"legacy.lmCompat": 0})[1][0]["severity"], "Yuqori")

    def test_defaults_and_unread_values_never_pass_and_never_become_a_finding(self):
        for values in ({"legacy.llmnr": fx.UNSET}, {"legacy.lmCompat": 3}, {"legacy.lmCompat": fx.DENIED}, {"legacy.smb1Client": fx.UNSET}, {"legacy.wpadOff": fx.UNSET},
                       fx.tls("TLS 1.0", "Server", fx.UNSET), fx.tls("TLS 1.1", "Client", 1, 1), {"legacy.lmCompat": 9}):
            with self.subTest(values=list(values)[:1]):
                item, findings = self.verdict(values)
                self.assertEqual((item["outcome"], findings), ("observed", []))

    def test_missing_or_incomplete_sources_never_pass(self):
        self.assertEqual(self.verdict(netbios=None)[0]["outcome"], "observed")
        self.assertEqual(self.verdict(netbios=[])[0]["outcome"], "observed")
        self.assertEqual(self.verdict(smb=None)[0]["outcome"], "observed")
        self.assertEqual(self.verdict(netbios=[{**self.NETBIOS_OFF[0], "TcpipNetbiosOptions": 0}])[0]["outcome"], "observed")

    def test_a_failed_registry_read_gives_no_verdict(self):
        derived, _f, _c = derive(fx.failed("settings", "permission_denied"))
        self.assertEqual(derived["WIN-33"]["outcome"], "permission_denied")


class SecretHygieneTests(unittest.TestCase):
    def test_nothing_stored_for_any_control_carries_a_secret_word(self):
        first, second = fx.bitlocker_pair()
        records = [fx.settings(laps_gpoBackup=2, uac_enableLua=1), fx.observed("scheduledTasks", [fx.task("T", programs=['"C:\\a.exe" /password:hunter2'])]),
                   fx.observed("autorunKeys", [fx.autorun_key("A", "C:\\a.exe --token=hunter2")]), *second]
        derived, findings, _checks = derive(*records, base=fx.base_records() + [first])
        text = json.dumps([derived, findings])
        for word in ("hunter2", "recovery", "RecoveryPassword", "KeyProtector"):
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
