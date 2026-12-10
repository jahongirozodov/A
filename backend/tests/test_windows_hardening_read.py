"""The read-only collection of the Windows hardening passes: constant scripts, the registry allow-list, row cleaning and completeness."""
from __future__ import annotations

import base64
import json
import re
import unittest

from backend.arkon.windows_hardening_read import (HARDENING_SCRIPTS, HARDENING_TITLES, OPTIONAL_RAW_IDS, RAW_IDS, ROW_LIMIT, hardening_pass,
                                                  interpret_hardening_records, program_path)
from backend.arkon.windows_hardening_scripts import (CLASS_KEYS, MACHINE_KEYS, SETTINGS, SETTINGS_KEYS, USER_SID, WINDOWS_CLASSES_SCRIPT, WINDOWS_SETTINGS_SCRIPT)
from backend.tests import windows_fixtures as fx

CREDENTIAL = {"username": "audit-user", "password": "Sup3r-Secret-Value"}


def one(*records):
    return fx.by_id(interpret_hardening_records(fx.IP, list(records))["checks"])


class ScriptTests(unittest.TestCase):
    def test_each_script_fits_one_encoded_command(self):
        for name, script, _keys in HARDENING_SCRIPTS:
            encoded = base64.b64encode(script.encode("utf-16le"))
            # The Windows command line is limited to 32767 characters; the executable name and switches need some of it.
            self.assertLess(len(encoded), 30000, name)

    def test_the_scripts_contain_no_write_verb_and_no_credential(self):
        forbidden = re.compile(r"\b(Set|Remove|Clear|Stop|Start|Restart|Enable|Disable|Invoke-Expression|Add-Content|Out-File|New-Item|Import|Export|Register|Unregister)-(?!Cim|Failure)", re.IGNORECASE)
        for _name, script, _keys in HARDENING_SCRIPTS:
            for line in script.splitlines():
                self.assertIsNone(forbidden.search(line), line)
            self.assertNotIn("iex ", script.lower())
            self.assertNotIn("Win32_Product", script)
            self.assertIn("[Console]::In.ReadToEnd()", script)

    def test_cim_methods_are_limited_to_the_registry_getters_and_three_state_getters(self):
        text = WINDOWS_SETTINGS_SCRIPT + WINDOWS_CLASSES_SCRIPT
        calls = re.findall(r"-MethodName\s+(\S+)", text)
        self.assertEqual(sorted(set(calls)), ["$method"])
        self.assertIn("@('GetDWORDValue','GetStringValue','GetExpandedStringValue','EnumKey','EnumValues') -notcontains $method", WINDOWS_SETTINGS_SCRIPT)
        self.assertIn("@('GetEncryptionMethod','IsEnabled','IsActivated') -notcontains $method", WINDOWS_CLASSES_SCRIPT)
        for forbidden in ("GetKeyProtectors", "GetKeyProtectorNumericalPassword", "GetKeyProtectorExternalKey", "SetDWORDValue", "SetStringValue", "CreateKey", "DeleteKey", "DeleteValue"):
            self.assertFalse(forbidden in text, forbidden)

    def test_the_registry_table_is_the_allow_list(self):
        for identifier, (key, value, kind) in SETTINGS.items():
            self.assertIn(key, MACHINE_KEYS, identifier)
            self.assertIn(kind, ("D", "S"))
            self.assertTrue(value)
        self.assertNotIn("SAM", " ".join(MACHINE_KEYS).upper().split("\\"))
        self.assertTrue(all(key.upper().startswith(("SYSTEM\\", "SOFTWARE\\")) for key in MACHINE_KEYS))
        self.assertIn("$allowedKeys -contains $subKey", WINDOWS_SETTINGS_SCRIPT)

    def test_a_user_hive_key_must_be_a_local_sid_and_one_of_two_fixed_keys(self):
        self.assertTrue(re.fullmatch(USER_SID, "S-1-5-21-1-2-3-1001"))
        self.assertFalse(re.fullmatch(USER_SID, "S-1-5-18"))
        self.assertFalse(re.fullmatch(USER_SID, "S-1-5-21-1-2-3-1001_Classes"))
        self.assertIn(r"Control Panel\\Desktop|Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop", WINDOWS_SETTINGS_SCRIPT)

    def test_every_key_a_script_answers_has_a_title_and_a_raw_id(self):
        self.assertEqual(SETTINGS_KEYS | CLASS_KEYS, set(HARDENING_TITLES))
        self.assertEqual(RAW_IDS, {"WIN-" + key.upper() for key in HARDENING_TITLES})
        self.assertTrue(OPTIONAL_RAW_IDS <= RAW_IDS)

    def test_the_credential_is_read_from_stdin_only(self):
        for _name, script, _keys in HARDENING_SCRIPTS:
            self.assertIn("$payload.password", script)
            self.assertNotIn(CREDENTIAL["password"], script)


class ProgramPathTests(unittest.TestCase):
    def test_only_the_program_path_is_kept(self):
        self.assertEqual(program_path('"C:\\Program Files\\Vendor\\a.exe" --token=abc'), ("C:\\Program Files\\Vendor\\a.exe", True))
        self.assertEqual(program_path("C:\\Windows\\System32\\cmd.exe /c secret"), ("C:\\Windows\\System32\\cmd.exe", True))
        self.assertEqual(program_path("C:\\Tools\\run.exe"), ("C:\\Tools\\run.exe", False))
        self.assertEqual(program_path("cmd /c net use z: \\\\h\\s /user:bob P@ss & x.bat"), ("cmd", True))

    def test_a_whole_command_line_inside_one_pair_of_quotes_loses_its_arguments(self):
        # Not valid Windows quoting, but seen in exported lists: the text after the executable name is an argument and may hold a secret.
        self.assertEqual(program_path('"C:\\Tools\\run.exe /key:SECRET"'), ("C:\\Tools\\run.exe", True))
        self.assertEqual(program_path('"C:\\Program Files\\Vendor App\\run.exe --token=abc"'), ("C:\\Program Files\\Vendor App\\run.exe", True))
        self.assertEqual(program_path('"C:\\Program Files\\Vendor App\\run.exe"'), ("C:\\Program Files\\Vendor App\\run.exe", False))
        self.assertEqual(program_path('"C:\\Program Files\\Vendor App\\run.exe" /s'), ("C:\\Program Files\\Vendor App\\run.exe", True))
        row = fx.autorun_key("Updater", '"C:\\Users\\bob\\u.exe --password=hunter2"')
        item = one(fx.observed("autorunKeys", [row]))["WIN-AUTORUNKEYS"]
        self.assertNotIn("hunter2", json.dumps(item))

    def test_unusable_text_gives_no_path(self):
        for value in (None, 5, "", "   ", '"unterminated', "x" * 2000, "a\x00b"):
            self.assertEqual(program_path(value), (None, False), repr(value)[:20])

    def test_a_path_with_spaces_is_kept_whole_only_when_it_is_absolute_without_option_like_pieces(self):
        self.assertEqual(program_path("C:\\Program Files\\Vendor App\\run.exe")[0], "C:\\Program Files\\Vendor App\\run.exe")
        self.assertEqual(program_path("run.exe /silent password=1")[0], "run.exe")


class SettingsRowTests(unittest.TestCase):
    def test_a_complete_answer_is_observed_without_a_reason(self):
        item = one(fx.settings(uac_enableLua=1))["WIN-SETTINGS"]
        self.assertEqual((item["outcome"], item["reason"]), ("observed", ""))
        self.assertFalse(item["evidence"]["details"]["truncated"])
        self.assertEqual(item["evidence"]["details"]["query"], "settings")

    def test_values_out_of_their_type_or_range_are_dropped_and_make_the_list_incomplete(self):
        bad = [{"Id": "uac.enableLua", "Result": 0, "Value": -1}, {"Id": "uac.enableLua", "Result": 0, "Value": True},
               {"Id": "time.type", "Result": 0, "Value": 5}, {"Id": "time.type", "Result": 0, "Value": "x" * 600},
               {"Id": "not.in.table", "Result": 0, "Value": 1}, {"Id": "usb.start", "Result": 99999999, "Value": None}, {"Id": 5, "Result": 0, "Value": 1}]
        item = one(fx.observed("settings", bad))["WIN-SETTINGS"]
        self.assertEqual(item["evidence"]["details"]["records"], [])
        self.assertIn("yaroqsiz", item["reason"])

    def test_a_repeated_row_makes_the_list_incomplete(self):
        rows = [fx.setting("usb.start", 3), fx.setting("usb.start", 4)]
        self.assertIn("takrorlangan", one(fx.observed("settings", rows))["WIN-SETTINGS"]["reason"])

    def test_a_truncated_or_unconfirmed_list_has_a_reason(self):
        self.assertIn("kesilgan", one(fx.observed("settings", [fx.setting("usb.start", 3)], truncated=True))["WIN-SETTINGS"]["reason"])
        self.assertIn("tasdiqlanmagan", one({"key": "settings", "status": "observed", "data": [fx.setting("usb.start", 3)]})["WIN-SETTINGS"]["reason"])

    def test_the_row_limit_marks_the_list_cut(self):
        rows = [{"Name": f"T{index}", "Path": "\\V\\", "State": "Ready", "UserId": "SYSTEM", "RunLevel": "Limited", "ActionCount": 1, "Executes": ["C:\\a.exe"]} for index in range(ROW_LIMIT + 3)]
        item = one(fx.observed("scheduledTasks", rows))["WIN-SCHEDULEDTASKS"]
        self.assertEqual(len(item["evidence"]["details"]["records"]), ROW_LIMIT)
        self.assertTrue(item["evidence"]["details"]["truncated"])

    def test_access_denied_and_missing_classes_are_not_a_result(self):
        self.assertEqual(one(fx.failed("tpm", "permission_denied"))["WIN-TPM"]["outcome"], "permission_denied")
        self.assertEqual(one(fx.failed("tpm", "not_present"))["WIN-TPM"]["outcome"], "not_checked")
        self.assertEqual(one(fx.failed("tpm", "error"))["WIN-TPM"]["outcome"], "error")
        self.assertIsNone(one(fx.failed("tpm", "error"))["WIN-TPM"]["evidence"])

    def test_a_key_that_came_twice_gives_one_not_checked_check(self):
        item = one(fx.settings(), fx.settings())["WIN-SETTINGS"]
        self.assertEqual(item["outcome"], "not_checked")

    def test_a_status_of_the_wrong_type_is_an_error_for_that_key_only(self):
        # A list or an object as the status is unhashable: it must not take the whole script's answer down with a TypeError.
        for status in (["observed"], {"a": 1}, 5, None):
            checks = one({"key": "tpm", "status": status, "data": []}, fx.observed("eventLog", []))
            self.assertEqual(checks["WIN-TPM"]["outcome"], "error", status)
            self.assertEqual(checks["WIN-EVENTLOG"]["outcome"], "observed")

    def test_a_non_list_answer_and_unknown_keys_are_ignored_or_not_checked(self):
        self.assertEqual(one({"key": "tpm", "status": "observed", "data": "x"})["WIN-TPM"]["outcome"], "not_checked")
        self.assertEqual(interpret_hardening_records(fx.IP, [{"key": "other", "status": "observed", "data": []}, "x", None])["checks"], [])


class RowCleanerTests(unittest.TestCase):
    def test_autorun_rows_keep_the_program_path_and_a_flag_but_never_the_arguments(self):
        row = fx.autorun_key("Updater", '"C:\\Program Files\\V\\u.exe" --password=hunter2 --server=x')
        item = one(fx.observed("autorunKeys", [row]))["WIN-AUTORUNKEYS"]
        stored = item["evidence"]["details"]["records"][0]
        self.assertEqual(stored, {"Source": "run64", "Name": "Updater", "Type": 1, "Path": "C:\\Program Files\\V\\u.exe", "HasArguments": True})
        self.assertNotIn("hunter2", json.dumps(item))

    def test_task_rows_keep_programs_but_never_arguments_and_reject_bad_shapes(self):
        good = fx.task("Backup", programs=['"C:\\Tools\\b.exe" /key:SECRET', ""])
        bad = [{**good, "Path": "no-slash"}, {**good, "State": "Weird"}, {**good, "ActionCount": -1}, {**good, "Executes": "x"}, {**good, "Executes": [5]},
               {**good, "RunLevel": "Admin"}, {**good, "Name": ""}]
        item = one(fx.observed("scheduledTasks", [good] + bad))["WIN-SCHEDULEDTASKS"]
        records = item["evidence"]["details"]["records"]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["Programs"], ["C:\\Tools\\b.exe", ""])
        self.assertNotIn("SECRET", json.dumps(item))
        self.assertIn("yaroqsiz", item["reason"])

    def test_startup_rows_need_a_name_a_location_and_a_path(self):
        rows = [fx.startup_command("A", "C:\\a.exe /x"), fx.startup_command("", "C:\\a.exe"), fx.startup_command("B", ""), {"Name": "C", "Command": "C:\\c.exe"}]
        item = one(fx.observed("startupCommands", rows))["WIN-STARTUPCOMMANDS"]
        self.assertEqual([row["Name"] for row in item["evidence"]["details"]["records"]], ["A"])

    def test_user_rows_need_a_local_sid_a_known_area_and_value(self):
        rows = [fx.user_row("user", "ScreenSaveTimeOut", "600"), fx.user_row("policy", "ScreenSaverIsSecure", "1"),
                fx.user_row("user", "ScreenSaveTimeOut", "600", sid="S-1-5-18"), fx.user_row("other", "ScreenSaveTimeOut", "1"),
                fx.user_row("user", "Wallpaper", "x"), fx.user_row("user", "ScreenSaveActive", "é" * 3), fx.user_row("user", "ScreenSaveActive", "1" * 40)]
        item = one(fx.user_settings(*rows, users=2))["WIN-USERSETTINGS"]
        self.assertEqual(len(item["evidence"]["details"]["records"]), 2)
        self.assertEqual(item["evidence"]["details"]["users"], 2)

    def test_tpm_device_guard_and_log_rows_reject_wrong_types(self):
        self.assertEqual(len(one(fx.observed("tpm", [fx.tpm_row()]))["WIN-TPM"]["evidence"]["details"]["records"]), 1)
        self.assertEqual(one(fx.observed("tpm", [{**fx.tpm_row(), "IsEnabled": "yes"}]))["WIN-TPM"]["evidence"]["details"]["records"], [])
        guard = one(fx.observed("deviceGuard", [{"VbsStatus": 2, "Running": [1, 2], "Configured": [1]}, {"VbsStatus": "x", "Running": [], "Configured": []},
                                                {"VbsStatus": 1, "Running": [300], "Configured": []}]))["WIN-DEVICEGUARD"]
        self.assertEqual(len(guard["evidence"]["details"]["records"]), 1)
        log = one(fx.observed("eventLog", [{"LogfileName": "Security", "MaxFileSize": 20971520, "OverWritePolicy": "WhenNeeded", "OverWriteOutDated": 0},
                                           {"LogfileName": "Security2", "MaxFileSize": 0, "OverWritePolicy": "WhenNeeded", "OverWriteOutDated": 0},
                                           {"LogfileName": "Security3", "MaxFileSize": 10, "OverWritePolicy": "Other", "OverWriteOutDated": 0}]))["WIN-EVENTLOG"]
        self.assertEqual([row["LogfileName"] for row in log["evidence"]["details"]["records"]], ["Security"])

    def test_bitlocker_rows_hold_a_method_number_and_no_key_material(self):
        rows = [{"DriveLetter": "C:", "Result": 0, "Method": 7}, {"DriveLetter": "D:", "Result": 5, "Method": None}, {"DriveLetter": "E:", "Result": 0, "Method": "XtsAes"},
                {"DriveLetter": "F:", "Result": 0, "Method": 7, "KeyProtector": "SECRET", "RecoveryPassword": "111111-222222"}]
        item = one(fx.observed("bitlockerMethod", rows))["WIN-BITLOCKERMETHOD"]
        text = json.dumps(item)
        self.assertEqual([row["DriveLetter"] for row in item["evidence"]["details"]["records"]], ["C:", "D:", "F:"])
        self.assertNotIn("SECRET", text)
        self.assertNotIn("111111", text)

    def test_gpo_and_clock_and_netbios_and_shadow_rows(self):
        gpo = one(fx.observed("gpo", [{"Name": "Default Domain Policy", "Guid": "{31B2F340-016D-11D2-945F-00C04FB984F9}", "Enabled": True, "AccessDenied": False, "FilterAllowed": True, "Version": 7},
                                      {"Name": "", "Guid": "", "Enabled": True, "AccessDenied": False, "FilterAllowed": True, "Version": 1}]))["WIN-GPO"]
        self.assertEqual(len(gpo["evidence"]["details"]["records"]), 1)
        clock = one(fx.observed("clock", [{"RemoteUtc": "2026-12-09T10:00:00.0000000Z", "ProbeStartUtc": "2026-12-09T10:00:00.0000000Z", "ProbeEndUtc": "2026-12-09T10:00:00.5000000Z"}]))["WIN-CLOCK"]
        self.assertEqual(clock["reason"], "")
        self.assertEqual(one(fx.observed("clock", [{"RemoteUtc": "x", "ProbeStartUtc": "y", "ProbeEndUtc": "z"}]))["WIN-CLOCK"]["evidence"]["details"]["records"], [])
        netbios = one(fx.observed("netbios", [{"Index": 1, "Description": "Ethernet", "TcpipNetbiosOptions": 2, "DHCPEnabled": True}, {"Index": 2, "Description": "x", "TcpipNetbiosOptions": 9, "DHCPEnabled": True}]))["WIN-NETBIOS"]
        self.assertEqual(len(netbios["evidence"]["details"]["records"]), 1)
        shadow = one(fx.observed("shadowCopies", [{"InstallDate": "/Date(1700000000000)/", "VolumeName": "\\\\?\\Volume{abc}\\"}, {"InstallDate": "", "VolumeName": ""}]))["WIN-SHADOWCOPIES"]
        self.assertEqual(len(shadow["evidence"]["details"]["records"]), 1)

    def test_stored_evidence_has_no_secret_word(self):
        records = [fx.settings(laps_gpoBackup=2), fx.observed("scheduledTasks", [fx.task("T")]), fx.observed("autorunKeys", [fx.autorun_key("A", "C:\\a.exe")])]
        text = json.dumps(interpret_hardening_records(fx.IP, records))
        for word in ("password", "Password", "recovery", "KeyProtector"):
            self.assertNotIn(word, text)


class PassRunnerTests(unittest.TestCase):
    def run_pass(self, answers, gate=lambda: True):
        calls = []

        def run_process(script, request, timeout, credential):
            calls.append((script, dict(request)))
            return answers[len(calls) - 1]

        return hardening_pass(fx.IP, {"ip": fx.IP, "port": 5986, "username": "u", "password": "p"}, 15.0, CREDENTIAL, gate, run_process), calls

    def test_two_scripts_run_in_order_each_with_its_own_budget(self):
        settings = ({"connected": True, "records": [fx.settings(uac_enableLua=1)]}, None, "")
        classes = ({"connected": True, "records": [fx.observed("tpm", [fx.tpm_row()])]}, None, "")
        result, calls = self.run_pass([settings, classes])
        self.assertEqual([script for script, _ in calls], [WINDOWS_SETTINGS_SCRIPT, WINDOWS_CLASSES_SCRIPT])
        self.assertTrue(all(request["budgetSeconds"] >= 3 for _script, request in calls))
        self.assertEqual({item["id"] for item in result["checks"]}, {"WIN-SETTINGS", "WIN-TPM"})
        self.assertEqual(result["limitations"], [])

    def test_a_script_cannot_smuggle_keys_of_the_other_script(self):
        settings = ({"connected": True, "records": [fx.settings(), fx.observed("tpm", [fx.tpm_row()])]}, None, "")
        classes = ({"connected": True, "records": [fx.observed("tpm", [fx.tpm_row(enabled=False)])]}, None, "")
        result, _calls = self.run_pass([settings, classes])
        tpm = fx.by_id(result["checks"])["WIN-TPM"]
        self.assertFalse(tpm["evidence"]["details"]["records"][0]["IsEnabled"] is True)

    def test_a_failed_script_becomes_one_honest_check_and_the_other_still_runs(self):
        failed = (None, "permission_denied", "Ruxsat yo‘q.")
        classes = ({"connected": True, "records": [fx.observed("tpm", [fx.tpm_row()])]}, None, "")
        result, calls = self.run_pass([failed, classes])
        checks = fx.by_id(result["checks"])
        self.assertEqual(checks["WIN-HARDENING-SETTINGS"]["outcome"], "permission_denied")
        self.assertEqual(checks["WIN-TPM"]["outcome"], "observed")
        self.assertEqual(len(calls), 2)
        self.assertTrue(result["limitations"])

    def test_a_disconnected_or_malformed_answer_is_an_error_not_a_result(self):
        for answer in ({"connected": False, "records": []}, {"connected": True}, [1, 2], {"connected": True, "records": "x"}):
            with self.subTest(answer=repr(answer)[:30]):
                result, _calls = self.run_pass([(answer, None, ""), (answer, None, "")])
                self.assertEqual({item["outcome"] for item in result["checks"]}, {"error"})

    def test_a_stopped_audit_starts_no_script(self):
        result, calls = self.run_pass([], gate=lambda: False)
        self.assertEqual(calls, [])
        self.assertEqual({item["outcome"] for item in result["checks"]}, {"not_checked"})

    def test_an_empty_answer_is_a_limitation(self):
        empty = ({"connected": True, "records": []}, None, "")
        result, _calls = self.run_pass([empty, empty])
        self.assertEqual(result["checks"], [])
        self.assertEqual(len(result["limitations"]), 2)

    def test_the_password_never_reaches_a_stored_check(self):
        settings = ({"connected": True, "records": [fx.settings()]}, None, "")
        result, calls = self.run_pass([settings, settings])
        self.assertNotIn("Sup3r-Secret-Value", json.dumps(result))
        self.assertTrue(all("Sup3r-Secret-Value" not in script for script, _ in calls))


if __name__ == "__main__":
    unittest.main()
