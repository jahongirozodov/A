"""Second read-only Windows pass: script safety, row cleaning and the way it joins the first pass."""
from __future__ import annotations

import base64
import json
import re
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from backend.arkon import collectors
from backend.arkon.windows_extended import EXTENDED_TITLES, ROW_LIMIT, WINDOWS_EXTENDED_SCRIPT, interpret_extended_records
from backend.arkon.windows_hardening_scripts import WINDOWS_CLASSES_SCRIPT, WINDOWS_SETTINGS_SCRIPT
from backend.tests import windows_fixtures as fx

SCRIPT = WINDOWS_EXTENDED_SCRIPT
CREDENTIAL = {"username": "audit-user", "password": "audit-password-value", "port": 5986}


class ScriptSafetyTests(unittest.TestCase):
    def test_the_script_has_no_write_or_dangerous_operation(self):
        for forbidden in ("SetStringValue", "SetDWORDValue", "SetMultiStringValue", "SetExpandedStringValue", "CreateKey", "DeleteKey", "DeleteValue",
                          "Set-CimInstance", "New-CimInstance", "Remove-CimInstance", "Remove-Item", "Set-Item", "Set-Content", "Out-File", "Add-Content",
                          "Win32_Product", "Win32_Process", "Create(", "Terminate", "Invoke-Expression", "iex ", "Start-Process", "Stop-Service", "Start-Service",
                          "Restart-", "Set-Service", "Invoke-WebRequest", "Invoke-RestMethod", "Net.WebClient", "Add-Type", "[Reflection", "Enable-", "Disable-",
                          "GetBinarySecurityDescriptor", "SetSecurityDescriptor", "RecoveryPassword", "GetKeyProtectors", "Get-LocalUser", "Get-Credential"):
            self.assertNotIn(forbidden, SCRIPT, forbidden)
        for verb in re.findall(r"\b([A-Z][a-z]+)-[A-Z][A-Za-z]+", SCRIPT):
            self.assertIn(verb, {"Get", "New", "Remove", "Select", "Add", "Read", "Collect", "Invoke", "ConvertTo", "ConvertFrom", "Where", "ForEach"}, verb)
        self.assertEqual(re.findall(r"\bRemove-[A-Za-z]+", SCRIPT), ["Remove-CimSession"])
        self.assertEqual(set(re.findall(r"\bNew-[A-Za-z]+", SCRIPT)), {"New-Object", "New-CimSessionOption", "New-CimSession"})

    def test_the_only_cim_methods_are_registry_reads_and_share_descriptor_reads(self):
        self.assertEqual(re.findall(r"-MethodName\s+(\$?'?[A-Za-z]+'?)", SCRIPT), ["$method", "'GetSecurityDescriptor'"])
        self.assertIn("@('GetDWORDValue','GetStringValue','EnumKey') -notcontains $method", SCRIPT)
        self.assertEqual(sorted(set(re.findall(r"Read-Registry '([A-Za-z]+)'", SCRIPT))), ["EnumKey", "GetDWORDValue", "GetStringValue"])
        self.assertEqual(re.findall(r"-ClassName '(StdRegProv|Win32_[A-Za-z]+|AntiVirusProduct)'", SCRIPT).count("StdRegProv"), 1)

    def test_the_registry_allow_list_admits_only_the_fixed_keys(self):
        pattern = re.search(r"\$subKey -notmatch '(\^\(.*?\))'\)", SCRIPT).group(1)
        allowed = ["SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{ABC}",
                   "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Tool", "SYSTEM\\CurrentControlSet\\Control\\Terminal Server",
                   "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services"]
        refused = ["SAM\\SAM\\Domains", "SECURITY\\Policy\\Secrets", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\UninstallX", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                   "SYSTEM\\CurrentControlSet\\Control\\Terminal ServerX", "SOFTWARE\\Policies\\Microsoft\\FVE", "SYSTEM\\CurrentControlSet\\Control\\Lsa",
                   "SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services\\Extra", "", "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"]
        for key in allowed:
            self.assertRegex(key, pattern)
        for key in refused:
            self.assertNotRegex(key, pattern, key)
        self.assertIn("[uint32]2147483650", SCRIPT)  # HKEY_LOCAL_MACHINE only

    def test_the_script_takes_credentials_only_from_stdin_and_has_no_secret_reads(self):
        self.assertIn("[Console]::In.ReadToEnd() | ConvertFrom-Json", SCRIPT)
        self.assertIn("-UseSsl", SCRIPT)
        self.assertNotIn("password", SCRIPT.replace("$payload.password", "").lower().replace("convertto-securestring -string ([string]", ""))
        for name in ("Lsa", "SAM", "NTDS", "Hash", "BitLocker", "LAPS", "Protector", "unicodePwd"):
            self.assertNotIn(name, SCRIPT, name)

    def test_the_encoded_command_fits_the_windows_limit_with_room_to_spare(self):
        encoded = base64.b64encode(SCRIPT.encode("utf-16le"))
        self.assertLess(len(encoded), 30000)
        self.assertLess(len(base64.b64encode(collectors.WINDOWS_CIM_SCRIPT.encode("utf-16le"))), 30000)
        self.assertIn(f"$rowLimit = {ROW_LIMIT}", SCRIPT)


class InterpreterTests(unittest.TestCase):
    def interpret(self, *records):
        return interpret_extended_records(fx.IP, list(records))

    def test_each_key_becomes_one_raw_check_with_a_stable_id_and_title(self):
        result = self.interpret(fx.software(fx.software_row("A")), fx.rdp(), fx.admins(fx.member("alice", "S-1-5-21-1-2-3-1001")), fx.share_acl(fx.share("Data", fx.ace(fx.EVERYONE, fx.READ))),
                                fx.observed("antivirus", [{"displayName": "Shield", "productState": 266240, "timestamp": None}]), fx.observed("loginProfiles", [fx.profile("PC1\\alice", 3)]))
        checks = fx.by_id(result["checks"])
        self.assertEqual(set(checks), {"WIN-SOFTWARE", "WIN-RDP", "WIN-LOCALADMINS", "WIN-SHAREACL", "WIN-ANTIVIRUS", "WIN-LOGINPROFILES"})
        self.assertEqual(set(EXTENDED_TITLES), {"software", "rdp", "localAdmins", "shareAcl", "antivirus", "loginProfiles"})
        for item in checks.values():
            self.assertEqual((item["outcome"], item["reason"], item["evidence"]["method"], item["evidence"]["details"]["truncated"]), ("observed", "", "winrm_https_cim", False))
        self.assertEqual(result["inventory"]["softwareCount"], 1)

    def test_a_clean_answer_has_an_empty_reason_and_any_doubt_fills_it(self):
        cases = {
            "truncated": fx.software(fx.software_row("A"), truncated=True),
            "unknown completeness": {"key": "software", "status": "observed", "data": [fx.software_row("A")]},
            "invalid row": fx.software(fx.software_row("A"), {"Hive": "99", "Key": "x", "DisplayName": "B"}),
            "duplicate": fx.software(fx.software_row("A", key="K"), fx.software_row("a", key="k")),
            "read errors": fx.software(fx.software_row("A"), errors=2),
            "control text": fx.software({**fx.software_row("A"), "DisplayName": "A\u0000B"}),
        }
        for name, record in cases.items():
            with self.subTest(name):
                item = self.interpret(record)["checks"][0]
                self.assertEqual(item["outcome"], "observed")
                self.assertTrue(item["reason"])
        self.assertEqual(self.interpret(fx.software(fx.software_row("A")))["checks"][0]["reason"], "")

    def test_failed_answers_keep_their_meaning_and_carry_no_evidence(self):
        for status, outcome in (("permission_denied", "permission_denied"), ("not_present", "not_checked"), ("error", "error"), ("weird", "error")):
            with self.subTest(status=status):
                item = self.interpret(fx.failed("rdp", status))["checks"][0]
                self.assertEqual(item["outcome"], outcome)
                self.assertIsNone(item["evidence"])
        self.assertEqual(self.interpret({"key": "rdp", "status": "observed", "data": "x"})["checks"][0]["outcome"], "not_checked")

    def test_a_key_that_came_twice_gives_one_not_checked_check(self):
        result = self.interpret(fx.rdp(), fx.rdp(deny=1))
        self.assertEqual([item["outcome"] for item in result["checks"]], ["not_checked"])
        self.assertEqual(result["checks"][0]["evidence"]["details"]["recordCount"], 2)

    def test_unknown_keys_and_non_dictionary_records_are_ignored(self):
        result = self.interpret({"key": "other", "status": "observed", "data": []}, {"status": "observed"}, fx.rdp())
        self.assertEqual([item["id"] for item in result["checks"]], ["WIN-RDP"])

    def test_the_row_limit_marks_the_list_cut(self):
        rows = [fx.software_row(f"Tool {index}", key=f"K{index}") for index in range(ROW_LIMIT + 5)]
        item = self.interpret(fx.observed("software", rows, truncated=False, readErrors=0))["checks"][0]
        self.assertTrue(item["evidence"]["details"]["truncated"])
        self.assertEqual(len(item["evidence"]["details"]["records"]), ROW_LIMIT)
        self.assertIn("kesilgan", item["reason"])

    def test_row_cleaners_reject_out_of_range_and_wrong_typed_values(self):
        bad_rdp = [{"Source": "Local", "Name": "fDenyTSConnections", "Result": 0, "Value": -1},
                   {"Source": "Local", "Name": "fDenyTSConnections", "Result": 0, "Value": True},
                   {"Source": "Local", "Name": "Unknown", "Result": 0, "Value": 1},
                   {"Source": "Local", "Name": "SecurityLayer", "Result": 99999999, "Value": None}]
        item = self.interpret(fx.observed("rdp", bad_rdp))["checks"][0]
        self.assertEqual(item["evidence"]["details"]["records"], [])
        bad_acl = [fx.share("Data", fx.ace("not-a-sid", fx.READ)), fx.share("Data2", fx.ace(fx.EVERYONE, -1)), {"Share": "", "Result": 0, "Aces": [], "AceCount": 0}]
        item = self.interpret(fx.share_acl(*bad_acl))["checks"][0]
        self.assertEqual(item["evidence"]["details"]["records"], [])
        item = self.interpret(fx.admins(fx.member("x", "S-9-9"), fx.member("y", "S-1-5-32-544", kind="Win32_Other"), fx.member("z", "S-1-5-32-544", kind="Win32_Group")))["checks"][0]
        self.assertEqual([row["Name"] for row in item["evidence"]["details"]["records"]], ["z"])

    def test_the_stored_evidence_has_no_secret_fields(self):
        text = json.dumps(self.interpret(fx.software(fx.software_row("A")), fx.rdp(), fx.admins(fx.member("alice", "S-1-5-21-1-2-3-1001"))))
        for word in ("password", "Password", "hash", "recovery", "LAPS"):
            self.assertNotIn(word, text)


def process(payload):
    handle = MagicMock()
    handle.communicate.return_value = (json.dumps(payload).encode(), b"")
    return handle


def first_pass():
    return {"connected": True, "records": fx.base_records(services=[{"Name": "Spooler", "DisplayName": "Spooler", "StartMode": "Auto", "State": "Running"}])}


def second_pass(*records):
    return {"connected": True, "records": list(records)}


class TwoPassCollectionTests(unittest.TestCase):
    def collect(self, processes, gate=lambda: True):
        # The two hardening scripts (third and fourth pass) follow the second pass; here they answer with no records, so these tests stay about
        # the first two passes. Unused padding is harmless when an earlier pass stops the run.
        processes = list(processes) + [process(second_pass()), process(second_pass())]
        with patch.object(collectors, "sys", SimpleNamespace(platform="win32")), patch.object(collectors.subprocess, "Popen", side_effect=processes) as popen:
            result = collectors.collect_windows(fx.IP, dict(CREDENTIAL), 15.0, gate)
        return result, popen

    def test_the_second_pass_runs_its_own_script_with_the_same_stdin_protocol(self):
        extended = second_pass(fx.rdp(), fx.software(fx.software_row("Tool", "2.1")))
        first, second = process(first_pass()), process(extended)
        result, popen = self.collect([first, second])
        self.assertEqual(popen.call_count, 4)
        scripts = [base64.b64decode(call.args[0][-1]).decode("utf-16le") for call in popen.call_args_list]
        self.assertEqual(scripts, [collectors.WINDOWS_CIM_SCRIPT, WINDOWS_EXTENDED_SCRIPT, WINDOWS_SETTINGS_SCRIPT, WINDOWS_CLASSES_SCRIPT])
        for call in popen.call_args_list:
            self.assertNotIn(CREDENTIAL["password"], " ".join(call.args[0]))
            self.assertNotIn(CREDENTIAL["username"], " ".join(call.args[0]))
        sent = [json.loads(handle.communicate.call_args.args[0]) for handle in (first, second)]
        self.assertEqual([item["password"] for item in sent], [CREDENTIAL["password"]] * 2)
        self.assertEqual(sent[0]["ip"], fx.IP)
        self.assertGreaterEqual(sent[1]["budgetSeconds"], 3)
        checks = fx.by_id(result["checks"])
        self.assertEqual((checks["WIN-RDP"]["outcome"], checks["WIN-SOFTWARE"]["outcome"], checks["WIN-OS"]["outcome"]), ("observed", "observed", "observed"))
        self.assertEqual(result["inventory"]["softwareCount"], 1)
        self.assertNotIn(CREDENTIAL["password"], json.dumps(result))

    def test_a_failed_second_pass_leaves_the_first_pass_untouched(self):
        for second in (OSError("no powershell"), subprocess.TimeoutExpired("powershell", 15), process({"connected": False, "records": []}),
                       process({"connected": True}), process([1, 2])):
            with self.subTest(second=repr(second)[:40]):
                failing = second if isinstance(second, MagicMock) else MagicMock(communicate=MagicMock(side_effect=[second, (b"", b"")]))
                result, popen = self.collect([process(first_pass()), failing])
                checks = fx.by_id(result["checks"])
                self.assertEqual(checks["WIN-OS"]["outcome"], "observed")
                self.assertEqual(checks["WIN-EXTENDED"]["outcome"], "error")
                self.assertNotIn("WIN-RDP", checks)
                self.assertTrue(result["limitations"])

    def test_a_first_pass_that_did_not_connect_never_starts_the_second(self):
        result, popen = self.collect([process({"connected": False, "records": []})])
        self.assertEqual(popen.call_count, 1)
        self.assertEqual([item["id"] for item in result["checks"]], ["WIN-CONNECT"])

    def test_a_stopped_audit_does_not_start_the_second_pass(self):
        calls = iter([True, False])
        result, popen = self.collect([process(first_pass())], gate=lambda: next(calls, False))
        self.assertEqual(popen.call_count, 1)
        self.assertEqual(fx.by_id(result["checks"])["WIN-EXTENDED"]["outcome"], "not_checked")

    def test_a_second_pass_without_records_is_a_limitation_not_a_check(self):
        result, _popen = self.collect([process(first_pass()), process(second_pass())])
        self.assertNotIn("WIN-EXTENDED", fx.by_id(result["checks"]))
        self.assertTrue(any("yozuv qaytarmadi" in text for text in result["limitations"]))

    def test_records_of_the_first_pass_cannot_be_smuggled_through_the_second(self):
        result, _popen = self.collect([process(first_pass()), process(second_pass(fx.observed("os", [{"Caption": "Forged", "Version": "1"}]), fx.rdp()))])
        self.assertEqual(result["inventory"]["osName"], "Microsoft Windows 10 Pro")

    def test_a_domain_admin_account_is_never_used(self):
        with patch.object(collectors, "sys", SimpleNamespace(platform="win32")), patch.object(collectors.subprocess, "Popen") as popen:
            result = collectors.collect_windows(fx.IP, {**CREDENTIAL, "domainAdmin": True})
        popen.assert_not_called()
        self.assertEqual(result["checks"][0]["outcome"], "not_applicable")


if __name__ == "__main__":
    unittest.main()
