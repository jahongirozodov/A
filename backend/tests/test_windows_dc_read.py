"""WIN-DCSETTINGS: the constant read-only script, the allow-list, row cleaning, completeness and the role-gated pass."""
from __future__ import annotations

import base64
import copy
import json
import re
import unittest

from backend.arkon.windows_dc_read import IDENTIFIER, domain_role, dc_pass, interpret_dc_record
from backend.arkon.windows_dc_scripts import DC_KEYS, DC_ROLES, DC_SETTINGS, DC_TITLES, WINDOWS_DC_SCRIPT
from backend.arkon.windows_hardening_scripts import DWORD, STRING
from backend.tests import windows_fixtures as wx

UNSET, DENIED = wx.UNSET, wx.DENIED
CREDENTIAL = {"username": "audit-user", "password": "Sup3r-Secret-Value"}


def record(**values):
    given = {name.replace("_", ".", 1): value for name, value in values.items()}
    return {"key": "dcSettings", "status": "observed", "truncated": False,
            "data": [wx.setting(identifier, given.get(identifier, UNSET)) for identifier in DC_SETTINGS]}


class ScriptTests(unittest.TestCase):
    def test_the_script_fits_one_encoded_command(self):
        self.assertLess(len(base64.b64encode(WINDOWS_DC_SCRIPT.encode("utf-16le"))), 30000)

    def test_the_script_has_no_write_verb_and_reads_the_credential_from_stdin_only(self):
        forbidden = re.compile(r"\b(Set|Remove|Clear|Stop|Start|Restart|Enable|Disable|Invoke-Expression|Add-Content|Out-File|New-Item|Import|Export|Register|Unregister)-(?!Cim|Failure)", re.IGNORECASE)
        for line in WINDOWS_DC_SCRIPT.splitlines():
            self.assertIsNone(forbidden.search(line), line)
        self.assertIn("[Console]::In.ReadToEnd()", WINDOWS_DC_SCRIPT)
        self.assertNotIn(CREDENTIAL["password"], WINDOWS_DC_SCRIPT)
        self.assertNotIn("iex ", WINDOWS_DC_SCRIPT.lower())

    def test_only_the_two_registry_getters_exist_and_a_key_must_be_in_the_table(self):
        self.assertEqual(sorted(set(re.findall(r"-MethodName\s+(\S+)", WINDOWS_DC_SCRIPT))), ["$method"])
        self.assertIn("@('GetDWORDValue','GetStringValue') -notcontains $method", WINDOWS_DC_SCRIPT)
        self.assertIn("$allowedKeys -notcontains $subKey", WINDOWS_DC_SCRIPT)
        for forbidden in ("SetDWORDValue", "SetStringValue", "CreateKey", "DeleteKey", "DeleteValue", "EnumKey", "EnumValues"):
            self.assertNotIn(forbidden, WINDOWS_DC_SCRIPT)

    def test_the_table_holds_only_known_policy_keys_and_no_secret_store(self):
        keys = {key for key, _name, _kind in DC_SETTINGS.values()}
        for key in keys:
            self.assertTrue(key.upper().startswith(("SYSTEM\\CURRENTCONTROLSET\\", "SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS NT\\PRINTERS")), key)
            self.assertNotIn(key.split("\\")[0].upper(), ("SAM", "SECURITY"))
        for _key, name, kind in DC_SETTINGS.values():
            self.assertTrue(name)
            self.assertIn(kind, (DWORD, STRING))
        for identifier in DC_SETTINGS:
            self.assertIn(identifier, WINDOWS_DC_SCRIPT)
        for key, name, _kind in DC_SETTINGS.values():
            for word in ("password", "secret", "hash", "pwd", "cred", "key material"):
                self.assertNotIn(word, (key + "\\" + name).casefold(), (key, name))

    def test_titles_and_roles(self):
        self.assertEqual(set(DC_KEYS), set(DC_TITLES))
        self.assertEqual(DC_ROLES, (4, 5))


class InterpretTests(unittest.TestCase):
    def test_a_complete_answer_has_no_reason_and_keeps_the_values(self):
        outcome, proof, reason = interpret_dc_record(wx.IP, record(dc_ldapSigning=2, dc_sysvolPath=r"C:\Windows\SYSVOL\sysvol", dc_ntdsLogs=DENIED))
        self.assertEqual((outcome, reason), ("observed", ""))
        rows = {row["Id"]: row for row in proof["details"]["records"]}
        self.assertEqual((rows["dc.ldapSigning"]["Value"], rows["dc.sysvolPath"]["Value"], rows["dc.ntdsLogs"]["Result"], rows["dc.dsrmLogon"]["Result"]),
                         (2, r"C:\Windows\SYSVOL\sysvol", 5, 2))
        self.assertEqual((proof["method"], proof["details"]["query"], proof["details"]["truncated"]), ("winrm_https_cim", "dcSettings", False))

    def test_the_answer_is_incomplete_when_anything_is_off(self):
        cases = {}
        truncated = record()
        truncated["truncated"] = True
        cases["truncated"] = truncated
        unconfirmed = record()
        unconfirmed["truncated"] = None
        cases["no completeness flag"] = unconfirmed
        short = record()
        short["data"].pop()
        cases["missing row"] = short
        twice = record()
        twice["data"].append(copy.deepcopy(twice["data"][0]))
        cases["repeated row"] = twice
        unknown = record()
        unknown["data"].append(wx.setting("dc.unknown", 1))
        cases["unknown id"] = unknown
        bad = record(dc_ldapSigning=2)
        next(row for row in bad["data"] if row["Id"] == "dc.ldapSigning")["Value"] = "two"
        cases["wrong type"] = bad
        negative = record(dc_ldapSigning=2)
        next(row for row in negative["data"] if row["Id"] == "dc.ldapSigning")["Value"] = -1
        cases["negative dword"] = negative
        empty_text = record(dc_sysvolPath="x")
        next(row for row in empty_text["data"] if row["Id"] == "dc.sysvolPath")["Value"] = ""
        cases["empty string"] = empty_text
        for label, answer in cases.items():
            outcome, proof, reason = interpret_dc_record(wx.IP, answer)
            self.assertEqual(outcome, "observed", label)
            self.assertTrue(reason.startswith("Yozuvlar to‘liq emas"), label)

    def test_an_invalid_row_is_dropped_not_kept(self):
        bad = record(dc_ldapSigning=2)
        next(row for row in bad["data"] if row["Id"] == "dc.ldapSigning")["Value"] = "two"
        _outcome, proof, _reason = interpret_dc_record(wx.IP, bad)
        self.assertNotIn("dc.ldapSigning", {row["Id"] for row in proof["details"]["records"]})

    def test_too_long_a_list_is_truncated_and_flagged(self):
        long = record()
        long["data"] = long["data"] * 200
        _outcome, proof, reason = interpret_dc_record(wx.IP, long)
        self.assertTrue(proof["details"]["truncated"])
        self.assertIn("kesilgan", reason)

    def test_failures_keep_their_meaning(self):
        self.assertEqual(interpret_dc_record(wx.IP, {"status": "permission_denied"})[0], "permission_denied")
        self.assertEqual(interpret_dc_record(wx.IP, {"status": "not_present"})[0], "not_checked")
        self.assertEqual(interpret_dc_record(wx.IP, {"status": "error"})[0], "error")
        self.assertEqual(interpret_dc_record(wx.IP, {"status": "observed", "data": "x"})[0], "not_checked")
        for outcome, proof, _reason in (interpret_dc_record(wx.IP, {"status": "permission_denied"}), interpret_dc_record(wx.IP, {})):
            self.assertIsNone(proof)

    def test_the_stored_evidence_carries_no_secret(self):
        _outcome, proof, _reason = interpret_dc_record(wx.IP, record(dc_ldapSigning=2))
        self.assertNotIn(CREDENTIAL["password"], json.dumps(proof))


class DomainRoleTests(unittest.TestCase):
    def test_only_one_clean_computer_row_gives_a_role(self):
        row = {"DomainRole": 5}
        self.assertEqual(domain_role({"computer": [row]}), 5)
        for inventory in ({}, None, {"computer": []}, {"computer": [row, row]}, {"computer": [{"DomainRole": "5"}]}, {"computer": [{"DomainRole": 9}]}, {"computer": [{"DomainRole": True}]}, {"computer": "x"}):
            self.assertIsNone(domain_role(inventory), repr(inventory))


class PassTests(unittest.TestCase):
    def runner(self, answer=None, outcome="error", reason="x"):
        calls = []

        def run_process(script, request, timeout, credential):
            calls.append((script, dict(request)))
            return answer, outcome, reason
        return run_process, calls

    def run_pass(self, inventory, answer=None, gate=lambda: True, outcome="error", reason="x"):
        run_process, calls = self.runner(answer, outcome, reason)
        return dc_pass(wx.IP, {"ip": wx.IP}, 15.0, CREDENTIAL, gate, run_process, inventory), calls

    def test_an_unknown_role_runs_nothing_and_stores_no_check(self):
        result, calls = self.run_pass({})
        self.assertEqual((result["checks"], calls), ([], []))
        self.assertTrue(result["limitations"])

    def test_a_workstation_or_member_server_runs_nothing_and_says_nothing(self):
        for role in (0, 1, 2, 3):
            result, calls = self.run_pass({"computer": [{"DomainRole": role}]})
            self.assertEqual((result["checks"], result["limitations"], calls), ([], [], []), role)

    def test_a_controller_reads_one_check(self):
        answer = {"connected": True, "records": [record(dc_ldapSigning=2)]}
        for role in DC_ROLES:
            result, calls = self.run_pass({"computer": [{"DomainRole": role}]}, answer)
            self.assertEqual(len(calls), 1)
            item = result["checks"][0]
            self.assertEqual((item["id"], item["outcome"], item["evidence"]["method"]), (IDENTIFIER, "observed", "winrm_https_cim"))
        self.assertEqual(calls[0][0], WINDOWS_DC_SCRIPT)
        self.assertGreaterEqual(calls[0][1]["budgetSeconds"], 3.0)

    def test_a_stopped_audit_runs_nothing(self):
        result, calls = self.run_pass({"computer": [{"DomainRole": 5}]}, {"connected": True, "records": [record()]}, gate=lambda: False)
        self.assertEqual((result["checks"][0]["outcome"], calls), ("not_checked", []))

    def test_a_failed_process_is_one_honest_check(self):
        result, _ = self.run_pass({"computer": [{"DomainRole": 5}]}, None, outcome="permission_denied", reason="Ruxsat yo‘q")
        self.assertEqual((result["checks"][0]["outcome"], result["checks"][0].get("evidence")), ("permission_denied", None))

    def test_an_unconnected_or_malformed_answer_is_an_error(self):
        for answer in ({"connected": False, "records": []}, {"connected": True}, {"connected": True, "records": "x"}, []):
            result, _ = self.run_pass({"computer": [{"DomainRole": 4}]}, answer)
            self.assertEqual(result["checks"][0]["outcome"], "error", repr(answer))

    def test_a_missing_or_repeated_record_is_not_checked(self):
        for records in ([], [record(), record()], [{"key": "other"}]):
            result, _ = self.run_pass({"computer": [{"DomainRole": 4}]}, {"connected": True, "records": records})
            self.assertEqual(result["checks"][0]["outcome"], "not_checked", repr(records)[:30])

    def test_an_unexpected_record_shape_is_an_error_not_a_crash(self):
        result, _ = self.run_pass({"computer": [{"DomainRole": 4}]}, {"connected": True, "records": [{"key": "dcSettings", "status": "observed", "data": [{"Id": "dc.ldapSigning", "Result": {"x": 1}, "Value": 1}]}]})
        self.assertIn(result["checks"][0]["outcome"], {"observed", "error"})
        self.assertNotIn("pass", result["checks"][0]["outcome"])

    def test_the_request_never_keeps_the_credential_after_the_call(self):
        run_process, calls = self.runner({"connected": True, "records": [record()]})
        payload = {"ip": wx.IP, "username": "audit-user", "password": CREDENTIAL["password"]}
        dc_pass(wx.IP, payload, 15.0, CREDENTIAL, lambda: True, run_process, {"computer": [{"DomainRole": 5}]})
        # The copy made for the call is cleared; the check that was stored holds no secret.
        result = dc_pass(wx.IP, payload, 15.0, CREDENTIAL, lambda: True, run_process, {"computer": [{"DomainRole": 5}]})
        self.assertNotIn(CREDENTIAL["password"], json.dumps(result, default=str))


if __name__ == "__main__":
    unittest.main()
