"""Offline GPO declarations (GptTmpl.inf and Registry.pol text), never SYSVOL, never an effective state."""
import base64
import hashlib
import json
import struct
import unittest
from unittest.mock import patch

from backend.arkon import ad_gpo_configuration as gpo
from backend.arkon.analysis import enrich
from backend.arkon.imports import parse_import


def wide(text):
    return text.encode("utf-16-le") + b"\x00\x00"


def entry(key, name, kind, data):
    semicolon = ";".encode("utf-16-le")
    return (b"[\x00" + wide(key) + semicolon + wide(name) + semicolon + struct.pack("<I", kind) + semicolon + struct.pack("<I", len(data))
            + semicolon + data + b"]\x00")


def dword(key, name, value):
    return entry(key, name, 4, struct.pack("<I", value))


def string(key, name, value):
    return entry(key, name, 1, wide(value))


def pol(*entries, raw=None):
    return base64.b64encode(raw if raw is not None else b"PReg" + struct.pack("<I", 1) + b"".join(entries)).decode()


INF = """[Unicode]
Unicode=yes
[System Access]
MinimumPasswordLength = 14
PasswordComplexity = 1
MaximumPasswordAge = 42
PasswordHistorySize = 24
LockoutBadCount = 5
ClearTextPassword = 0
NewAdministratorName = "SECRET-RENAMED-ADMIN"
[Event Audit]
AuditLogonEvents = 3
[Registry Values]
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,5
MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity=4,2
MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\LegalNoticeText=7,SECRET-BANNER
[Version]
signature="$CHICAGO$"
Revision=1
"""
FIREWALL = r"Software\Policies\Microsoft\WindowsFirewall"


def assess(settings):
    return {identifier: (assessment, details, reason) for identifier, _, assessment, details, reason in gpo.evaluate_gpo_declarations(settings)}


def one(**fields):
    return {"complete": True, "gpos": [{"name": "Default Domain Policy", **fields}]}


class ParseGptTmplTests(unittest.TestCase):
    def test_reads_only_listed_settings(self):
        parsed = gpo.parse_gpt_tmpl(INF)
        self.assertEqual(parsed["System Access"], {"MinimumPasswordLength": 14, "PasswordComplexity": 1, "MaximumPasswordAge": 42, "PasswordHistorySize": 24,
                                                   "LockoutBadCount": 5, "ClearTextPassword": 0})
        self.assertEqual(parsed["Event Audit"], {"AuditLogonEvents": 3})
        self.assertEqual(parsed["Registry"], {r"hklm\system\currentcontrolset\control\lsa\lmcompatibilitylevel": (4, 5),
                                             r"hklm\system\currentcontrolset\services\ntds\parameters\ldapserverintegrity": (4, 2)})
        self.assertNotIn("SECRET", repr(parsed))

    def test_unusable_text_is_none(self):
        for text in (None, 5, "", "   ", "no sections at all\nA=1", "[System Access]\x00\nMinimumPasswordLength=1", "[System Access]\n" + "x" * gpo.MAX_INF_CHARS):
            self.assertIsNone(gpo.parse_gpt_tmpl(text), repr(text)[:40])

    def test_repeated_or_invalid_value_is_dropped_not_guessed(self):
        parsed = gpo.parse_gpt_tmpl("[System Access]\nMinimumPasswordLength=8\nMinimumPasswordLength=14\nPasswordHistorySize=many\nLockoutBadCount=3\n"
                                    "[Registry Values]\nMACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=9,5\n")
        self.assertEqual(parsed["System Access"], {"LockoutBadCount": 3})
        self.assertEqual(parsed["Registry"], {})

    def test_registry_value_without_a_type_or_with_a_wrong_one_is_dropped(self):
        parsed = gpo.parse_gpt_tmpl("[Registry Values]\nMACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=5\n"
                                    "MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity=4,-1\n"
                                    "USER\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop\\ScreenSaveTimeOut=1,900\n")
        self.assertEqual(parsed["Registry"], {r"hkcu\software\policies\microsoft\windows\control panel\desktop\screensavetimeout": (1, "900")})


class ParseRegistryPolTests(unittest.TestCase):
    def test_reads_dword_and_string_entries(self):
        encoded = pol(dword(FIREWALL + r"\DomainProfile", "EnableFirewall", 1), string(r"Software\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", "1"),
                      dword(r"Software\Policies\Other", "Unlisted", 7), string(r"Software\Policies\Other", "Password", "SECRET-VALUE"))
        parsed = gpo.parse_registry_pol(encoded, "hklm")
        self.assertEqual(parsed, {r"hklm\software\policies\microsoft\windowsfirewall\domainprofile\enablefirewall": (4, 1),
                                  r"hklm\software\policies\microsoft\windows defender\disableantispyware": (1, "1")})
        self.assertNotIn("SECRET", repr(parsed))

    def test_the_user_file_reads_the_user_hive_only(self):
        encoded = pol(string(r"Software\Policies\Microsoft\Windows\Control Panel\Desktop", "ScreenSaveTimeOut", "600"))
        self.assertEqual(gpo.parse_registry_pol(encoded, "hkcu"), {r"hkcu\software\policies\microsoft\windows\control panel\desktop\screensavetimeout": (1, "600")})
        self.assertEqual(gpo.parse_registry_pol(encoded, "hklm"), {})

    def test_empty_policy_with_a_header_is_valid(self):
        self.assertEqual(gpo.parse_registry_pol(pol(), "hklm"), {})

    def test_damaged_files_are_none(self):
        good = base64.b64decode(pol(dword(FIREWALL + r"\DomainProfile", "EnableFirewall", 1)))
        cases = {
            "not base64": "not*base64!",
            "empty": "",
            "no header": base64.b64encode(b"XXXX" + good[4:]).decode(),
            "wrong version": base64.b64encode(b"PReg" + struct.pack("<I", 2) + good[8:]).decode(),
            "truncated": base64.b64encode(good[:-6]).decode(),
            "no closing bracket": base64.b64encode(good[:-2] + b"\x00\x00").decode(),
            "trailing garbage": base64.b64encode(good + b"\x01\x02").decode(),
            "size larger than the data": base64.b64encode(good.replace(struct.pack("<I", 4) + ";".encode("utf-16-le") + struct.pack("<I", 4), struct.pack("<I", 4)
                                                                         + ";".encode("utf-16-le") + struct.pack("<I", 40), 1)).decode(),
            "too large": "A" * (gpo.MAX_POL_CHARS + 4),
            "not text": 17,
        }
        for label, encoded in cases.items():
            self.assertIsNone(gpo.parse_registry_pol(encoded, "hklm"), label)

    def test_too_many_entries_are_refused(self):
        encoded = pol(*[dword(r"Software\Other", f"V{number}", 1) for number in range(gpo.MAX_POL_ENTRIES + 1)])
        with patch.object(gpo, "MAX_POL_CHARS", 10_000_000):
            self.assertIsNone(gpo.parse_registry_pol(encoded, "hklm"))


class DeclarationTests(unittest.TestCase):
    def test_declared_values_are_observed_and_marked_as_declaration_only(self):
        results = assess(one(gptTmplInf=INF))
        self.assertEqual({key: value[0] for key, value in results.items()}["AD-GPO-INVENTORY"], "observed")
        assessment, details, reason = results["AD-GPO-PASSWORD"]
        self.assertEqual(assessment, "observed")
        self.assertTrue(details["declarationOnly"])
        self.assertIn("MinimumPasswordLength=14", reason)
        self.assertIn("tatbiq etilishi", reason)
        self.assertIn("amaldagi", reason)
        self.assertEqual(results["AD-GPO-NTLM"][0], "observed")
        for key, (assessment, details, reason) in results.items():
            self.assertTrue(details["declarationOnly"], key)
            self.assertNotIn("SECRET", repr((details, reason)), key)

    def test_the_inventory_names_the_gpos_and_denies_a_sysvol_read(self):
        details = assess(one(gptTmplInf=INF))["AD-GPO-INVENTORY"][1]
        self.assertEqual((details["gpoCount"], details["names"], details["sysvolRead"]), (1, ["Default Domain Policy"], False))

    def test_weak_declarations_are_findings(self):
        weak = one(gptTmplInf="[System Access]\nClearTextPassword=1\nPasswordComplexity=0\n[Registry Values]\nMACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,1\n"
                              "MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity=4,1\n",
                   registryPol=pol(dword(FIREWALL + r"\PublicProfile", "EnableFirewall", 0), dword(r"Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint", "NoWarningNoElevationOnInstall", 1),
                                   dword(r"Software\Microsoft\Windows\CurrentVersion\Policies\LAPS", "BackupDirectory", 0)))
        results = {key: value[0] for key, value in assess(weak).items()}
        for key in ("AD-GPO-PASSWORD", "AD-GPO-NTLM", "AD-GPO-LDAP", "AD-GPO-FIREWALL", "AD-GPO-PRINT", "AD-GPO-LAPS"):
            self.assertEqual(results[key], "finding", key)

    def test_pass_needs_a_complete_export_and_every_value(self):
        strong = dict(gptTmplInf="[Registry Values]\nMACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity=4,2\n"
                                 "MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LdapEnforceChannelBinding=4,2\n",
                      registryPol=pol(*[dword(FIREWALL + profile, "EnableFirewall", 1) for profile in (r"\DomainProfile", r"\PrivateProfile", r"\PublicProfile")]))
        results = assess(one(**strong))
        self.assertEqual((results["AD-GPO-LDAP"][0], results["AD-GPO-FIREWALL"][0]), ("pass", "pass"))
        incomplete = assess({"gpos": [{"name": "A", **strong}]})
        self.assertEqual((incomplete["AD-GPO-LDAP"][0], incomplete["AD-GPO-FIREWALL"][0]), ("observed", "observed"))
        partial = assess(one(gptTmplInf="[Registry Values]\nMACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity=4,2\n"))
        self.assertEqual(partial["AD-GPO-LDAP"][0], "observed")
        two_of_three = assess(one(registryPol=pol(*[dword(FIREWALL + profile, "EnableFirewall", 1) for profile in (r"\DomainProfile", r"\PrivateProfile")])))
        self.assertEqual(two_of_three["AD-GPO-FIREWALL"][0], "observed")

    def test_conflicting_gpos_are_shown_and_never_pass(self):
        profiles = [dword(FIREWALL + profile, "EnableFirewall", 1) for profile in (r"\DomainProfile", r"\PrivateProfile", r"\PublicProfile")]
        settings = {"complete": True, "gpos": [{"name": "A", "registryPol": pol(*profiles)},
                                               {"name": "B", "registryPol": pol(dword(FIREWALL + r"\PublicProfile", "EnableFirewall", 0))}]}
        assessment, details, _ = assess(settings)["AD-GPO-FIREWALL"]
        self.assertEqual(assessment, "finding")
        self.assertTrue(any(row["conflict"] for row in details["declarations"]))
        agreeing = {"complete": True, "gpos": [{"name": "A", "gptTmplInf": "[System Access]\nPasswordHistorySize=24\n"}, {"name": "B", "gptTmplInf": "[System Access]\nPasswordHistorySize=10\n"}]}
        assessment, details, reason = assess(agreeing)["AD-GPO-PASSWORD"]
        self.assertEqual(assessment, "observed")
        self.assertEqual(details["conflicts"], ["PasswordHistorySize"])
        self.assertIn("turlicha", reason)

    def test_undeclared_settings_are_not_checked_even_in_a_complete_export(self):
        results = assess(one(gptTmplInf="[System Access]\nMinimumPasswordLength=12\n"))
        for key in ("AD-GPO-NTLM", "AD-GPO-LDAP", "AD-GPO-PRINT", "AD-GPO-FIREWALL", "AD-GPO-USB", "AD-GPO-ANTIVIRUS", "AD-GPO-AUDIT", "AD-GPO-SCREENLOCK",
                    "AD-GPO-CREDENTIAL-GUARD", "AD-GPO-LAPS"):
            self.assertEqual(results[key][0], "not_checked", key)
            self.assertEqual(results[key][1]["declarations"], [], key)

    def test_damaged_file_means_not_read_and_no_pass(self):
        results = assess({"complete": True, "gpos": [
            {"name": "Good", "gptTmplInf": "[Registry Values]\nMACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity=4,2\n"
                                           "MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LdapEnforceChannelBinding=4,2\n"},
            {"name": "Broken", "registryPol": "!!not base64"}]})
        self.assertEqual(results["AD-GPO-INVENTORY"][0], "not_checked")
        self.assertIn("Broken", results["AD-GPO-INVENTORY"][2])
        self.assertEqual(results["AD-GPO-LDAP"][0], "observed")

    def test_unusable_lists_are_not_checked(self):
        for settings in (None, {}, {"gpos": []}, {"gpos": "x"}, {"gpos": [{"name": "A"}] * (gpo.MAX_GPOS + 1)}, [1, 2]):
            results = assess(settings)
            self.assertEqual({value[0] for value in results.values()}, {"not_checked"}, repr(settings)[:30])
            self.assertEqual(set(results), set(gpo.TITLES))

    def test_nameless_and_repeated_names_are_invalid_rows(self):
        results = assess({"complete": True, "gpos": [{"gptTmplInf": INF}, {"name": "A", "gptTmplInf": INF}, {"name": "a", "gptTmplInf": INF}]})
        details = results["AD-GPO-INVENTORY"][1]
        self.assertEqual(results["AD-GPO-INVENTORY"][0], "not_checked")
        self.assertEqual(len(details["invalid"]), 2)
        self.assertEqual(details["names"], ["A"])

    def test_sizes_are_capped(self):
        results = assess(one(gptTmplInf="[System Access]\n" + "MinimumPasswordLength=1\n" * (gpo.MAX_INF_CHARS // 20)))
        self.assertEqual(results["AD-GPO-INVENTORY"][0], "not_checked")
        self.assertEqual(results["AD-GPO-PASSWORD"][0], "not_checked")

    def test_only_listed_settings_leave_the_module(self):
        encoded = pol(string(r"Software\Policies\Other", "ApiKey", "SECRET-KEY"), dword(FIREWALL + r"\DomainProfile", "EnableFirewall", 1))
        results = gpo.evaluate_gpo_declarations(one(gptTmplInf=INF, registryPol=encoded, userRegistryPol=pol(string(r"Software\X", "Token", "SECRET-TOKEN"))))
        self.assertNotIn("SECRET", json.dumps(results, ensure_ascii=False))

    def test_audit_policy_meaning_is_in_the_text(self):
        assessment, details, reason = assess(one(gptTmplInf="[Event Audit]\nAuditLogonEvents=3\nAuditObjectAccess=0\n"))["AD-GPO-AUDIT"]
        self.assertEqual(assessment, "observed")
        self.assertIn("muvaffaqiyat va muvaffaqiyatsizlik", reason)
        self.assertIn("audit.csv", reason)

    def test_defender_off_is_observed_not_concluded(self):
        assessment, _, reason = assess(one(registryPol=pol(dword(r"Software\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", 1))))["AD-GPO-ANTIVIRUS"]
        self.assertEqual(assessment, "observed")
        self.assertIn("boshqa antivirus", reason)

    def test_screen_lock_and_usb_and_guard_are_observed_with_organisation_note(self):
        results = assess(one(gptTmplInf="[Registry Values]\nMACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\InactivityTimeoutSecs=4,900\n",
                             registryPol=pol(dword(r"Software\Policies\Microsoft\Windows\RemovableStorageDevices", "Deny_All", 1),
                                             dword(r"Software\Policies\Microsoft\Windows\DeviceGuard", "LsaCfgFlags", 1))))
        self.assertEqual((results["AD-GPO-SCREENLOCK"][0], results["AD-GPO-USB"][0], results["AD-GPO-CREDENTIAL-GUARD"][0]), ("observed",) * 3)
        self.assertIn("InactivityTimeoutSecs", results["AD-GPO-SCREENLOCK"][2])
        self.assertIn("WIN-28", results["AD-GPO-CREDENTIAL-GUARD"][2])


class ActiveDirectorySectionTests(unittest.TestCase):
    def ids(self, settings):
        return [identifier for identifier, *_ in gpo.evaluate_active_directory(settings)]

    def test_policies_only_keeps_the_earlier_behaviour(self):
        self.assertEqual(self.ids({"complete": True, "policies": []}), ["AD-FGPP-POLICIES", "AD-FGPP-COMPLEXITY", "AD-FGPP-REVERSIBLE"])
        self.assertEqual(self.ids({}), ["AD-FGPP-POLICIES", "AD-FGPP-COMPLEXITY", "AD-FGPP-REVERSIBLE"])
        self.assertEqual(self.ids(None), ["AD-FGPP-POLICIES", "AD-FGPP-COMPLEXITY", "AD-FGPP-REVERSIBLE"])

    def test_gpos_only_adds_no_fine_grained_verdict(self):
        ids = self.ids(one(gptTmplInf=INF))
        self.assertEqual(ids, list(gpo.TITLES))

    def test_both_keys_give_both_groups(self):
        ids = self.ids({"complete": True, "policies": [], "gpos": [{"name": "A", "gptTmplInf": INF}]})
        self.assertEqual(ids[:3], ["AD-FGPP-POLICIES", "AD-FGPP-COMPLEXITY", "AD-FGPP-REVERSIBLE"])
        self.assertEqual(ids[3:], list(gpo.TITLES))


class ImportTests(unittest.TestCase):
    def snapshot(self, rows):
        data = json.dumps({"format": "arkon-platform-evidence-v1", "devices": rows}).encode()
        with (patch("socket.getaddrinfo", side_effect=AssertionError("Network during import")), patch("socket.create_connection", side_effect=AssertionError("Network during import"))):
            return enrich(parse_import("gpo.json", data, "192.0.2.0/24"), {}), data

    def test_import_keeps_gpo_declaration_separate_from_live_results(self):
        snapshot, data = self.snapshot([{"ip": "192.0.2.4", "activeDirectory": {"complete": True, "gpos": [
            {"name": "Default Domain Policy", "gptTmplInf": INF, "registryPol": pol(dword(FIREWALL + r"\PublicProfile", "EnableFirewall", 0))}]}}])
        checks = {item["id"]: item for device in snapshot["devices"] for item in device["checks"]}
        self.assertEqual(checks["AD-GPO-FIREWALL"]["assessment"], "finding")
        self.assertEqual(checks["AD-GPO-FIREWALL"]["status"], "observed")
        self.assertEqual(checks["AD-GPO-FIREWALL"]["evidence"]["source"], "import")
        self.assertEqual(checks["AD-GPO-FIREWALL"]["evidence"]["method"], "offline_platform_configuration")
        self.assertEqual(checks["AD-GPO-FIREWALL"]["evidence"]["provenance"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertNotIn("AD-FGPP-POLICIES", checks)
        self.assertEqual(snapshot["findings"], [])
        self.assertEqual(snapshot["coverage"]["checked"], 0)
        self.assertEqual(snapshot["checkMetrics"]["executed"], 0)
        self.assertIsNone(snapshot["checkMetrics"]["compliancePercent"])
        self.assertTrue(any("GPO e’lonlari" in item for item in snapshot["limitations"]))
        self.assertNotIn("SECRET", repr(snapshot))

    def test_import_of_a_damaged_file_is_not_checked(self):
        snapshot, _ = self.snapshot([{"ip": "192.0.2.4", "activeDirectory": {"complete": True, "gpos": [{"name": "A", "registryPol": "***"}]}}])
        checks = {item["id"]: item for device in snapshot["devices"] for item in device["checks"]}
        self.assertEqual(checks["AD-GPO-INVENTORY"]["status"], "not_checked")
        self.assertEqual(checks["AD-GPO-INVENTORY"]["assessment"], "not_checked")
        self.assertEqual(checks["AD-GPO-FIREWALL"]["assessment"], "not_checked")

    def test_duplicate_device_rows_are_marked_ambiguous(self):
        snapshot, _ = self.snapshot([{"ip": "192.0.2.4", "activeDirectory": {"complete": True, "gpos": [{"name": "A", "gptTmplInf": INF}]}},
                                     {"ip": "192.0.2.4", "activeDirectory": {"complete": True, "gpos": [{"name": "B", "gptTmplInf": INF}]}}])
        checks = {item["id"]: item for device in snapshot["devices"] for item in device["checks"]}
        self.assertEqual(checks["AD-FGPP-POLICIES"]["assessment"], "not_checked")
        self.assertNotIn("AD-GPO-FIREWALL", checks)


if __name__ == "__main__":
    unittest.main()
