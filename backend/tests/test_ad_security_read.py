"""The raw sections AD-DIR-PSO, AD-DIR-KERBEROS, AD-DIR-ADCS, AD-DIR-LAPS and AD-DIR-GPO: what is requested and what a denied, truncated, damaged or empty answer means."""
from __future__ import annotations

import json
import time
import unittest

import ldap3

from backend.arkon import ad_directory as ad
from backend.arkon import ad_reader
from backend.tests import ad_fixtures as fx

SECTIONS = ("AD-DIR-PSO", "AD-DIR-KERBEROS", "AD-DIR-ADCS", "AD-DIR-LAPS", "AD-DIR-GPO")
SECRET_NAMES = ("ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory", "msLAPS-EncryptedDSRMPassword", "unicodePwd", "msDS-ManagedPassword",
                "supplementalCredentials", "ntPwdHistory", "dBCSPwd", "lmPwdHistory", "userPassword", "msFVE-RecoveryPassword", "msDS-KeyCredentialLink", "trustAuthIncoming")


def collect(directory=None, hook=None, **limits):
    connection = fx.Connection(directory or fx.forest(), hook)
    checks, _queries = ad.collect_directory(connection, ldap3, "127.0.0.1", fx.BASE, lambda: True, time.monotonic() + 30, now=fx.NOW, **limits)
    return {item["id"]: item for item in checks}, connection


def details(sections, name):
    return sections[name]["evidence"]["details"]


def entry(directory, dn):
    return next(item for item in directory.entries if item["dn"] == dn)


def deny(*fragments):
    def hook(base, query, kwargs):
        return fx.LDAPInsufficientAccessRightsResult() if any(fragment in base for fragment in fragments) else None
    return hook


class EverySectionTests(unittest.TestCase):
    def test_the_five_sections_are_read_complete_in_the_lab(self):
        sections, _ = collect()
        for name in SECTIONS:
            self.assertEqual((sections[name]["outcome"], details(sections, name)["complete"], sections[name]["evidence"]["method"]), ("observed", True, ad.METHOD), name)

    def test_the_lab_values(self):
        sections, _ = collect()
        pso = details(sections, "AD-DIR-PSO")["psos"][0]
        self.assertEqual((pso["name"], pso["precedence"], pso["minLength"], pso["complexity"], pso["reversible"], pso["appliesCount"]), ("PSO-Admins", 10, 8, False, True, 1))
        self.assertEqual(details(sections, "AD-DIR-PSO")["effective"]["accounts"][1]["resultantPso"].split(",")[0], "CN=PSO-Admins")
        kerberos = details(sections, "AD-DIR-KERBEROS")
        self.assertEqual((kerberos["krbtgt"]["ageDays"], kerberos["krbtgt"]["class"], kerberos["controllers"][0]["class"]), (400, "default", "aes_and_rc4"))
        adcs = details(sections, "AD-DIR-ADCS")
        self.assertEqual((adcs["caCount"], len(adcs["templates"]), adcs["aclUnreadable"]), (1, 6, 0))
        self.assertEqual({row["name"]: row["published"] for row in adcs["templates"]}["AnyPurpose"], False)
        self.assertEqual(details(sections, "AD-DIR-LAPS"), {"section": "AD-DIR-LAPS", "legacySchema": True, "windowsSchema": False, "complete": True})
        gpo = details(sections, "AD-DIR-GPO")
        self.assertEqual((gpo["count"], gpo["linkCount"], gpo["unlinkedCount"], gpo["brokenLinks"]), (4, 3, 1, []))

    def test_without_the_security_pieces_the_sections_say_what_was_empty(self):
        sections, _ = collect(fx.forest(pso=False, adcs=False, laps_schema=False))
        self.assertEqual(details(sections, "AD-DIR-PSO")["count"], 0)
        self.assertEqual(details(sections, "AD-DIR-ADCS")["caCount"], 0)
        self.assertEqual((details(sections, "AD-DIR-LAPS")["legacySchema"], details(sections, "AD-DIR-LAPS")["windowsSchema"]), (False, False))


class SecretTests(unittest.TestCase):
    def test_no_secret_attribute_is_requested_or_filtered_on_anywhere(self):
        _sections, connection = collect()
        requested = {name.casefold() for _base, _query, options in connection.calls for name in options["attributes"]}
        self.assertFalse(requested & {name.casefold() for name in SECRET_NAMES})
        for _base, query, _options in connection.calls:
            for name in SECRET_NAMES:
                self.assertNotIn(name.casefold() + "=", query.casefold(), query)
        for name in ("ms-Mcs-AdmPwdExpirationTime", "msDS-ResultantPSO", "msDS-SupportedEncryptionTypes", "msDS-PSOAppliesTo"):
            self.assertIn(name.casefold(), requested, name)

    def test_the_only_laps_attribute_ever_requested_is_the_expiry_time(self):
        _sections, connection = collect()
        laps = {name for _base, _query, options in connection.calls for name in options["attributes"] if "laps" in name.casefold() or "admpwd" in name.casefold()}
        self.assertEqual({name.casefold() for name in laps}, {"ms-mcs-admpwdexpirationtime", "mslaps-passwordexpirationtime"})
        for name in laps:
            self.assertTrue(name.casefold().endswith("expirationtime"))

    def test_a_directory_that_holds_laps_passwords_never_returns_one_into_the_evidence(self):
        d = fx.forest()
        for item in d.entries:
            if "CN=Computers," in item["dn"]:
                item["attrs"]["ms-Mcs-AdmPwd"] = "LAPS-SECRET-LEGACY"
                item["attrs"]["msLAPS-Password"] = '{"n":"Administrator","t":"1d0","p":"LAPS-SECRET-JSON"}'
                item["attrs"]["msLAPS-EncryptedPassword"] = "LAPS-SECRET-ENCRYPTED"
        sections, _ = collect(d)
        stored = json.dumps(sections, default=str)
        for secret in ("LAPS-SECRET-LEGACY", "LAPS-SECRET-JSON", "LAPS-SECRET-ENCRYPTED", "LAPS-SECRET-NEW"):
            self.assertNotIn(secret, stored)
        self.assertNotIn("AdmPwd\"", stored.replace("AdmPwdExpirationTime", ""))

    def test_the_laps_aggregate_holds_only_counts_names_and_operating_systems(self):
        sections, _ = collect()
        laps = details(sections, "AD-DIR-COMPUTERS")["laps"]
        self.assertEqual(set(laps), {"eligible", "legacy", "windows", "covered", "uncovered", "unreadable", "overdue", "osUnknown", "otherOs", "samples", "overdueAfterDays"})
        for sample in laps["samples"]:
            self.assertEqual(set(sample), {"sam", "sid", "os"})

    def test_the_reader_refuses_a_laps_password_request_by_name(self):
        for name in ("ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword"):
            with self.assertRaises(ValueError):
                ad_reader.check_request([name], "(objectClass=computer)")


class PasswordSettingsReadTests(unittest.TestCase):
    def test_a_denied_container_is_permission_denied_and_never_no_pso(self):
        sections, _ = collect(hook=deny("Password Settings Container"))
        self.assertEqual(sections["AD-DIR-PSO"]["outcome"], "permission_denied")
        self.assertFalse(details(sections, "AD-DIR-PSO")["complete"])
        self.assertIn("«PSO yo‘q» deb olinmaydi", sections["AD-DIR-PSO"]["reason"])
        self.assertEqual(sections["AD-DIR-KERBEROS"]["outcome"], "observed")

    def test_a_missing_container_is_not_no_pso(self):
        d = fx.forest()
        d.entries = [item for item in d.entries if "Password Settings Container" not in item["dn"]]
        sections, _ = collect(d)
        self.assertEqual(sections["AD-DIR-PSO"]["outcome"], "not_checked")
        self.assertFalse(details(sections, "AD-DIR-PSO")["complete"])

    def test_a_pso_without_a_valid_precedence_or_name_is_an_invalid_row_and_the_section_is_incomplete(self):
        for change in ({"msDS-PasswordSettingsPrecedence": 0}, {"msDS-PasswordSettingsPrecedence": "ten"}, {"cn": ""}):
            d = fx.forest()
            entry(d, f"CN=PSO-Admins,{fx.PSO_CONTAINER}")["attrs"].update(change)
            sections, _ = collect(d)
            self.assertFalse(details(sections, "AD-DIR-PSO")["complete"], change)
            self.assertEqual(details(sections, "AD-DIR-PSO")["invalid"], 1, change)
            self.assertNotEqual(sections["AD-DIR-PSO"]["outcome"], "observed", change)

    def test_a_pso_with_an_unreadable_value_keeps_the_name_of_the_missing_field(self):
        d = fx.forest()
        del entry(d, f"CN=PSO-Admins,{fx.PSO_CONTAINER}")["attrs"]["msDS-LockoutThreshold"]
        sections, _ = collect(d)
        self.assertIn("lockoutThreshold", details(sections, "AD-DIR-PSO")["psos"][0]["unknown"])

    def test_a_truncated_applies_to_list_is_flagged(self):
        d = fx.forest()
        entry(d, f"CN=PSO-Admins,{fx.PSO_CONTAINER}")["attrs"]["msDS-PSOAppliesTo"] = [f"CN=u{n},CN=Users,{fx.BASE}" for n in range(60)]
        sections, _ = collect(d)
        row = details(sections, "AD-DIR-PSO")["psos"][0]
        self.assertEqual(row["appliesCount"], 60)
        self.assertTrue(row["appliesTruncated"])
        self.assertLess(len(row["appliesTo"]), 60)

    def test_without_privileged_users_the_effective_policy_is_not_read(self):
        sections, _ = collect(fx.forest(pso=False))
        self.assertEqual((details(sections, "AD-DIR-PSO")["effective"]["read"], details(sections, "AD-DIR-PSO")["effective"]["reason"]), (False, "no_pso"))


class KerberosReadTests(unittest.TestCase):
    def test_a_denied_directory_is_not_a_clean_kerberos_state(self):
        def hook(base, query, kwargs):
            return fx.LDAPInsufficientAccessRightsResult() if "(sAMAccountName=krbtgt)" in query else None
        sections, _ = collect(hook=hook)
        self.assertEqual(sections["AD-DIR-KERBEROS"]["outcome"], "permission_denied")
        self.assertFalse(details(sections, "AD-DIR-KERBEROS")["complete"])
        self.assertIsNone(details(sections, "AD-DIR-KERBEROS")["krbtgt"])

    def test_a_missing_krbtgt_is_unread_not_old(self):
        d = fx.forest()
        d.entries = [item for item in d.entries if item["dn"] != f"CN=krbtgt,CN=Users,{fx.BASE}"]
        sections, _ = collect(d)
        self.assertNotEqual(sections["AD-DIR-KERBEROS"]["outcome"], "observed")
        self.assertFalse(details(sections, "AD-DIR-KERBEROS")["complete"])
        self.assertIsNone(details(sections, "AD-DIR-KERBEROS")["krbtgt"])

    def test_encryption_type_classes(self):
        d = fx.forest()
        entry(d, f"CN=DC01,OU=Domain Controllers,{fx.BASE}")["attrs"]["msDS-SupportedEncryptionTypes"] = 3
        entry(d, f"CN=svc-sql,CN=Users,{fx.BASE}")["attrs"]["msDS-SupportedEncryptionTypes"] = 24
        sections, _ = collect(d)
        kerberos = details(sections, "AD-DIR-KERBEROS")
        self.assertEqual(kerberos["controllers"][0]["class"], "des")
        self.assertEqual(kerberos["services"]["classes"]["aes_only"], 1)


class AdcsReadTests(unittest.TestCase):
    def test_denied_descriptors_are_permission_denied(self):
        d = fx.forest()
        for item in d.entries:
            if "CN=Certificate Templates" in item["dn"]:
                item["raw"].pop("nTSecurityDescriptor", None)
        sections, _ = collect(d)
        self.assertEqual(sections["AD-DIR-ADCS"]["outcome"], "permission_denied")
        self.assertFalse(details(sections, "AD-DIR-ADCS")["complete"])

    def test_one_malformed_descriptor_makes_the_section_incomplete_and_the_template_undecided(self):
        d = fx.forest()
        entry(d, f"CN=OpenWrite,CN=Certificate Templates,{fx.PKI}")["raw"]["nTSecurityDescriptor"] = [b"\x01\x00\x04\x00garbage"]
        sections, _ = collect(d)
        item = details(sections, "AD-DIR-ADCS")
        self.assertEqual((sections["AD-DIR-ADCS"]["outcome"], item["complete"], item["aclUnreadable"]), ("not_checked", False, 1))
        self.assertIsNone(next(row for row in item["templates"] if row["name"] == "OpenWrite")["acl"])
        self.assertIsNotNone(next(row for row in item["templates"] if row["name"] == "User")["acl"])

    def test_a_template_with_a_damaged_flag_is_invalid_not_clean(self):
        d = fx.forest()
        entry(d, f"CN=User,CN=Certificate Templates,{fx.PKI}")["attrs"]["msPKI-Certificate-Name-Flag"] = "many"
        sections, _ = collect(d)
        self.assertFalse(details(sections, "AD-DIR-ADCS")["complete"])
        self.assertGreaterEqual(details(sections, "AD-DIR-ADCS")["templatesInvalid"], 1)

    def test_a_ca_without_any_visible_template_is_not_a_clean_directory(self):
        d = fx.forest()
        d.entries = [item for item in d.entries if "pKICertificateTemplate" not in item["attrs"]["objectClass"]]
        sections, _ = collect(d)
        self.assertEqual(sections["AD-DIR-ADCS"]["outcome"], "not_checked")
        self.assertFalse(details(sections, "AD-DIR-ADCS")["complete"])

    def test_no_certificate_authority_is_a_complete_empty_answer(self):
        sections, _ = collect(fx.forest(adcs=False))
        self.assertEqual((sections["AD-DIR-ADCS"]["outcome"], details(sections, "AD-DIR-ADCS")["caCount"], details(sections, "AD-DIR-ADCS")["complete"]), ("observed", 0, True))

    def test_a_missing_enrollment_container_is_unread_not_no_ca(self):
        d = fx.forest()
        d.entries = [item for item in d.entries if "Enrollment Services" not in item["dn"]]
        sections, _ = collect(d)
        self.assertEqual(sections["AD-DIR-ADCS"]["outcome"], "not_checked")
        self.assertEqual(details(sections, "AD-DIR-ADCS")["caCount"], 0)
        self.assertFalse(details(sections, "AD-DIR-ADCS")["complete"])

    def test_denied_enrollment_services_are_permission_denied(self):
        sections, _ = collect(hook=deny("Enrollment Services"))
        self.assertEqual(sections["AD-DIR-ADCS"]["outcome"], "permission_denied")

    def test_a_truncated_template_list_is_incomplete(self):
        sections, _ = collect(max_rows=40)
        self.assertNotEqual(sections["AD-DIR-ADCS"]["outcome"], "observed")

    def test_no_certificate_is_ever_requested(self):
        _sections, connection = collect()
        for _base, query, options in connection.calls:
            self.assertNotIn("certificateRequest", " ".join(options["attributes"]))
            self.assertNotIn("userCertificate", " ".join(options["attributes"]))


class LapsReadTests(unittest.TestCase):
    def test_a_schema_without_the_laps_attributes_is_a_complete_answer(self):
        sections, _ = collect(fx.forest(laps_schema=False))
        self.assertEqual((sections["AD-DIR-LAPS"]["outcome"], details(sections, "AD-DIR-LAPS")["legacySchema"], details(sections, "AD-DIR-LAPS")["complete"]), ("observed", False, True))

    def test_a_denied_schema_is_not_no_laps(self):
        sections, _ = collect(hook=deny("CN=Schema"))
        self.assertEqual(sections["AD-DIR-LAPS"]["outcome"], "permission_denied")
        self.assertFalse(details(sections, "AD-DIR-LAPS")["complete"])

    def test_a_schema_that_does_not_show_a_universal_attribute_is_not_readable(self):
        d = fx.forest()
        d.entries = [item for item in d.entries if item["dn"] != f"CN=Pwd-Last-Set,{fx.SCHEMA}"]
        sections, _ = collect(d)
        self.assertEqual(sections["AD-DIR-LAPS"]["outcome"], "not_checked")
        self.assertIn("«yo‘q» deb olinmaydi", sections["AD-DIR-LAPS"]["reason"])


class GroupPolicyReadTests(unittest.TestCase):
    def test_a_link_to_a_deleted_gpo_is_listed(self):
        d = fx.forest()
        entry(d, f"OU=Finance,{fx.BASE}")["attrs"]["gPLink"] = fx.gplink((fx.GPO_HARDENING, 2), ("{DEADBEEF-0000-4000-8000-000000000000}", 0))
        sections, _ = collect(d)
        gpo = details(sections, "AD-DIR-GPO")
        self.assertEqual(gpo["brokenLinks"], ["{DEADBEEF-0000-4000-8000-000000000000}"])
        self.assertEqual(sections["AD-DIR-GPO"]["outcome"], "observed")

    def test_a_malformed_gplink_makes_the_section_incomplete(self):
        d = fx.forest()
        entry(d, f"OU=Finance,{fx.BASE}")["attrs"]["gPLink"] = "[LDAP://not-a-gpo;zz]"
        sections, _ = collect(d)
        self.assertEqual(sections["AD-DIR-GPO"]["outcome"], "not_checked")
        self.assertFalse(details(sections, "AD-DIR-GPO")["complete"])
        self.assertGreaterEqual(details(sections, "AD-DIR-GPO")["malformedLinks"], 1)

    def test_a_denied_policies_container_is_permission_denied(self):
        sections, _ = collect(hook=deny("CN=Policies,CN=System"))
        self.assertEqual(sections["AD-DIR-GPO"]["outcome"], "permission_denied")
        self.assertFalse(details(sections, "AD-DIR-GPO")["complete"])

    def test_an_empty_answer_is_not_no_gpo(self):
        d = fx.forest()
        d.entries = [item for item in d.entries if "groupPolicyContainer" not in item["attrs"]["objectClass"]]
        sections, _ = collect(d)
        self.assertEqual(sections["AD-DIR-GPO"]["outcome"], "not_checked")
        self.assertFalse(details(sections, "AD-DIR-GPO")["complete"])

    def test_a_gpo_without_a_name_or_a_guid_is_invalid(self):
        d = fx.forest()
        entry(d, fx.gpo_dn(fx.GPO_HARDENING))["attrs"]["displayName"] = ""
        sections, _ = collect(d)
        self.assertFalse(details(sections, "AD-DIR-GPO")["complete"])
        self.assertEqual(details(sections, "AD-DIR-GPO")["invalid"], 1)

    def test_a_truncated_gpo_list_is_incomplete(self):
        sections, _ = collect(max_rows=30)
        self.assertNotEqual(sections["AD-DIR-GPO"]["outcome"], "observed")

    def test_only_the_container_attributes_are_read_never_sysvol(self):
        _sections, connection = collect()
        gpo_calls = [options for base, _query, options in connection.calls if "CN=Policies,CN=System" in base]
        self.assertTrue(gpo_calls)
        for options in gpo_calls:
            self.assertEqual(options["search_scope"], ldap3.LEVEL)
        for base, _query, options in connection.calls:
            self.assertNotIn("sysvol", base.casefold())
            self.assertNotIn("sysvol", " ".join(options["attributes"]).casefold().replace("gpcfilesyspath", ""))


class DegradedPlanTests(unittest.TestCase):
    def test_a_time_limit_or_stop_leaves_every_new_section_unread(self):
        connection = fx.Connection(fx.forest(), None)
        checks, _ = ad.collect_directory(connection, ldap3, "127.0.0.1", fx.BASE, lambda: False, time.monotonic() + 30, now=fx.NOW)
        sections = {item["id"]: item for item in checks}
        for name in SECTIONS:
            self.assertEqual((sections[name]["outcome"], details(sections, name)["complete"]), ("not_checked", False), name)
        self.assertEqual(connection.calls, [])

    def test_an_unexpected_error_in_one_new_section_does_not_erase_the_others(self):
        from backend.arkon import ad_security_read as read
        original = read.STEPS
        try:
            def broken(_collector):
                raise RuntimeError("boom")
            read.STEPS = (("AD-DIR-PSO", broken),) + tuple(original[1:])
            sections, _ = collect()
        finally:
            read.STEPS = original
        self.assertEqual(sections["AD-DIR-PSO"]["outcome"], "error")
        self.assertFalse(details(sections, "AD-DIR-PSO")["complete"])
        self.assertEqual(sections["AD-DIR-GPO"]["outcome"], "observed")
        self.assertNotIn("boom", sections["AD-DIR-PSO"]["reason"])


if __name__ == "__main__":
    unittest.main()
