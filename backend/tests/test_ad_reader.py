"""The bounded read-only LDAP search: allow-listed attributes, paging, limits, truncation and classified failures."""
from __future__ import annotations

import time
import unittest

import ldap3

from backend.arkon import ad_reader as reader
from backend.tests import ad_fixtures as fx

BASE = fx.BASE


def new_reader(connection, *, gate=lambda: True, seconds=30, **limits):
    return reader.Reader(connection, ldap3, gate, time.monotonic() + seconds, **limits)


def directory(count=0):
    d = fx.Directory()
    d.add(BASE, ["domainDNS"], name="corp")
    for index in range(count):
        d.add(f"CN=u{index},CN=Users,{BASE}", ["user"], sAMAccountName=f"u{index}", userAccountControl=512, **fx.SECRET_VALUES)
    return d


class RequestChecksTests(unittest.TestCase):
    def test_every_secret_attribute_is_refused_by_name(self):
        for name in ("unicodePwd", "UNICODEPWD", "dBCSPwd", "ntPwdHistory", "lmPwdHistory", "supplementalCredentials", "userPassword", "ms-Mcs-AdmPwd",
                     "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory", "msLAPS-EncryptedDSRMPassword", "msDS-ManagedPassword",
                     "msDS-GroupMSAMembership", "msDS-KeyCredentialLink", "msFVE-RecoveryPassword", "msTPM-OwnerInformation", "trustAuthIncoming", "trustAuthOutgoing",
                     "priorValue", "currentValue", "someServiceSecret"):
            with self.assertRaises(ValueError, msg=name):
                reader.check_request([name], "(objectClass=*)")

    def test_an_attribute_outside_the_allow_list_or_with_options_is_refused(self):
        for name in ("description", "mail", "member", "member;range=0-99", "homeDirectory", "sAMAccountName;binary", "foo"):
            with self.assertRaises(ValueError, msg=name):
                reader.check_request([name], "(objectClass=*)")

    def test_every_allow_listed_attribute_passes_and_is_not_a_secret(self):
        reader.check_request(list(reader.ATTRIBUTES), "(objectClass=*)")
        self.assertFalse([name for name in reader.ATTRIBUTES if reader.secret_name(name)])
        # the raw pattern still matches the two expiry names; they are readable only because they are named exactly in EXPIRY_ONLY
        self.assertEqual({name for name in reader.ATTRIBUTES if reader.SECRET_ATTRIBUTE.match(name)},
                         {"ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime"})
        self.assertEqual(reader.EXPIRY_ONLY, {"ms-mcs-admpwdexpirationtime", "mslaps-passwordexpirationtime"})

    def test_only_the_two_laps_expiry_times_are_readable_and_never_a_laps_password(self):
        reader.check_request(["ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime", "MS-MCS-ADMPWDEXPIRATIONTIME"], "(objectCategory=computer)")
        reader.check_request(["cn"], "(&(objectCategory=computer)(ms-Mcs-AdmPwdExpirationTime=*))")
        for name in ("ms-Mcs-AdmPwd", "ms-Mcs-AdmPwdExpirationTimeX", "ms-Mcs-AdmPwdExpirationTime;range=0-1", "msLAPS-Password", "msLAPS-PasswordExpirationTimes",
                     "msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory", "msLAPS-EncryptedDSRMPassword", "msLAPS-PasswordExpirationTime;binary"):
            with self.assertRaises(ValueError, msg=name):
                reader.check_request([name], "(objectClass=*)")
        for query in ("(ms-Mcs-AdmPwd=*)", "(&(objectClass=computer)(msLAPS-Password=*))", "(!(msLAPS-EncryptedPassword=*))"):
            with self.assertRaises(ValueError, msg=query):
                reader.check_request(["cn"], query)

    def test_interval_and_boolean_attributes_are_normalised_from_every_shape_ldap3_returns(self):
        from datetime import timedelta
        row = reader.normalise({"dn": "CN=p," + BASE, "attributes": {
            "msDS-MaximumPasswordAge": timedelta(days=42), "msDS-MinimumPasswordAge": timedelta(0), "msDS-LockoutDuration": timedelta.max,
            "msDS-LockoutObservationWindow": b"-18000000000", "msDS-PasswordComplexityEnabled": "TRUE", "msDS-PasswordReversibleEncryptionEnabled": False,
            "msDS-LockoutThreshold": "5"}, "raw_attributes": {"msDS-MaximumPasswordAge": [b"-36288000000000"]}})
        a = row["a"]
        self.assertEqual(a["msDS-MaximumPasswordAge"], -42 * 864_000_000_000)
        self.assertEqual((a["msDS-MinimumPasswordAge"], a["msDS-LockoutDuration"]), (0, -(1 << 63)))
        self.assertEqual(a["msDS-LockoutObservationWindow"], -18_000_000_000)
        self.assertEqual((a["msDS-PasswordComplexityEnabled"], a["msDS-PasswordReversibleEncryptionEnabled"], a["msDS-LockoutThreshold"]), (True, False, 5))

    def test_a_positive_interval_a_garbled_boolean_and_several_values_are_unknown_not_guessed(self):
        row = reader.normalise({"dn": "CN=p," + BASE, "attributes": {
            "msDS-MaximumPasswordAge": 132000000000000000, "msDS-MinimumPasswordAge": "soon", "msDS-LockoutDuration": [-1, -2],
            "msDS-PasswordComplexityEnabled": "maybe", "msDS-PasswordReversibleEncryptionEnabled": 1}, "raw_attributes": {}})
        self.assertEqual(row["a"], {})
        self.assertIn("msDS-LockoutDuration", row["partial"])

    def test_a_filter_that_names_a_secret_attribute_is_refused_but_values_are_not_names(self):
        with self.assertRaises(ValueError):
            reader.check_request(["cn"], "(&(objectClass=user)(unicodePwd=*))")
        with self.assertRaises(ValueError):
            reader.check_request(["cn"], "(!(msLAPS-Password=x))")
        for query in ("( ms-Mcs-AdmPwd =*)", "(&(objectClass=user)(unicodePwd\t=x))", "(! ( msLAPS-Password  >=1))"):
            with self.assertRaises(ValueError, msg=query):
                reader.check_request(["cn"], query)  # a space before the operator does not hide the name
        reader.check_request(["cn"], "(&(cn=John Smith)(displayName =Ada Lovelace)(objectCategory=person))")
        reader.check_request(["cn"], "(&(memberOf=CN=Secret=Group\\5c,DC=x)(objectCategory=person))")
        reader.check_request(["cn"], "(userAccountControl:1.2.840.113556.1.4.803:=8192)")

    def test_filter_values_are_escaped(self):
        self.assertEqual(reader.escape_filter("a*(b)\\c\x00"), "a\\2a\\28b\\29\\5cc\\00")

    def test_the_search_itself_checks_before_it_sends_anything(self):
        connection = fx.Connection(directory())
        with self.assertRaises(ValueError):
            new_reader(connection).search(BASE, "(objectClass=*)", ["unicodePwd"])
        with self.assertRaises(ValueError):
            new_reader(connection).search(BASE, "(objectClass=*)", ["cn"], scope="ONE")
        self.assertEqual(connection.calls, [])


class SearchTests(unittest.TestCase):
    def test_pages_are_read_until_the_cookie_is_empty(self):
        connection = fx.Connection(directory(7))
        result = new_reader(connection).search(BASE, "(objectClass=user)", ["sAMAccountName"], limit=100, page=3)
        self.assertEqual([row["a"]["sAMAccountName"] for row in result.rows], [f"u{index}" for index in range(7)])
        self.assertEqual((result.pages, len(connection.calls), result.complete), (3, 3, True))
        for _base, _query, options in connection.calls:
            self.assertEqual(options["dereference_aliases"], ldap3.DEREF_NEVER)
            self.assertEqual(options["size_limit"], 0)
            self.assertLessEqual(options["time_limit"], 5)

    def test_unrequested_and_secret_attributes_in_a_response_are_dropped(self):
        connection = fx.Connection(directory(1))
        hostile = lambda base, query, kwargs: {"response": [{"type": "searchResEntry", "dn": "CN=u0," + BASE, "raw_attributes": {},
                                                             "attributes": {"sAMAccountName": "u0", "unicodePwd": "SECRET", "msLAPS-Password": "SECRET2", "description": "pw=1"}}]}
        connection.hook = hostile
        result = new_reader(connection).search(BASE, "(objectClass=user)", ["sAMAccountName"])
        self.assertEqual(result.rows[0]["a"], {"sAMAccountName": "u0"})
        self.assertNotIn("SECRET", repr(result.rows))

    def test_the_row_limit_truncates_and_says_so(self):
        connection = fx.Connection(directory(10))
        result = new_reader(connection).search(BASE, "(objectClass=user)", ["sAMAccountName"], limit=4, page=2)
        self.assertEqual(len(result.rows), 4)
        self.assertTrue(result.truncated)
        self.assertFalse(result.complete)
        self.assertTrue(result.reason)

    def test_an_endless_cookie_stops_at_the_first_repeat(self):
        def endless(base, query, kwargs):
            return {"response": [], "result": {"result": 0, "controls": {reader.PAGED_CONTROL: {"value": {"cookie": b"same"}}}}}
        connection = fx.Connection(directory(), hook=endless)
        result = new_reader(connection).search(BASE, "(objectClass=user)", ["cn"], limit=10_000)
        self.assertLessEqual(len(connection.calls), 3)
        self.assertTrue(result.truncated)

    def test_the_query_and_row_budgets_end_the_search_as_truncated(self):
        connection = fx.Connection(directory(50))
        limited = new_reader(connection, max_queries=2)
        result = limited.search(BASE, "(objectClass=user)", ["cn"], limit=100, page=5)
        self.assertEqual((len(connection.calls), len(result.rows), result.truncated), (2, 10, True))
        after = limited.search(BASE, "(objectClass=user)", ["cn"])
        self.assertEqual((after.outcome, after.rows, len(connection.calls)), ("not_checked", [], 2))
        rows = new_reader(fx.Connection(directory(50)), max_rows=5).search(BASE, "(objectClass=user)", ["cn"], limit=100, page=3)
        self.assertEqual((len(rows.rows), rows.truncated), (5, True))

    def test_a_stop_or_an_expired_deadline_sends_nothing(self):
        connection = fx.Connection(directory(3))
        stopped = new_reader(connection, gate=lambda: False).search(BASE, "(objectClass=user)", ["cn"])
        expired = new_reader(connection, seconds=-1).search(BASE, "(objectClass=user)", ["cn"])
        self.assertEqual(connection.calls, [])
        self.assertTrue(stopped.truncated and expired.truncated)

    def test_a_stop_in_the_middle_keeps_what_was_read_as_incomplete(self):
        calls = []
        def gate():
            calls.append(1)
            return len(calls) < 3
        connection = fx.Connection(directory(9))
        result = new_reader(connection, gate=gate).search(BASE, "(objectClass=user)", ["cn"], limit=100, page=2)
        self.assertEqual(len(result.rows), 4)
        self.assertTrue(result.truncated)

    def test_rows_can_be_streamed_to_a_callback_without_being_kept(self):
        seen = []
        result = new_reader(fx.Connection(directory(5))).search(BASE, "(objectClass=user)", ["sAMAccountName"], page=2, on_row=seen.append)
        self.assertEqual((len(seen), result.count, result.rows), (5, 5, []))

    def test_failures_are_classified_not_raised(self):
        cases = {"InsufficientAccess": ("permission_denied", fx.LDAPInsufficientAccessRightsResult()), "NoSuchObject": ("not_checked", fx.LDAPNoSuchObjectResult()),
                 "other": ("error", RuntimeError("boom"))}
        for name, (outcome, error) in cases.items():
            connection = fx.Connection(directory(), hook=lambda *_args, error=error: error)
            result = new_reader(connection).search(BASE, "(objectClass=*)", ["cn"])
            self.assertEqual(result.outcome, outcome, name)
            self.assertNotIn("boom", result.reason)
            self.assertFalse(result.complete)

    def test_result_codes_are_classified(self):
        for code, outcome, truncated in ((50, "permission_denied", False), (32, "not_checked", False), (4, "observed", True), (1, "error", False)):
            connection = fx.Connection(directory(), hook=lambda *_args, code=code: {"response": [], "result": {"result": code}})
            result = new_reader(connection).search(BASE, "(objectClass=*)", ["cn"])
            self.assertEqual((result.outcome, result.truncated), (outcome, truncated), code)

    def test_referrals_are_never_followed_and_make_the_answer_incomplete(self):
        hook = lambda *_args: {"response": [{"type": "searchResRef", "uri": ["ldap://other.example/DC=x"]}]}
        result = new_reader(fx.Connection(directory(), hook=hook)).search(BASE, "(objectClass=*)", ["cn"])
        self.assertTrue(result.referrals and result.truncated)

    def test_a_base_search_that_returns_several_entries_is_truncated(self):
        entry = {"type": "searchResEntry", "dn": "CN=a," + BASE, "attributes": {"cn": "a"}, "raw_attributes": {}}
        hook = lambda *_args: {"response": [dict(entry) for _ in range(10)]}
        result = new_reader(fx.Connection(directory(), hook=hook)).search(BASE, "(objectClass=*)", ["cn"], scope="BASE")
        self.assertTrue(result.truncated)


class NormaliseTests(unittest.TestCase):
    def row(self, attributes, raw=None):
        return reader.normalise({"dn": "CN=x," + BASE, "attributes": attributes, "raw_attributes": raw or {}})

    def test_typed_values(self):
        row = self.row({"userAccountControl": "512", "sAMAccountName": b"alice", "objectSid": fx.sid_bytes(fx.DOMAIN_SID + "-500"), "objectClass": ["top", "user"],
                        "servicePrincipalName": ["a/b", "c/d"], "whenCreated": "20260101000000.0Z"})
        self.assertEqual(row["a"], {"userAccountControl": 512, "sAMAccountName": "alice", "objectSid": fx.DOMAIN_SID + "-500", "objectClass": ["top", "user"],
                                    "servicePrincipalName": ["a/b", "c/d"], "whenCreated": "20260101000000.0Z"})
        self.assertEqual(row["counts"]["servicePrincipalName"], 2)

    def test_invalid_values_are_left_out_not_guessed(self):
        row = self.row({"userAccountControl": "lots", "objectSid": "garbage", "pwdLastSet": [1, 2]})
        self.assertEqual(row["a"], {})
        self.assertEqual(row["partial"], ["pwdLastSet"])

    def test_binary_values_come_from_the_raw_attributes_and_ranged_values_are_marked_partial(self):
        row = self.row({}, {"nTSecurityDescriptor": [b"\x01"], "servicePrincipalName;range=0-49": None})
        self.assertEqual(row["raw"], {"nTSecurityDescriptor": [b"\x01"]})
        ranged = self.row({"servicePrincipalName;range=0-49": ["a/b"]})
        self.assertEqual(ranged["partial"], ["servicePrincipalName"])

    def test_long_lists_keep_a_bounded_prefix_and_the_true_count(self):
        row = self.row({"servicePrincipalName": [f"s/{index}" for index in range(120)]})
        self.assertEqual((len(row["a"]["servicePrincipalName"]), row["counts"]["servicePrincipalName"]), (reader.LIST_LIMIT, 120))


if __name__ == "__main__":
    unittest.main()
