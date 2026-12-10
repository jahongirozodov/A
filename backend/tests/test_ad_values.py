"""Strict parsers of the values Active Directory returns: a damaged or unknown value is unknown, never a guess."""
from __future__ import annotations

from datetime import datetime, timezone
import struct
import unittest

from backend.arkon import ad_values as v
from backend.tests import ad_fixtures as fx

DOMAIN = "S-1-5-21-111-222-333"


class NumberAndTimeTests(unittest.TestCase):
    def test_integer_accepts_digits_and_rejects_everything_else(self):
        self.assertEqual(v.integer("42"), 42)
        self.assertEqual(v.integer(b"-7"), -7)
        self.assertEqual(v.integer(["12"]), 12)
        for bad in (True, "4 2", "0x10", "", ["1", "2"], None, 1.5, "9" * 25, b"\xff"):
            self.assertIsNone(v.integer(bad), repr(bad))
        self.assertIsNone(v.integer(5, 6, 9))

    def test_filetime_treats_zero_never_and_overflow_as_unknown(self):
        self.assertEqual(v.filetime(fx.ticks(10)).date(), datetime(2026, 11, 29, tzinfo=timezone.utc).date())
        for value in (0, "0", str(v.NEVER), -1, "x", None, 1 << 70):
            self.assertIsNone(v.filetime(value), repr(value))

    def test_generalized_time_and_age(self):
        moment = v.generalized_time("20261101120000.0Z")
        self.assertEqual(v.age_days(moment, fx.NOW), 38)
        self.assertIsNone(v.generalized_time("2026-11-01"))
        self.assertIsNone(v.generalized_time("20261301120000.0Z"))
        self.assertIsNone(v.age_days(None, fx.NOW))
        self.assertEqual(v.parse_iso(v.iso(moment)), moment)


class DistinguishedNameTests(unittest.TestCase):
    def test_dn_parts_are_compared_without_case_or_spacing(self):
        self.assertEqual(v.dn_key("CN=A, DC=Corp ,DC=Test"), v.dn_key("cn=a,dc=corp,dc=test"))
        self.assertEqual(v.dn_domain("DC=corp,DC=example,DC=test"), "corp.example.test")
        self.assertIsNone(v.dn_domain("CN=x,DC=corp"))
        self.assertEqual(v.dn_rdn(r"CN=Smith\, John,OU=Staff,DC=x"), ("cn", "Smith, John"))
        self.assertEqual(v.dn_parent(r"CN=Smith\, John,OU=Staff,DC=x"), "OU=Staff,DC=x")

    def test_malformed_dns_are_none(self):
        for bad in ("", "CN=a,,DC=b", "noequals", "CN=,DC=x", None, 5, "CN=a\x00,DC=b", "CN=" + "a" * 3000):
            self.assertIsNone(v.split_dn(bad), repr(bad)[:40])


class SidTests(unittest.TestCase):
    def test_binary_sid_needs_the_exact_length(self):
        raw = fx.sid_bytes(DOMAIN + "-512")
        self.assertEqual(v.sid_from_bytes(raw), DOMAIN + "-512")
        self.assertIsNone(v.sid_from_bytes(raw[:-1]))
        self.assertIsNone(v.sid_from_bytes(raw + b"\x00"))
        self.assertIsNone(v.sid_from_bytes(b"\x02" + raw[1:]))
        self.assertIsNone(v.sid_from_bytes(bytes((1, 0)) + bytes(6)))
        self.assertIsNone(v.sid_from_bytes("S-1-5-21"))

    def test_sid_text_and_filter(self):
        self.assertEqual(v.sid_text("s-1-5-32-544"), "S-1-5-32-544")
        self.assertIsNone(v.sid_text("S-1-5"))
        self.assertIsNone(v.sid_text("S-1-5-x"))
        self.assertEqual(v.sid_filter("S-1-5-32-544"), "\\01\\02\\00\\00\\00\\00\\00\\05\\20\\00\\00\\00\\20\\02\\00\\00")
        with self.assertRaises(ValueError):
            v.sid_filter("not a sid")
        self.assertEqual((v.sid_rid(DOMAIN + "-519"), v.sid_prefix(DOMAIN + "-519")), (519, DOMAIN))

    def test_well_known_and_broad_principals(self):
        self.assertEqual(v.well_known("S-1-5-11"), "Authenticated Users")
        self.assertEqual(v.well_known(DOMAIN + "-512"), "Domain Admins")
        self.assertIsNone(v.well_known(DOMAIN + "-1105"))
        self.assertIsNone(v.well_known("S-1-5-21-512"))  # a domain-less SID is not a domain account
        for sid in ("S-1-1-0", "S-1-5-11", DOMAIN + "-513", DOMAIN + "-515", DOMAIN + "-501", "S-1-5-32-545"):
            self.assertTrue(v.is_broad(sid), sid)
        for sid in (DOMAIN + "-512", DOMAIN + "-1105", "S-1-5-32-544", None, "garbage"):
            self.assertFalse(v.is_broad(sid), repr(sid))


class SecurityDescriptorTests(unittest.TestCase):
    def test_a_descriptor_is_read_into_plain_aces(self):
        raw = fx.make_descriptor([(0, 0, 0x10000000, "S-1-5-18", None), (5, 0x10, 0x100, DOMAIN + "-2002", "00299570-246d-11d0-a768-00aa006e0529")])
        result = v.parse_security_descriptor(raw)
        self.assertTrue(result["daclPresent"])
        self.assertEqual(result["ownerSid"], "S-1-5-32-544")
        self.assertEqual([(ace["type"], ace["sid"], ace["mask"]) for ace in result["aces"]], [(0, "S-1-5-18", 0x10000000), (5, DOMAIN + "-2002", 0x100)])
        self.assertEqual(result["aces"][1]["objectType"], "00299570-246d-11d0-a768-00aa006e0529")
        self.assertEqual(result["aces"][1]["flags"], 0x10)

    def test_every_kind_of_damage_is_refused(self):
        good = fx.make_descriptor([(0, 0, 0x20, "S-1-5-18", None)])
        damaged = {"empty": b"", "not bytes": "text", "short": good[:12], "revision": b"\x02" + good[1:], "truncated acl": good[:30],
                   "ace size": good[:20] + good[20:28] + struct.pack("<BBH", 0, 0, 4000) + good[32:],
                   "dacl offset": good[:16] + struct.pack("<I", 5000) + good[20:], "owner offset": good[:4] + struct.pack("<I", 9000) + good[8:]}
        for name, raw in damaged.items():
            with self.assertRaises(ValueError, msg=name):
                v.parse_security_descriptor(raw)

    def test_unsupported_ace_types_are_recorded_never_interpreted(self):
        acl = struct.pack("<BBHHH", 2, 0, 8 + 8, 1, 0) + struct.pack("<BBHI", 2, 0, 8, 0xFFFFFFFF)  # a system-audit ACE
        header = struct.pack("<BBHIIII", 1, 0, 0x8000 | 0x4, 0, 0, 0, 20)
        result = v.parse_security_descriptor(header + acl)
        self.assertEqual(result["aces"], [{"type": 2, "flags": 0, "supported": False}])

    def test_rbcd_lists_allowed_sids_and_damage_is_none(self):
        raw = fx.make_descriptor([(0, 0, 0xF01FF, DOMAIN + "-1105", None), (1, 0, 0xF01FF, DOMAIN + "-1106", None)])
        self.assertEqual(v.parse_rbcd(raw), [DOMAIN + "-1105"])
        self.assertIsNone(v.parse_rbcd(raw[:25]))


class ZoneAndReplicationTests(unittest.TestCase):
    @staticmethod
    def prop(identifier, value, length=1):
        return struct.pack("<5I", length, 0, 0, 1, identifier) + bytes([value]) + bytes(length - 1)

    def test_zone_update_mode(self):
        for mode, name in ((0, "none"), (1, "nonsecure_and_secure"), (2, "secure_only")):
            self.assertEqual(v.ZONE_UPDATE[v.parse_dns_zone_update([self.prop(2, mode)])], name)
        self.assertEqual(v.parse_dns_zone_update([self.prop(1, 1), self.prop(2, 2, 4)]), 2)

    def test_zone_update_unknown_for_missing_repeated_or_inconsistent_properties(self):
        for values in (None, [], [self.prop(1, 1)], [self.prop(2, 2), self.prop(2, 1)], [self.prop(2, 7)], [b"\x00" * 10],
                       [struct.pack("<5I", 9, 0, 0, 1, 2) + b"\x02"]):
            self.assertIsNone(v.parse_dns_zone_update(values), repr(values)[:50])

    def test_replication_neighbours(self):
        rows = v.parse_replication_neighbors([fx.neighbor_xml(fx.BASE, "CN=NTDS Settings,CN=DC2", failures=3, result=8453)])
        self.assertEqual((rows[0]["dwLastSyncResult"], rows[0]["cNumConsecutiveSyncFailures"], rows[0]["pszNamingContext"]), (8453, 3, fx.BASE))

    def test_replication_values_that_are_not_the_expected_document_are_refused(self):
        good = fx.neighbor_xml(fx.BASE, "x")
        bad = {"entity": '<!DOCTYPE a [<!ENTITY b "c">]>' + good, "wrong root": "<OTHER/>", "not xml": "<<", "no result": good.replace("dwLastSyncResult", "other"),
               "no context": good.replace("pszNamingContext", "other"), "non numeric": good.replace("<dwLastSyncResult>0", "<dwLastSyncResult>zero"), "empty": [], "none": None}
        for name, value in bad.items():
            self.assertIsNone(v.parse_replication_neighbors(value if isinstance(value, (list, type(None))) else [value]), name)


if __name__ == "__main__":
    unittest.main()
