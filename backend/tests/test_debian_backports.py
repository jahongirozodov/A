"""Debian version ordering and fixed-version evidence with local fixtures."""
import unittest
from unittest.mock import Mock

from arkon.debian_backports import compare_debian_versions, compile_backport, gather_debian


def fixed_version(**overrides):
    return {"kind": "debian", "id": "CVE-2026-9000", "package": "fixture", "release": "bookworm",
            "fixedVersion": "1:2.3.4-1+deb12u2", **overrides}


class DebianVersionTests(unittest.TestCase):
    def test_policy_order_handles_epochs_final_hyphen_and_debian_revisions(self):
        cases = (
            ("1.2.3-9", "1:0.1-1", -1),
            ("2147483647:1.0-1", "2147483646:9.9-9", 1),
            ("1:1.0-beta-2", "1:1.0-beta-10", -1),
            ("1.0-1+deb12u10", "1.0-1+deb12u9", 1),
            ("0:1.00-01", "1.0-1", 0),
            ("1.0", "1.0-0", 0),
            ("1.0a0", "1.0a", 0),
            ("1.0-2~bpo12+1", "1.0-2", -1),
            ("1.0~~", "1.0~~a", -1),
            ("1.0~~a", "1.0~", -1),
            ("1.0~", "1.0", -1),
            ("1.0A", "1.0a", -1),
            ("1.0z", "1.0+", -1),
            ("1.0+", "1.0.", -1),
        )
        for left, right, expected in cases:
            with self.subTest(left=left, right=right):
                self.assertEqual(compare_debian_versions(left, right), expected)
                self.assertEqual(compare_debian_versions(right, left), -expected)

    def test_versions_must_be_complete_ascii_package_literals(self):
        for value in (None, 1, "", "１.0", " 1.0", "1.0\n", "1.0-", "x1.0", "1.0:2", "1.0^x", "<no-dsa>", "2147483648:1.0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                compare_debian_versions(value, "1.0")


class DebianBackportTests(unittest.TestCase):
    def test_fix_requires_the_exact_source_package_release_and_version(self):
        fix = compile_backport(fixed_version())
        self.assertEqual((fix.id, fix.package, fix.release, fix.fixed_version),
                         ("CVE-2026-9000", "fixture", "bookworm", "1:2.3.4-1+deb12u2"))
        for package, release, version, expected in (
            ("fixture", "bookworm", "1:2.3.4-1+deb12u1", False),
            ("fixture", "bookworm", "1:2.3.4-1+deb12u2", True),
            ("fixture", "bookworm", "1:2.3.4-1+deb12u10", True),
            ("fixture-dev", "bookworm", "1:2.3.4-1+deb12u2", False),
            ("fixture", "trixie", "1:2.3.4-1+deb12u2", False),
            ("fixture", "bookworm-backports", "1:10.0-1~bpo12+1", False),
            ("fixture", "bookworm", "1:10.0-1~bpo12+1", False),
            ("fixture", "bookworm", "1:10.0-1~bpo12u1", False),
            ("fixture", "bookworm", "unknown", False),
        ):
            with self.subTest(package=package, release=release, version=version):
                self.assertIs(fix.is_fixed(package=package, release=release, installed_version=version), expected)

    def test_backports_suite_has_an_independent_fix_threshold(self):
        fix = compile_backport(fixed_version(release="bookworm-backports", fixedVersion="2.0-1~bpo12+2"))
        self.assertTrue(fix.is_fixed(package="fixture", release="bookworm-backports", installed_version="2.0-1~bpo12+2"))
        self.assertFalse(fix.is_fixed(package="fixture", release="bookworm", installed_version="3.0-1"))

    def test_compare_installed_distinguishes_older_from_unconfirmed_package_origin(self):
        fix = compile_backport(fixed_version())
        self.assertEqual(fix.compare_installed("1:2.3.4-1+deb12u1"), -1)
        self.assertEqual(fix.compare_installed("1:2.3.4-1+deb12u2"), 0)
        self.assertEqual(fix.compare_installed("1:2.3.4-1+deb12u3"), 1)
        self.assertIsNone(fix.compare_installed("1:4.0-1~bpo12+1"))
        self.assertIsNone(fix.compare_installed("1:4.0-1+deb13u1"))
        self.assertIsNone(fix.compare_installed("unknown"))

        backport = compile_backport(fixed_version(release="bookworm-backports", fixedVersion="2.0-1~bpo12+2"))
        self.assertEqual(backport.compare_installed("2.0-1~bpo12+1"), -1)
        self.assertIsNone(backport.compare_installed("2.0-1~bpo13+2"))
        self.assertIsNone(backport.compare_installed("3.0-1"))

    def test_signed_fixed_version_records_reject_markers_and_release_aliases(self):
        for changes in ({"kind": "ubuntu"}, {"id": "TEMP-1"}, {"package": "fixture:amd64"},
                        {"release": "stable"}, {"release": "stable-backports"}, {"release": []},
                        {"fixedVersion": "0"}, {"fixedVersion": "0:0-0"}, {"fixedVersion": 0},
                        {"fixedVersion": "no-dsa"}, {"fixedVersion": "5.0-1~bpo12+1"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                compile_backport(fixed_version(**changes))

    def test_official_tracker_import_selects_explicit_packages_and_exact_release(self):
        def item(status, version, **extra):
            return {"releases": {"bookworm": {"status": status, "fixed_version": version, **extra}}}

        fixture = {
            "fixture": {
                "CVE-2026-9000": {"releases": {
                    "bookworm": {"status": "resolved", "fixed_version": "1:2.3.4-1+deb12u2"},
                    "bookworm-backports": {"status": "resolved", "fixed_version": "2.0-1~bpo12+2"},
                }},
                "CVE-2026-9001": item("resolved", "0"),
                "CVE-2026-9002": item("open", "1.0-9", nodsa="no DSA"),
                "CVE-2026-9003": item("undetermined", "1.0-9"),
                "CVE-2026-9004": item("resolved", "<no-dsa>"),
                "CVE-2026-9005": item("resolved", None, repositories={"bookworm": "9.0-1"}),
                "CVE-2026-9006": {"releases": {"trixie": {"status": "resolved", "fixed_version": "9.0-1"}}},
                "TEMP-9000": item("resolved", "1.0-9"),
            },
            "fixture-two": {"CVE-2026-9000": item("resolved", "3.0-1")},
            "untargeted": {"CVE-2026-9000": item("resolved", "9.0-1")},
        }
        fetch = Mock(return_value=fixture)
        self.assertEqual(gather_debian(fetch, release="bookworm", packages=("fixture-two", "fixture", "fixture")),
                         [fixed_version(), fixed_version(package="fixture-two", fixedVersion="3.0-1")])
        self.assertEqual(fetch.call_count, 1)
        self.assertEqual(fetch.call_args.args, ("https://security-tracker.debian.org/tracker/data/json",))
        self.assertEqual(gather_debian(fetch, release="bookworm-backports", packages=["fixture"]),
                         [fixed_version(release="bookworm-backports", fixedVersion="2.0-1~bpo12+2")])

    def test_unsupported_or_unbounded_selection_does_not_fetch(self):
        fetch = Mock()
        for release, packages in (("stable", ["fixture"]), ("bookworm", []), ("bookworm", "fixture"),
                                  ("bookworm", ["fixture;bad"]), ("bookworm", ["fixture"] * 501)):
            with self.subTest(release=release, packages=packages[:2]), self.assertRaises(ValueError):
                gather_debian(fetch, release=release, packages=packages)
        fetch.assert_not_called()
