"""RPM ordering and Ubuntu/RPM release-scoped fix thresholds with synthetic records."""
import unittest

from arkon.distribution_fixes import (compare_rpm_versions, compile_distribution_fix, parse_source_rpm,
                                      rpm_release_key, rpmvercmp)


def fix(kind="rpm", **overrides):
    record = {"kind": kind, "id": "CVE-2026-9100", "package": "fixture",
              "release": "rhel-9" if kind == "rpm" else "jammy",
              "fixedVersion": "1:2.3.4-5.el9_4" if kind == "rpm" else "2.3.4-1ubuntu0.22.04.2"}
    return {**record, **overrides}


class RpmVersionTests(unittest.TestCase):
    def test_rpmvercmp_matches_rpm_segment_tilde_and_caret_order(self):
        cases = (
            ("1.0", "1.0", 0), ("1.0", "2.0", -1), ("2.0.1", "2.0", 1), ("2.0.1a", "2.0.1", 1),
            ("5.5p1", "5.5p2", -1), ("5.5p10", "5.5p1", 1), ("10xyz", "10.1xyz", -1), ("xyz10", "xyz10.1", -1),
            ("xyz.4", "8", -1), ("6.0.rc1", "6.0", 1), ("10b2", "10a1", 1), ("1.0aa", "1.0a", 1),
            ("10.0001", "10.1", 0), ("10.0001", "10.0039", -1), ("4.999.9", "5.0", -1),
            ("20101121", "20101120", 1), ("1_0", "1.0", 0), ("1.0.", "1.0", 0), ("a+", "a_", 0),
            ("1.0~rc1", "1.0", -1), ("1.0~rc1", "1.0~rc2", -1), ("1.0~rc1~git123", "1.0~rc1", -1),
            ("1.0^", "1.0", 1), ("1.0^git1", "1.0", 1), ("1.0^git1", "1.01", -1),
            ("1.0^20160101", "1.0.1", -1), ("1.0^20160101^git1", "1.0^20160101", 1),
            ("1.0~rc1^git1", "1.0~rc1", 1), ("1.0^git1~pre", "1.0^git1", -1), ("1.0^git1", "1.0~rc1", 1),
        )
        for left, right, expected in cases:
            with self.subTest(left=left, right=right):
                self.assertEqual(rpmvercmp(left, right), expected)
                self.assertEqual(rpmvercmp(right, left), -expected)

    def test_epoch_version_release_order(self):
        cases = (
            ("1:1.0-1.el9", "2.0-1.el9", 1), ("0:1.0-1.el9", "1.0-1.el9", 0), ("1.0-1.el9_4", "1.0-2.el9", -1),
            ("1.0-10.el9", "1.0-9.el9", 1), ("1.0-1.el9_10", "1.0-1.el9_9", 1), ("3.0.7-27.el9", "3.0.7-27.el9_4", -1),
        )
        for left, right, expected in cases:
            with self.subTest(left=left, right=right):
                self.assertEqual(compare_rpm_versions(left, right), expected)
                self.assertEqual(compare_rpm_versions(right, left), -expected)

    def test_rpm_versions_must_be_complete_ascii_fields(self):
        for value in (None, 1, "", "1.0", "1.0-", "-1", "x:1.0-1", "１.0-1", "1.0-1 ", "1.0-1\n", "1.0:2-1",
                      "1.0-1/el9", "12345678901:1.0-1", "1" * 300 + "-1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                compare_rpm_versions(value, "1.0-1")

    def test_source_rpm_takes_the_binary_epoch(self):
        self.assertEqual(parse_source_rpm("openssl-3.0.7-27.el9.src.rpm", None), ("openssl", "3.0.7-27.el9"))
        self.assertEqual(parse_source_rpm("openssl-3.0.7-27.el9.src.rpm", "1"), ("openssl", "1:3.0.7-27.el9"))
        self.assertEqual(parse_source_rpm("glibc-langpack-2.34-100.el9.nosrc.rpm", "0"), ("glibc-langpack", "2.34-100.el9"))
        for value in (None, "(none)", "openssl-3.0.7.src.rpm", "openssl-3.0.7-27.el9.rpm", "-1.0-1.src.rpm",
                      "bad name-1.0-1.el9.src.rpm"):
            with self.subTest(value=value):
                self.assertIsNone(parse_source_rpm(value, None))

    def test_release_key_uses_os_release_id_and_major_version(self):
        self.assertEqual(rpm_release_key("rhel", "9.4"), "rhel-9")
        self.assertEqual(rpm_release_key("rocky", "8.10"), "rocky-8")
        self.assertEqual(rpm_release_key("fedora", "41"), "fedora-41")
        self.assertEqual(rpm_release_key("amzn", "2023"), "amzn-2023")
        for distro, version in (("debian", "12"), ("rhel", None), ("rhel", ""), ("rhel", "09"), ("rhel", "nine")):
            with self.subTest(distro=distro, version=version):
                self.assertIsNone(rpm_release_key(distro, version))


class DistributionFixTests(unittest.TestCase):
    def test_rpm_fix_compares_only_builds_of_the_signed_release(self):
        rule = compile_distribution_fix(fix())
        self.assertEqual((rule.provider, rule.release, rule.package), ("Red Hat", "rhel-9", "fixture"))
        for installed, expected in (
            ("1:2.3.4-5.el9_4", 0), ("1:2.3.4-6.el9", 1), ("1:2.3.4-5.el9_3", -1), ("1:2.3.4-4.el9", -1),
            ("2.3.4-9.el9", -1), ("2:1.0-1.el9", 1),
            ("1:2.3.4-9.el8", None), ("1:2.3.4-9", None), ("1:2.3.4-9.fc41", None),
            ("1:2.3.4-9.module+el9.4.0+1234+abcdef", None), ("1:2.3.4-9.el9.el8", None), ("unknown", None),
        ):
            with self.subTest(installed=installed):
                self.assertEqual(rule.compare_installed(installed), expected)

    def test_rpm_provider_and_dist_tag_follow_the_distribution(self):
        fedora = compile_distribution_fix(fix(release="fedora-41", fixedVersion="2.0-3.fc41"))
        self.assertEqual(fedora.provider, "Fedora")
        self.assertEqual(fedora.compare_installed("2.0-4.fc41"), 1)
        self.assertIsNone(fedora.compare_installed("2.0-4.el9"))
        amazon = compile_distribution_fix(fix(release="amzn-2023", fixedVersion="2.0-3.amzn2023.0.1"))
        self.assertEqual(amazon.compare_installed("2.0-3.amzn2023.0.2"), 1)
        self.assertIsNone(amazon.compare_installed("2.0-3.amzn2.0.2"))

    def test_ubuntu_fix_uses_dpkg_order_and_rejects_other_release_markers(self):
        rule = compile_distribution_fix(fix("ubuntu"))
        self.assertEqual(rule.provider, "Ubuntu")
        for installed, expected in (
            ("2.3.4-1ubuntu0.22.04.2", 0), ("2.3.4-1ubuntu0.22.04.10", 1), ("2.3.4-1ubuntu0.22.04.1", -1),
            ("2.3.4-1ubuntu0.1", -1), ("2.3.4-1ubuntu1", 1), ("1:1.0-1", 1), ("2.3.4-1ubuntu0.22.04.2+esm1", 1),
            ("2.3.4-1ubuntu0.24.04.3", None), ("2.3.4-1~20.04.1", None), ("2.3.4-1~ubuntu24.04.1", None), ("bad version", None),
        ):
            with self.subTest(installed=installed):
                self.assertEqual(rule.compare_installed(installed), expected)

    def test_signed_records_require_exact_fields_and_release_consistency(self):
        invalid = (
            fix(kind="debian"), fix(id="TEMP-1"), fix(package="bad package"), fix(release="rhel"),
            fix(release="rhel-09"), fix(release="suse-15"), fix(fixedVersion="2.3.4"), fix(fixedVersion="2.3.4-5.el8"),
            fix(fixedVersion="2.3.4-5"), fix(fixedVersion="2.3.4-5.module+el9.4.0+1+a"), fix(fixedVersion=5),
            {**fix(), "severity": "high"},
            fix("ubuntu", release="22.04"), fix("ubuntu", release="noble"), fix("ubuntu", package="Fixture"),
            fix("ubuntu", fixedVersion="0"), fix("ubuntu", fixedVersion="2.3.4-1ubuntu0.24.04.1"),
        )
        for record in invalid:
            with self.subTest(record=record), self.assertRaises(ValueError):
                compile_distribution_fix(record)
        self.assertEqual(compile_distribution_fix(fix("ubuntu", release="noble",
                         fixedVersion="2.3.4-1ubuntu0.24.04.1")).release, "noble")


if __name__ == "__main__":
    unittest.main()
