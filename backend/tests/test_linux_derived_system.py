"""LNX-01 ... LNX-05, LNX-15 and LNX-19: positive, negative and unknown/truncated/denied cases on per-distribution fixtures."""
from __future__ import annotations

import json
import unittest

from backend.tests import linux_fixtures as F
from arkon.linux_analysis import linux_checks
from arkon.linux_commands import ABSENT, DENIED
from arkon.linux_read import CONTROL_IDS, DERIVED_METHOD
from arkon.network import check, evidence

DISTROS = ("ubuntu-22.04", "ubuntu-24.04", "debian-12", "rhel-9", "rocky-9", "almalinux-9", "generic")


def run(checks, advisories=None):
    results, findings = linux_checks(F.HOST, checks, advisories)
    return {item["id"]: item for item in results}, findings


def knowledge_match(thresholds=(), candidates=0):
    proof = evidence("offline_knowledge_lookup", F.HOST, {"queriedProductVersions": 4, "candidateCount": candidates, "fixThresholdCount": len(thresholds),
                                                          "fixThresholds": list(thresholds), "confirmedVulnerabilities": 0}, source="offline_knowledge")
    return check("KNOWLEDGE-MATCH", "Offline advisory mosligi", "observed", proof, "")


def advisory(basis, product="openssh-server", advisory_id="CVE-2024-6387", **extra):
    return {"id": f"cand-{advisory_id}-{product}", "advisoryId": advisory_id, "evidenceKind": "linux-package", "matchBasis": basis, "observedProduct": product, **extra}


class DerivedShapeTests(unittest.TestCase):
    def test_every_distribution_yields_each_control_once_with_source_hashes(self):
        for distro in DISTROS:
            for privileged in (False, True):
                with self.subTest(distro=distro, privileged=privileged):
                    checks = F.host_checks(distro, privileged)
                    controls, _ = run(checks)
                    self.assertEqual(tuple(controls), CONTROL_IDS)
                    raw = {item["id"]: item["evidence"]["sha256"] for item in checks if item.get("evidence")}
                    for identifier, item in controls.items():
                        self.assertEqual(item["status"], item["outcome"])
                        proof = item["evidence"]
                        if proof is None:
                            self.assertIn(item["outcome"], {"not_checked", "not_applicable", "permission_denied"}, identifier)
                            continue
                        self.assertEqual(proof["method"], DERIVED_METHOD)
                        self.assertEqual(proof["details"]["control"], identifier)
                        for source in proof["details"]["sources"]:
                            self.assertEqual(raw[source["checkId"]], source["sha256"])

    def test_a_host_never_read_over_ssh_gets_no_linux_control(self):
        self.assertEqual(linux_checks(F.HOST, F.host_checks(connected=False)), ([], []))
        self.assertEqual(linux_checks(F.HOST, []), ([], []))
        failed = F.host_checks(connected=False) + [check("LIN-CONNECT", "SSH", "permission_denied", reason="x")]
        self.assertEqual(linux_checks(F.HOST, failed), ([], []))

    def test_a_damaged_source_check_yields_an_error_not_an_exception_or_a_pass(self):
        checks = F.host_checks()
        for item in checks:
            if item["id"] == "LIN-OS":
                item["evidence"] = "broken"
        controls, _ = run(checks)
        self.assertEqual(controls["LNX-01"]["outcome"], "not_checked")
        self.assertEqual(controls["LNX-02"]["outcome"], "observed")

    def test_no_control_text_or_fact_carries_a_password_hash_or_private_key(self):
        text = json.dumps(run(F.host_checks("ubuntu-24.04", True))[0], ensure_ascii=False)
        for forbidden in ("$6$", "$y$", "BEGIN OPENSSH PRIVATE KEY", "password="):
            self.assertNotIn(forbidden, text)


class DistributionAndKernelTests(unittest.TestCase):
    def test_distribution_support_class_per_family(self):
        expected = {"ubuntu-22.04": "mvp", "ubuntu-24.04": "mvp", "debian-12": "mvp", "rhel-9": "mvp", "rocky-9": "mvp", "almalinux-9": "mvp", "generic": "generic"}
        for distro, support in expected.items():
            with self.subTest(distro=distro):
                item = run(F.host_checks(distro))[0]["LNX-01"]
                self.assertEqual(item["outcome"], "observed")
                self.assertEqual(item["evidence"]["details"]["supportClass"], support)
        self.assertIn("MVP ro‘yxatida", run(F.host_checks("generic"))[0]["LNX-01"]["reason"])

    def test_oracle_and_suse_are_marked_as_later_extension(self):
        checks = F.replace(F.host_checks(), "LIN-OS", 'NAME="Oracle Linux Server"\nID="ol"\nVERSION_ID="9.4"\nPRETTY_NAME="Oracle Linux Server 9.4"\n')
        item = run(checks)[0]["LNX-01"]
        self.assertEqual(item["evidence"]["details"]["supportClass"], "later")
        self.assertIn("keyingi kengaytirish", item["reason"])

    def test_distribution_is_unknown_for_duplicate_quoted_or_missing_data(self):
        cases = {"duplicate": 'ID=ubuntu\nID=debian\nVERSION_ID="1"\n', "unterminated": 'ID=ubuntu\nVERSION_ID="24.04\n', "empty-fields": "HOME_URL=x\n"}
        for name, text in cases.items():
            with self.subTest(name=name):
                self.assertEqual(run(F.replace(F.host_checks(), "LIN-OS", text))[0]["LNX-01"]["outcome"], "not_checked")
        self.assertEqual(run(F.without(F.host_checks(), "LIN-OS"))[0]["LNX-01"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-OS", "ID=ubuntu\n", truncated=True))[0]["LNX-01"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-OS", "ID=ubuntu\n", altered=True))[0]["LNX-01"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-OS", "", DENIED))[0]["LNX-01"]["outcome"], "permission_denied")
        self.assertEqual(run(F.host_checks() + [F.raw_check("LIN-OS", "ID=ubuntu\n")])[0]["LNX-01"]["outcome"], "not_checked")

    def test_rolling_distribution_without_version_id_is_observed_and_says_so(self):
        item = run(F.replace(F.host_checks(), "LIN-OS", 'NAME="Debian GNU/Linux"\nID=debian\nPRETTY_NAME="Debian GNU/Linux trixie/sid"\n'))[0]["LNX-01"]
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("Versiya raqami e’lon qilinmagan", item["reason"])

    def test_kernel_version_architecture_and_unknown_shapes(self):
        item = run(F.host_checks("ubuntu-24.04"))[0]["LNX-02"]
        self.assertEqual((item["outcome"], item["evidence"]["details"]["baseVersion"], item["evidence"]["details"]["architecture"]), ("observed", "6.8.0", "x86_64"))
        self.assertEqual(run(F.host_checks("generic"))[0]["LNX-02"]["evidence"]["details"]["release"], "6.6.14-0-lts")
        for text in ("Darwin 23.0.0 arm64\n", "Linux\n", "Linux 6.8.0 x86_64 GNU/Linux\nLinux 6.8.0 x86_64 GNU/Linux\n", "bash: uname: command not found\n"):
            with self.subTest(text=text):
                self.assertEqual(run(F.replace(F.host_checks(), "LIN-KERNEL", text))[0]["LNX-02"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-KERNEL", "Linux 6.8.0 x86_64\n", truncated=True))[0]["LNX-02"]["outcome"], "not_checked")


class PackageTests(unittest.TestCase):
    def test_package_inventory_counts_only_installed_dpkg_rows_and_lists_security_tools(self):
        item = run(F.host_checks("ubuntu-24.04"))[0]["LNX-04"]
        details = item["evidence"]["details"]
        self.assertEqual((item["outcome"], details["packageManager"], details["installedCount"], details["notInstalledStates"]), ("observed", "dpkg", 4, 1))
        self.assertIn("ufw", details["securityTools"])
        rpm = run(F.host_checks("rhel-9"))[0]["LNX-04"]["evidence"]["details"]
        self.assertEqual((rpm["packageManager"], rpm["installedCount"]), ("rpm", 4))

    def test_incomplete_invalid_mixed_or_empty_inventory_is_never_a_verdict(self):
        good = F.UBUNTU_PACKAGES
        cases = {"invalid-row": good + "garbage line\n", "mixed-managers": good + F.RPM_PACKAGES, "only-config-files": "dpkg\tx\tconfig-files\t1\tx\t1\n"}
        for name, text in cases.items():
            with self.subTest(name=name):
                self.assertEqual(run(F.replace(F.host_checks(), "LIN-PACKAGES", text))[0]["LNX-04"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-PACKAGES", good, truncated=True))[0]["LNX-04"]["outcome"], "not_checked")
        self.assertEqual(run(F.host_checks("generic"))[0]["LNX-04"]["outcome"], "not_checked")


class SecurityUpdateAndCveTests(unittest.TestCase):
    def setUp(self):
        self.checks = F.host_checks("ubuntu-24.04")

    def test_without_a_signed_advisory_set_the_state_is_unknown_never_pass(self):
        controls, findings = run(self.checks, [])
        for identifier in ("LNX-03", "LNX-05"):
            self.assertEqual(controls[identifier]["outcome"], "not_checked")
            self.assertIn("noma’lum", controls[identifier]["reason"])
        self.assertEqual(findings, [])
        failed = self.checks + [check("KNOWLEDGE-MATCH", "x", "not_checked", reason="Faol imzolangan oflayn bilim bazasi mavjud emas.")]
        controls, _ = run(failed, [])
        self.assertEqual((controls["LNX-03"]["outcome"], controls["LNX-05"]["outcome"]), ("not_checked", "not_checked"))
        self.assertIn("Faol imzolangan", controls["LNX-03"]["reason"])

    def test_package_below_the_distribution_fix_is_a_candidate_not_a_confirmed_finding(self):
        below = advisory("ubuntu_package_version", fixedVersion="1:9.6p1-3ubuntu13.6")
        controls, findings = run(self.checks + [knowledge_match()], [below])
        item = controls["LNX-03"]
        self.assertEqual(item["outcome"], "tentative")
        self.assertEqual(item["evidence"]["details"]["belowFixCount"], 1)
        self.assertFalse(item["evidence"]["details"]["patchOrBackportValidated"])
        self.assertEqual(findings, [])
        self.assertEqual(controls["LNX-05"]["outcome"], "tentative")
        self.assertTrue(controls["LNX-05"]["evidence"]["details"]["manualValidationRequired"])

    def test_met_fix_thresholds_are_observed_with_backport_awareness_and_never_pass(self):
        met = {"matchBasis": "ubuntu_fixed_threshold", "id": "CVE-2024-6387", "observedProduct": "openssh-server", "fixedVersion": "1:9.6p1-3ubuntu13.5"}
        upstream = advisory("cpe_version_range", fixThreshold=met)
        controls, _ = run(self.checks + [knowledge_match([met])], [upstream])
        self.assertEqual(controls["LNX-03"]["outcome"], "observed")
        self.assertEqual(controls["LNX-03"]["evidence"]["details"]["fixThresholdsMet"], 1)
        self.assertEqual(controls["LNX-05"]["outcome"], "observed")
        self.assertEqual(controls["LNX-05"]["evidence"]["details"]["withDistributionFixCount"], 1)
        self.assertIn("backport", controls["LNX-05"]["reason"])

    def test_upstream_candidate_without_distribution_fix_stays_a_candidate(self):
        controls, _ = run(self.checks + [knowledge_match(candidates=1)], [advisory("cpe_version_range")])
        self.assertEqual(controls["LNX-05"]["outcome"], "tentative")
        self.assertEqual(controls["LNX-03"]["outcome"], "not_checked")

    def test_no_match_in_the_signed_set_is_observed_and_states_it_is_not_proof_of_safety(self):
        controls, _ = run(self.checks + [knowledge_match()], [])
        self.assertEqual(controls["LNX-05"]["outcome"], "observed")
        self.assertIn("yo‘qligini tasdiqlamaydi", controls["LNX-05"]["reason"])
        self.assertEqual(controls["LNX-03"]["outcome"], "not_checked")

    def test_unsupported_distribution_and_unusable_inventory_are_unknown(self):
        controls, _ = run(F.host_checks("generic") + [knowledge_match()], [])
        self.assertEqual(controls["LNX-03"]["outcome"], "not_checked")
        broken = F.replace(self.checks, "LIN-PACKAGES", F.UBUNTU_PACKAGES, truncated=True) + [knowledge_match([{"matchBasis": "ubuntu_fixed_threshold"}])]
        controls, _ = run(broken, [advisory("ubuntu_package_version")])
        self.assertEqual((controls["LNX-03"]["outcome"], controls["LNX-05"]["outcome"]), ("not_checked", "not_checked"))
        forged = knowledge_match()
        forged["evidence"]["details"]["confirmedVulnerabilities"] = 1
        self.assertEqual(run(self.checks + [forged], [advisory("ubuntu_package_version")])[0]["LNX-03"]["outcome"], "not_checked")
        self.assertEqual(run(self.checks + [knowledge_match(), knowledge_match()], [advisory("ubuntu_package_version")])[0]["LNX-03"]["outcome"], "not_checked")


class MandatoryAccessControlTests(unittest.TestCase):
    def test_selinux_enforcing_passes_and_permissive_is_a_finding(self):
        controls, findings = run(F.host_checks("rhel-9"))
        self.assertEqual(controls["LNX-15"]["outcome"], "pass")
        controls, findings = run(F.replace(F.host_checks("rhel-9"), "LIN-SELINUX", "Permissive\n"))
        self.assertEqual(controls["LNX-15"]["outcome"], "finding")
        self.assertEqual([item["checkId"] for item in findings if item["checkId"] == "LNX-15"], ["LNX-15"])

    def test_apparmor_needs_enforced_profiles_to_pass(self):
        self.assertEqual(run(F.host_checks("ubuntu-24.04", True))[0]["LNX-15"]["outcome"], "pass")
        complain_only = F.replace(F.host_checks("ubuntu-24.04"), "LIN-APPARMOR", "enabled=Y\nprofiles=readable\nenforce=0\ncomplain=5\n")
        controls, findings = run(complain_only)
        self.assertEqual(controls["LNX-15"]["outcome"], "finding")
        self.assertTrue(any(item["checkId"] == "LNX-15" for item in findings))

    def test_apparmor_enabled_with_unreadable_profiles_is_not_a_pass(self):
        item = run(F.host_checks("ubuntu-24.04", False))[0]["LNX-15"]
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("root huquqi", item["reason"])

    def test_no_mechanism_is_observed_and_unreadable_sources_are_unknown(self):
        self.assertEqual(run(F.host_checks("generic"))[0]["LNX-15"]["outcome"], "observed")
        disabled = F.replace(F.replace(F.host_checks("rhel-9"), "LIN-SELINUX", "Disabled\n"), "LIN-APPARMOR", "", ABSENT)
        self.assertEqual(run(disabled)[0]["LNX-15"]["outcome"], "observed")
        denied = F.replace(F.replace(F.host_checks("rhel-9"), "LIN-SELINUX", "", DENIED), "LIN-APPARMOR", "", ABSENT)
        self.assertEqual(run(denied)[0]["LNX-15"]["outcome"], "permission_denied")
        garbled = F.replace(F.replace(F.host_checks("rhel-9"), "LIN-SELINUX", "Enforcin\n"), "LIN-APPARMOR", "", 127)
        self.assertEqual(run(garbled)[0]["LNX-15"]["outcome"], "not_checked")


class TimeTests(unittest.TestCase):
    def test_synchronised_clock_passes_and_lists_configured_sources(self):
        item = run(F.host_checks("ubuntu-24.04"))[0]["LNX-19"]
        self.assertEqual(item["outcome"], "pass")
        self.assertEqual(item["evidence"]["details"]["configuredSources"], ["ntp1.example.uz", "ntp2.example.uz"])
        self.assertEqual(run(F.host_checks("rhel-9"))[0]["LNX-19"]["evidence"]["details"]["configuredSources"], ["2.rhel.pool.ntp.org"])

    def test_unsynchronised_clock_is_a_finding_and_garbled_or_missing_output_is_unknown(self):
        controls, findings = run(F.replace(F.host_checks(), "LIN-TIME", "NTP=no\nNTPSynchronized=no\n"))
        self.assertEqual(controls["LNX-19"]["outcome"], "finding")
        self.assertIn("LNX-19", [item["checkId"] for item in findings])
        for text in ("NTPSynchronized=maybe\n", "NTPSynchronized=yes\nNTPSynchronized=no\n", "NTP=yes\n"):
            with self.subTest(text=text):
                self.assertEqual(run(F.replace(F.host_checks(), "LIN-TIME", text))[0]["LNX-19"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-TIME", "", 127))[0]["LNX-19"]["outcome"], "not_checked")

    def test_missing_source_files_do_not_block_the_sync_verdict_but_are_reported(self):
        item = run(F.replace(F.host_checks(), "LIN-TIME-SOURCES", "", ABSENT))[0]["LNX-19"]
        self.assertEqual(item["outcome"], "pass")
        self.assertFalse(item["evidence"]["details"]["sourcesReadable"])


if __name__ == "__main__":
    unittest.main()
