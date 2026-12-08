"""Dalilga asoslangan Linux nazoratlari uchun oflayn sinovlar."""
import unittest

from backend.arkon.linux_controls import evaluate_linux_controls


IP = "192.0.2.14"
PORT = 2222


def evidence(output, *, exit_code=0, truncated=False):
    return {"method": "ssh_read_only", "target": IP,
            "details": {"output": output, "exitCode": exit_code, "truncated": truncated}}


def outcomes(checks):
    return {item["id"]: item["outcome"] for item in checks}


class LinuxControlsTests(unittest.TestCase):
    def test_ssh_general_setting_yields_scoped_pass_or_finding(self):
        proof = evidence("permitrootlogin yes\npermitemptypasswords no")
        checks, findings = evaluate_linux_controls(IP, PORT, "LIN-SSH", proof)

        self.assertEqual(outcomes(checks), {"LIN-SSH-ROOT": "finding", "LIN-SSH-EMPTY-PASSWORD": "pass"})
        self.assertTrue(all("Match" in item["reason"] for item in checks))
        self.assertEqual([item["id"] for item in findings], ["85b16cdfdba845b7b82d"])
        self.assertEqual(findings[0]["evidence"], proof)

        proof = evidence("permitrootlogin no\npermitemptypasswords yes")
        checks, findings = evaluate_linux_controls(IP, PORT, "LIN-SSH", proof)

        self.assertEqual(outcomes(checks), {"LIN-SSH-ROOT": "pass", "LIN-SSH-EMPTY-PASSWORD": "finding"})
        self.assertEqual([item["checkId"] for item in findings], ["LIN-SSH-EMPTY-PASSWORD"])

    def test_conditional_root_login_is_observed(self):
        for mode in ("prohibit-password", "without-password", "forced-commands-only"):
            with self.subTest(mode=mode):
                checks, findings = evaluate_linux_controls(IP, PORT, "LIN-SSH",
                                                          evidence(f"permitrootlogin {mode}\npermitemptypasswords no"))
                self.assertEqual(outcomes(checks)["LIN-SSH-ROOT"], "observed")
                self.assertEqual(findings, [])

    def test_ssh_distinguishes_missing_and_duplicate_fields(self):
        proof = evidence("permitrootlogin no\npermitrootlogin no\npermitemptypasswords no")
        checks, findings = evaluate_linux_controls(IP, PORT, "LIN-SSH", proof)
        self.assertEqual(outcomes(checks), {"LIN-SSH-ROOT": "not_checked", "LIN-SSH-EMPTY-PASSWORD": "pass"})
        self.assertEqual(findings, [])

        proof = evidence("permitrootlogin not-a-mode\npermitemptypasswords\npermitemptypasswords yes")
        checks, findings = evaluate_linux_controls(IP, PORT, "LIN-SSH", proof)
        self.assertEqual(outcomes(checks), {"LIN-SSH-ROOT": "not_checked", "LIN-SSH-EMPTY-PASSWORD": "not_checked"})
        self.assertEqual(findings, [])

    def test_current_clock_status_uses_stable_check_and_finding(self):
        for value, expected in (("yes", "pass"), ("no", "finding")):
            with self.subTest(value=value):
                proof = evidence(f"NTP=yes\nNTPSynchronized={value}")
                checks, findings = evaluate_linux_controls(IP, PORT, "LIN-TIME", proof)
                self.assertEqual(outcomes(checks), {"LIN-TIME": expected})
                self.assertIn("bir martalik", checks[0]["reason"])
                self.assertEqual([item["id"] for item in findings], ["549f0a00fa338f895299"] if value == "no" else [])
                if findings:
                    self.assertEqual(findings[0]["evidence"], proof)

    def test_clock_fragments_or_contradictory_status_are_not_assessed(self):
        for output in ("NTP=yes", "badNTPSynchronized=no", "NTPSynchronized=not-available",
                       "NTPSynchronized=yes\nNTPSynchronized=no", "NTPSynchronized=yes\nNTPSynchronized yes"):
            with self.subTest(output=output):
                checks, findings = evaluate_linux_controls(IP, PORT, "LIN-TIME", evidence(output))
                self.assertEqual(outcomes(checks), {"LIN-TIME": "not_checked"})
                self.assertEqual(findings, [])

    def test_selinux_reports_current_mode_without_app_armor_claim(self):
        for mode, expected in (("Enforcing", "pass"), ("Permissive", "finding"), ("Disabled", "observed"),
                               ("Enforcing\nPermissive", "not_checked")):
            with self.subTest(mode=mode):
                checks, findings = evaluate_linux_controls(IP, PORT, "LIN-SELINUX", evidence(mode))
                self.assertEqual(outcomes(checks), {"LIN-SELINUX": expected})
                self.assertEqual([item["checkId"] for item in findings], ["LIN-SELINUX"] if expected == "finding" else [])
                self.assertIn("AppArmor", checks[0]["reason"])

    def test_failed_truncated_or_incomplete_evidence_cannot_be_pass_or_finding(self):
        for identifier, output, count in (
            ("LIN-SSH", "permitrootlogin no\npermitemptypasswords yes", 2),
            ("LIN-TIME", "NTPSynchronized=yes", 1),
            ("LIN-SELINUX", "Permissive", 1),
        ):
            for proof in (evidence(output, exit_code=1), evidence(output, exit_code=False),
                          evidence(output, truncated=True), evidence(output, truncated=None), {"details": {"output": output}}):
                with self.subTest(identifier=identifier, proof=proof):
                    checks, findings = evaluate_linux_controls(IP, PORT, identifier, proof)
                    self.assertEqual([item["outcome"] for item in checks], ["not_checked"] * count)
                    self.assertEqual(findings, [])

    def test_unrelated_inventory_does_not_gain_a_policy_result(self):
        self.assertEqual(evaluate_linux_controls(IP, PORT, "LIN-OS", evidence("NAME=Linux")), ([], []))
