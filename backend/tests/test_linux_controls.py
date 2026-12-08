"""Dalilga asoslangan Linux nazoratlari uchun oflayn sinovlar."""
import unittest

from backend.arkon.linux_controls import evaluate_linux_controls


IP = "192.0.2.14"
PORT = 2222
SSH_OBSERVATIONS = {
    "LIN-SSH-MAX-AUTH-TRIES": "not_checked",
    "LIN-SSH-LOGIN-GRACE": "not_checked",
    "LIN-SSH-X11-FORWARDING": "not_checked",
    "LIN-SSH-PUBLIC-KEY": "not_checked",
}


def evidence(output, *, exit_code=0, truncated=False):
    return {"method": "ssh_read_only", "target": IP,
            "details": {"output": output, "exitCode": exit_code, "truncated": truncated}}


def outcomes(checks):
    return {item["id"]: item["outcome"] for item in checks}


class LinuxControlsTests(unittest.TestCase):
    def test_ssh_general_setting_yields_scoped_pass_or_finding(self):
        proof = evidence("permitrootlogin yes\npermitemptypasswords no")
        checks, findings = evaluate_linux_controls(IP, PORT, "LIN-SSH", proof)

        self.assertEqual(outcomes(checks), {"LIN-SSH-ROOT": "finding", "LIN-SSH-EMPTY-PASSWORD": "pass", **SSH_OBSERVATIONS})
        self.assertTrue(all("Match" in item["reason"] for item in checks))
        self.assertEqual([item["id"] for item in findings], ["85b16cdfdba845b7b82d"])
        self.assertEqual(findings[0]["evidence"], proof)

        proof = evidence("permitrootlogin no\npermitemptypasswords yes")
        checks, findings = evaluate_linux_controls(IP, PORT, "LIN-SSH", proof)

        self.assertEqual(outcomes(checks), {"LIN-SSH-ROOT": "pass", "LIN-SSH-EMPTY-PASSWORD": "finding", **SSH_OBSERVATIONS})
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
        self.assertEqual(outcomes(checks), {"LIN-SSH-ROOT": "not_checked", "LIN-SSH-EMPTY-PASSWORD": "pass", **SSH_OBSERVATIONS})
        self.assertEqual(findings, [])

        proof = evidence("permitrootlogin not-a-mode\npermitemptypasswords\npermitemptypasswords yes")
        checks, findings = evaluate_linux_controls(IP, PORT, "LIN-SSH", proof)
        self.assertEqual(outcomes(checks), {
            "LIN-SSH-ROOT": "not_checked", "LIN-SSH-EMPTY-PASSWORD": "not_checked", **SSH_OBSERVATIONS,
        })
        self.assertEqual(findings, [])

    def test_ssh_numeric_controls_expose_measured_units_and_port(self):
        for grace, reason in ((0, "cheklanmagan"), (120, "120 soniya")):
            with self.subTest(grace=grace):
                proof = evidence(f"maxauthtries 4\nlogingracetime {grace}")
                checks, findings = evaluate_linux_controls(IP, PORT, "LIN-SSH", proof)
                checks = {item["id"]: item for item in checks}
                self.assertEqual(findings, [])
                for identifier, measurement in (
                    ("LIN-SSH-MAX-AUTH-TRIES", {"value": 4, "unit": "attempts"}),
                    ("LIN-SSH-LOGIN-GRACE", {"value": grace, "unit": "seconds"}),
                ):
                    check = checks[identifier]
                    self.assertEqual(check["outcome"], "observed")
                    self.assertEqual(check["measurement"], measurement)
                    self.assertEqual(check["port"], PORT)
                    self.assertEqual(check["evidence"], proof)
                    self.assertIn("Match", check["reason"])
                self.assertIn(reason, checks["LIN-SSH-LOGIN-GRACE"]["reason"])

    def test_ssh_numeric_controls_reject_malformed_or_ambiguous_values(self):
        for field, value, identifier in (
            ("maxauthtries", "0", "LIN-SSH-MAX-AUTH-TRIES"),
            ("maxauthtries", "+4", "LIN-SSH-MAX-AUTH-TRIES"),
            ("maxauthtries", "4\nMaxAuthTries 4", "LIN-SSH-MAX-AUTH-TRIES"),
            ("maxauthtries", "2147483648", "LIN-SSH-MAX-AUTH-TRIES"),
            ("logingracetime", "-1", "LIN-SSH-LOGIN-GRACE"),
            ("logingracetime", "10s", "LIN-SSH-LOGIN-GRACE"),
            ("logingracetime", "0.5", "LIN-SSH-LOGIN-GRACE"),
            ("logingracetime", "١٢٠", "LIN-SSH-LOGIN-GRACE"),
        ):
            with self.subTest(field=field, value=value):
                checks, findings = evaluate_linux_controls(IP, PORT, "LIN-SSH", evidence(f"{field} {value}"))
                item = next(check for check in checks if check["id"] == identifier)
                self.assertEqual(item["outcome"], "not_checked")
                self.assertNotIn("measurement", item)
                self.assertEqual(findings, [])

    def test_ssh_forwarding_and_public_key_are_observations(self):
        for state, reason in (("yes", "yoqilgan"), ("no", "o‘chirilgan"), ("invalid", None)):
            with self.subTest(state=state):
                checks, findings = evaluate_linux_controls(
                    IP, PORT, "LIN-SSH", evidence(f"x11forwarding {state}\npubkeyauthentication {state}"),
                )
                by_id = {check["id"]: check for check in checks}
                for identifier in ("LIN-SSH-X11-FORWARDING", "LIN-SSH-PUBLIC-KEY"):
                    self.assertEqual(by_id[identifier]["outcome"], "observed" if reason else "not_checked")
                    self.assertIn("Match", by_id[identifier]["reason"])
                    if reason:
                        self.assertIn(reason, by_id[identifier]["reason"])
                self.assertEqual(findings, [])

    def test_current_clock_status_uses_stable_check_and_finding(self):
        for value, expected in (("yes", "pass"), ("no", "finding")):
            with self.subTest(value=value):
                proof = evidence(f"NTP=yes\nNTPSynchronized={value}")
                checks, findings = evaluate_linux_controls(IP, PORT, "LIN-TIME", proof)
                self.assertEqual(outcomes(checks), {"LIN-TIME": expected, "LIN-TIME-NTP": "observed"})
                self.assertIn("bir martalik", checks[0]["reason"])
                self.assertEqual([item["id"] for item in findings], ["549f0a00fa338f895299"] if value == "no" else [])
                if findings:
                    self.assertEqual(findings[0]["evidence"], proof)

    def test_clock_fragments_or_contradictory_status_are_not_assessed(self):
        for output in ("NTP=yes", "badNTPSynchronized=no", "NTPSynchronized=not-available",
                       "NTPSynchronized=yes\nNTPSynchronized=no", "NTPSynchronized=yes\nNTPSynchronized yes"):
            with self.subTest(output=output):
                checks, findings = evaluate_linux_controls(IP, PORT, "LIN-TIME", evidence(output))
                self.assertEqual(outcomes(checks)["LIN-TIME"], "not_checked")
                self.assertEqual(findings, [])

    def test_ntp_setting_does_not_imply_that_time_is_synchronized(self):
        for output, expected, reason in (
            ("NTP=yes", "observed", "yoqilgan"),
            ("NTP=no", "observed", "o‘chirilgan"),
            ("NTP=yes\nNTP=no", "not_checked", "dalil"),
            ("NTP=enabled", "not_checked", "dalil"),
        ):
            with self.subTest(output=output):
                checks, findings = evaluate_linux_controls(IP, PORT, "LIN-TIME", evidence(output))
                by_id = {check["id"]: check for check in checks}
                self.assertEqual(by_id["LIN-TIME"]["outcome"], "not_checked")
                self.assertEqual(by_id["LIN-TIME-NTP"]["outcome"], expected)
                self.assertIn(reason, by_id["LIN-TIME-NTP"]["reason"])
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
            ("LIN-SSH", "permitrootlogin no\npermitemptypasswords yes\nmaxauthtries 4\nlogingracetime 30"
             "\nx11forwarding yes\npubkeyauthentication yes", 6),
            ("LIN-TIME", "NTPSynchronized=yes\nNTP=yes", 2),
            ("LIN-SELINUX", "Permissive", 1),
        ):
            for proof in (evidence(output, exit_code=1), evidence(output, exit_code=False),
                          evidence(output, truncated=True), evidence(output, truncated=None), {"details": {"output": output}}):
                with self.subTest(identifier=identifier, proof=proof):
                    checks, findings = evaluate_linux_controls(IP, PORT, identifier, proof)
                    self.assertEqual([item["outcome"] for item in checks], ["not_checked"] * count)
                    self.assertTrue(all("measurement" not in item for item in checks))
                    self.assertEqual(findings, [])

    def test_unrelated_inventory_does_not_gain_a_policy_result(self):
        self.assertEqual(evaluate_linux_controls(IP, PORT, "LIN-OS", evidence("NAME=Linux")), ([], []))
