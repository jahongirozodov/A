"""Active Directory policy controls from already-collected domain evidence."""
import unittest

from backend.arkon.ad_policy import evaluate_domain_policy
from backend.arkon.network import evidence


TARGET = "192.0.2.10"
PORT = 636
CONTROL_IDS = {
    "AD-PASSWORD-COMPLEXITY",
    "AD-REVERSIBLE",
    "AD-PASSWORD-MIN-LENGTH",
    "AD-PASSWORD-HISTORY",
    "AD-PASSWORD-AGE",
    "AD-LOCKOUT-THRESHOLD",
    "AD-LOCKOUT-DURATION",
}


def domain_evidence(attributes):
    return evidence("ldaps_domain_policy", TARGET, {
        "baseDn": "DC=test,DC=example",
        "attributes": attributes,
        "fineGrainedPoliciesAssessed": False,
    })


class DomainPolicyTests(unittest.TestCase):
    def evaluate(self, attributes):
        checks, findings = evaluate_domain_policy(TARGET, PORT, domain_evidence(attributes))
        self.assertEqual({check["id"] for check in checks}, CONTROL_IDS)
        self.assertEqual(len(checks), len(CONTROL_IDS))
        return {check["id"]: check for check in checks}, findings

    def test_typed_domain_values_are_reported_without_numeric_compliance_claims(self):
        checks, findings = self.evaluate({
            "pwdProperties": ["1"],
            "minPwdLength": 14,
            "pwdHistoryLength": [24],
            "minPwdAge": ["-864000000000"],
            "maxPwdAge": "-36288000000000",
            "lockoutThreshold": "10",
            "lockoutDuration": ["-9000000000"],
        })

        self.assertFalse(findings)
        self.assertEqual(checks["AD-PASSWORD-COMPLEXITY"]["outcome"], "pass")
        self.assertEqual(checks["AD-REVERSIBLE"]["outcome"], "pass")
        for control, amounts in {
            "AD-PASSWORD-MIN-LENGTH": ("14",),
            "AD-PASSWORD-HISTORY": ("24",),
            "AD-PASSWORD-AGE": ("1 kun", "42 kun"),
            "AD-LOCKOUT-THRESHOLD": ("10",),
            "AD-LOCKOUT-DURATION": ("15 daqiqa",),
        }.items():
            with self.subTest(control=control):
                self.assertEqual(checks[control]["outcome"], "observed")
                for amount in amounts:
                    self.assertIn(amount, checks[control]["reason"])
                self.assertFalse(checks[control]["evidence"]["details"]["fineGrainedPoliciesAssessed"])

    def test_weak_flags_generate_findings_from_the_original_policy_evidence(self):
        proof = domain_evidence({"pwdProperties": 16})
        checks, findings = evaluate_domain_policy(TARGET, PORT, proof)
        by_id = {check["id"]: check for check in checks}

        self.assertEqual({item["checkId"] for item in findings}, {"AD-PASSWORD-COMPLEXITY", "AD-REVERSIBLE"})
        for item in findings:
            self.assertEqual(by_id[item["checkId"]]["outcome"], "finding")
            self.assertEqual(item["evidence"], proof)
            self.assertEqual(by_id[item["checkId"]]["evidence"], proof)
            self.assertEqual(item["ip"], TARGET)
            self.assertEqual(item["port"], PORT)

    def test_unusable_flags_neither_pass_nor_erase_independent_observations(self):
        for value in (None, [], [0, 1], [1, 1], True, 16.0, "0x10", "1e0", "-1", 1 << 31, {}):
            with self.subTest(value=value):
                checks, findings = self.evaluate({"pwdProperties": value, "minPwdLength": 14})
                self.assertEqual(checks["AD-PASSWORD-COMPLEXITY"]["outcome"], "not_checked")
                self.assertEqual(checks["AD-REVERSIBLE"]["outcome"], "not_checked")
                self.assertEqual(checks["AD-PASSWORD-MIN-LENGTH"]["outcome"], "observed")
                self.assertFalse(findings)

    def test_zero_and_never_sentinels_preserve_different_policy_meanings(self):
        for special in (0, "-9223372036854775808"):
            with self.subTest(special=special):
                checks, findings = self.evaluate({
                    "minPwdAge": 0,
                    "maxPwdAge": special,
                    "lockoutThreshold": 0,
                    "lockoutDuration": special,
                })
                for identifier in ("AD-PASSWORD-AGE", "AD-LOCKOUT-THRESHOLD", "AD-LOCKOUT-DURATION"):
                    self.assertEqual(checks[identifier]["outcome"], "observed")
                self.assertIn("cheklanmagan", checks["AD-PASSWORD-AGE"]["reason"])
                self.assertIn("o‘chirilgan", checks["AD-LOCKOUT-THRESHOLD"]["reason"])
                self.assertIn("qo‘lda", checks["AD-LOCKOUT-DURATION"]["reason"])
                self.assertIn("o‘chirilgan", checks["AD-LOCKOUT-DURATION"]["reason"])
                self.assertFalse(findings)

    def test_missing_or_invalid_numeric_values_do_not_become_observations(self):
        checks, findings = self.evaluate({
            "minPwdLength": -1,
            "pwdHistoryLength": 65_536,
            "maxPwdAge": 1,
            "minPwdAge": 0,
            "lockoutThreshold": True,
            "lockoutDuration": ["-9223372036854775809"],
        })
        self.assertEqual({check["outcome"] for check in checks.values()}, {"not_checked"})
        self.assertFalse(findings)

        checks, findings = self.evaluate({"minPwdAge": 0, "lockoutThreshold": 0})
        self.assertEqual(checks["AD-PASSWORD-AGE"]["outcome"], "not_checked")
        self.assertEqual(checks["AD-LOCKOUT-DURATION"]["outcome"], "not_checked")
        self.assertFalse(findings)

    def test_unavailable_policy_has_no_findings_and_preserves_access_status(self):
        reason = "Domen siyosatini o‘qish uchun ruxsat yetarli emas."
        checks, findings = evaluate_domain_policy(TARGET, PORT, None, "permission_denied", reason)

        self.assertEqual({check["id"] for check in checks}, CONTROL_IDS)
        self.assertEqual({check["outcome"] for check in checks}, {"permission_denied"})
        self.assertEqual({check["reason"] for check in checks}, {reason})
        self.assertTrue(all(check["evidence"] is None for check in checks))
        self.assertFalse(findings)
