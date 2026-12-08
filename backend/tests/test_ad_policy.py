"""Active Directory policy controls from already-collected domain evidence."""
import unittest

from backend.arkon.ad_policy import evaluate_domain_policy, evaluate_ldaps_verification, evaluate_root_dse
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

        for identifier, value, unit in (
            ("AD-PASSWORD-MIN-LENGTH", 14, "characters"),
            ("AD-PASSWORD-HISTORY", 24, "passwords"),
            ("AD-LOCKOUT-THRESHOLD", 10, "attempts"),
        ):
            self.assertEqual(checks[identifier]["measurement"], {"value": value, "unit": unit})
            self.assertEqual(checks[identifier]["port"], PORT)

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
                self.assertEqual(checks["AD-LOCKOUT-THRESHOLD"]["measurement"], {"value": 0, "unit": "attempts"})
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
        self.assertTrue(all("measurement" not in check for check in checks.values()))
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

    def test_numeric_policy_measurements_do_not_accept_other_evidence_methods(self):
        proof = evidence("ldaps_rootdse", TARGET, {"attributes": {"minPwdLength": 14}})
        checks, _ = evaluate_domain_policy(TARGET, PORT, proof)
        by_id = {check["id"]: check for check in checks}
        self.assertEqual(by_id["AD-PASSWORD-MIN-LENGTH"]["outcome"], "not_checked")
        self.assertNotIn("measurement", by_id["AD-PASSWORD-MIN-LENGTH"])


class DirectoryMetadataTests(unittest.TestCase):
    def test_functional_levels_are_recorded_as_integers_without_support_claims(self):
        proof = evidence("ldaps_rootdse", TARGET, {"attributes": {"domainFunctionality": ["10"], "forestFunctionality": 7}})
        checks = {check["id"]: check for check in evaluate_root_dse(proof)}
        for identifier, value in (("AD-DOMAIN-FUNCTIONAL-LEVEL", 10), ("AD-FOREST-FUNCTIONAL-LEVEL", 7)):
            self.assertEqual(checks[identifier]["outcome"], "observed")
            self.assertEqual(checks[identifier]["measurement"], {"value": value, "unit": "level"})
            self.assertEqual(checks[identifier]["evidence"], proof)

    def test_ambiguous_or_malformed_functional_level_is_not_assessed(self):
        for attrs in (
            {},
            {"domainFunctionality": [7, 7]},
            {"domainFunctionality": True},
            {"domainFunctionality": 7.0},
            {"domainFunctionality": -1},
            {"domainFunctionality": "7\x00"},
            {"domainFunctionality": "7", "DOMAINFUNCTIONALITY": "7"},
            {"domainFunctionality;lang-en": "7"},
            {"domainFunctionality": 7, "domainFunctionality;range=0-*": "7"},
        ):
            with self.subTest(attrs=attrs):
                proof = evidence("ldaps_rootdse", TARGET, {"attributes": {**attrs, "forestFunctionality": "0"}})
                domain, forest = evaluate_root_dse(proof)
                self.assertEqual(domain["id"], "AD-DOMAIN-FUNCTIONAL-LEVEL")
                self.assertEqual(domain["outcome"], "not_checked")
                self.assertNotIn("measurement", domain)
                self.assertEqual(forest["measurement"], {"value": 0, "unit": "level"})

    def test_ldaps_control_passes_only_with_verified_transport_evidence(self):
        details = {"tlsVerified": True, "expectedIdentity": "dc.test.example", "referralsFollowed": False}
        proof = evidence("ldaps_verified_bind", TARGET, details)
        result = evaluate_ldaps_verification(proof)
        self.assertEqual(result["id"], "AD-LDAPS-VERIFIED")
        self.assertEqual(result["outcome"], "pass")
        self.assertEqual(result["evidence"], proof)

        for invalid in (
            None,
            {**proof, "source": "import"},
            evidence("ldaps_rootdse", TARGET, details),
            evidence("ldaps_verified_bind", TARGET, {**details, "tlsVerified": 1}),
            evidence("ldaps_verified_bind", TARGET, {**details, "referralsFollowed": 0}),
            evidence("ldaps_verified_bind", TARGET, {**details, "expectedIdentity": "   "}),
            evidence("ldaps_verified_bind", TARGET, {**details, "expectedIdentity": "*"}),
        ):
            with self.subTest(proof=invalid):
                self.assertEqual(evaluate_ldaps_verification(invalid)["outcome"], "not_checked")
