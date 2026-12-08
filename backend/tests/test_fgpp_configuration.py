"""Offline assessments of anonymized fine-grained policy definitions."""
import unittest

from backend.arkon.fgpp_configuration import evaluate_fgpp_configuration


POLICIES = "AD-FGPP-POLICIES"
COMPLEXITY = "AD-FGPP-COMPLEXITY"
REVERSIBLE = "AD-FGPP-REVERSIBLE"


def assess(settings):
    return {identifier: (assessment, details) for identifier, _, assessment, details, _ in
            evaluate_fgpp_configuration(settings)}


class FineGrainedPolicyConfigurationTests(unittest.TestCase):
    def test_reports_declared_values_by_ordinal_and_omits_extraneous_text(self):
        controls = evaluate_fgpp_configuration({
            "complete": True,
            "domain": "PRIVATE-DOMAIN",
            "policies": [
                {"name": "PRIVATE-NAME", "appliesTo": ["PRIVATE-GROUP"], "password": "PRIVATE-SECRET",
                 "minPasswordLength": 14, "passwordHistoryCount": 24, "lockoutThreshold": 6,
                 "complexityEnabled": True, "reversibleEncryptionEnabled": False},
                {"minPasswordLength": 16, "passwordHistoryCount": 0, "lockoutThreshold": 0,
                 "complexityEnabled": True, "reversibleEncryptionEnabled": False},
            ],
        })
        indexed = {identifier: (assessment, details) for identifier, _, assessment, details, _ in controls}
        self.assertEqual({identifier: assessment for identifier, (assessment, _) in indexed.items()}, {
            POLICIES: "observed", COMPLEXITY: "pass", REVERSIBLE: "pass",
        })
        self.assertEqual(indexed[POLICIES][1]["policies"], [
            {"ordinal": 1, "minPasswordLength": 14, "passwordHistoryCount": 24, "lockoutThreshold": 6,
             "complexityEnabled": True, "reversibleEncryptionEnabled": False},
            {"ordinal": 2, "minPasswordLength": 16, "passwordHistoryCount": 0, "lockoutThreshold": 0,
             "complexityEnabled": True, "reversibleEncryptionEnabled": False},
        ])
        self.assertNotIn("PRIVATE-", repr(controls))

    def test_partial_list_reports_explicit_deviations_without_a_pass(self):
        settings = {"policies": [
            None, {"complexityEnabled": False}, {"reversibleEncryptionEnabled": True},
            {"complexityEnabled": True, "reversibleEncryptionEnabled": False},
        ]}
        controls = assess(settings)
        self.assertEqual(controls[POLICIES][0], "observed")
        self.assertEqual(controls[COMPLEXITY], ("finding", {
            "reportedComplete": None, "policyCount": 4, "knownPolicyCount": 2, "deviationOrdinals": [2],
        }))
        self.assertEqual(controls[REVERSIBLE], ("finding", {
            "reportedComplete": None, "policyCount": 4, "knownPolicyCount": 2, "deviationOrdinals": [3],
        }))

    def test_missing_and_malformed_values_do_not_gain_a_default(self):
        controls = assess({"complete": True, "policies": [
            {"minPasswordLength": True, "passwordHistoryCount": 1025, "lockoutThreshold": 65536,
             "complexityEnabled": "true", "reversibleEncryptionEnabled": 0},
            {"minPasswordLength": 256, "passwordHistoryCount": 0, "lockoutThreshold": 1,
             "complexityEnabled": True, "reversibleEncryptionEnabled": False},
        ]})
        summary = controls[POLICIES][1]
        self.assertEqual(summary["policies"], [
            {"ordinal": 2, "passwordHistoryCount": 0, "lockoutThreshold": 1,
             "complexityEnabled": True, "reversibleEncryptionEnabled": False},
        ])
        self.assertEqual(summary["missingByField"]["minPasswordLength"], 2)
        self.assertEqual(summary["missingByField"]["passwordHistoryCount"], 1)
        self.assertEqual(controls[COMPLEXITY][0], "not_checked")
        self.assertEqual(controls[REVERSIBLE][0], "not_checked")

    def test_positive_flags_require_an_explicit_complete_list(self):
        policy = {"complexityEnabled": True, "reversibleEncryptionEnabled": False}
        for complete in (None, False, 1):
            with self.subTest(complete=complete):
                controls = assess({"complete": complete, "policies": [policy]})
                self.assertEqual(controls[COMPLEXITY][0], "not_checked")
                self.assertEqual(controls[REVERSIBLE][0], "not_checked")

    def test_complete_empty_list_is_observed_with_no_flag_assessment(self):
        controls = assess({"complete": True, "policies": []})
        self.assertEqual(controls[POLICIES][0], "observed")
        self.assertEqual(controls[POLICIES][1]["policyCount"], 0)
        self.assertEqual(controls[COMPLEXITY][0], "not_checked")
        self.assertEqual(controls[REVERSIBLE][0], "not_checked")

    def test_missing_or_oversized_policy_lists_are_not_assessed(self):
        for settings in (None, {"complete": True}, {"policies": {}},
                         {"complete": True, "policies": [{"complexityEnabled": False}] * 101}):
            with self.subTest(settings_type=type(settings).__name__):
                controls = assess(settings)
                self.assertEqual(set(controls), {POLICIES, COMPLEXITY, REVERSIBLE})
                self.assertTrue(all(assessment == "not_checked" for assessment, _ in controls.values()))
