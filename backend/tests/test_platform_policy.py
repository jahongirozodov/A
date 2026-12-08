"""Organization thresholds affect measured platform controls in finalized audit evidence."""
from __future__ import annotations

from copy import deepcopy
import unittest

from arkon.analysis import enrich, validate_policy
from arkon.network import check, evidence
from arkon.reports import render_report


HOST = "192.0.2.7"


def measured(identifier, method, port, value, unit):
    proof = evidence(method, HOST, {"sample": "test"})
    item = check(identifier, identifier, "observed", proof)
    item.update(port=port, measurement={"value": value, "unit": unit})
    return item


def run(checks, source="network", demo=False):
    return {"auditId": "test-platform-policy", "source": source, "demo": demo, "scope": HOST,
            "complete": True, "devices": [{"id": "host-id", "ip": HOST, "checks": checks, "findings": []}],
            "findings": [], "coverage": {"planned": 1}}


class PlatformPolicyTests(unittest.TestCase):
    def test_validates_optional_thresholds_without_defaults(self):
        self.assertEqual(validate_policy({})["platformThresholds"], {})
        configured = {"linuxSshAuthTriesMax": 4, "adPasswordHistoryMin": 0}
        self.assertEqual(validate_policy({"platformThresholds": configured})["platformThresholds"], configured)
        invalid = (None, [], {"typo": 3}, {"adPasswordLengthMin": True}, {"linuxSshAuthTriesMax": 0},
                   {"adLockoutThresholdMax": 65536}, {"adPasswordHistoryMin": -1},
                   {"windowsDefenderSignatureAgeMaxDays": "7"})
        for thresholds in invalid:
            with self.subTest(thresholds=thresholds), self.assertRaises(ValueError):
                validate_policy({"platformThresholds": thresholds})

    def test_platform_thresholds_reach_totals_and_preserve_evidence(self):
        observations = [
            measured("WIN-DEFENDER-SIGNATURE-AGE", "winrm_https_cim", 5986, 7 * 86400 + 1, "seconds"),
            measured("LIN-SSH-MAX-AUTH-TRIES", "ssh_read_only", 2222, 4, "attempts"),
            measured("AD-PASSWORD-MIN-LENGTH", "ldaps_domain_policy", 636, 12, "characters"),
            measured("AD-PASSWORD-HISTORY", "ldaps_domain_policy", 636, 12, "passwords"),
        ]
        source = run(observations)
        before = deepcopy(source)
        policy = validate_policy({"version": 9, "platformThresholds": {"windowsDefenderSignatureAgeMaxDays": 7,
                                  "linuxSshAuthTriesMax": 4, "adPasswordLengthMin": 14}})
        compliance = {"version": 1, "requirements": [{"id": item["id"], "title": item["title"],
                                                        "checkIds": [item["id"]]} for item in observations]}
        result = enrich(source, {"policy": policy, "compliance": compliance})
        self.assertEqual(before, source)
        checks = result["devices"][0]["checks"]
        self.assertEqual([item["outcome"] for item in checks], ["finding", "pass", "finding", "observed"])
        self.assertEqual([item["status"] for item in result["compliance"]["requirements"]],
                         ["finding", "compliant", "finding", "not_checked"])
        self.assertEqual(result["checkMetrics"]["known"], 3)
        self.assertEqual(result["findings"], result["devices"][0]["findings"])
        self.assertEqual({item["deviceId"] for item in result["findings"]}, {"host-id"})
        self.assertEqual({item["port"] for item in result["findings"]}, {5986, 636})
        self.assertEqual(checks[0]["evidence"], observations[0]["evidence"])
        self.assertEqual(checks[0]["policyCriterion"]["policyVersion"], 9)
        html = render_report(result, "html")[0].decode()
        self.assertIn("WIN-DEFENDER-SIGNATURE-AGE", html)
        self.assertIn("7 kun", html)

    def test_unlimited_values_exceed_positive_upper_limits(self):
        source = run([measured("LIN-SSH-LOGIN-GRACE", "ssh_read_only", 22, 0, "seconds"),
                      measured("AD-LOCKOUT-THRESHOLD", "ldaps_domain_policy", 636, 0, "attempts")])
        policy = validate_policy({"platformThresholds": {"linuxSshLoginGraceMaxSeconds": 60, "adLockoutThresholdMax": 5}})
        result = enrich(source, {"policy": policy})
        self.assertEqual([item["outcome"] for item in result["devices"][0]["checks"]], ["finding", "finding"])

    def test_ambiguous_untrusted_and_invalid_measurements_stay_unassessed(self):
        correct = measured("LIN-SSH-MAX-AUTH-TRIES", "ssh_read_only", 22, 4, "attempts")
        wrong_method = measured("LIN-SSH-MAX-AUTH-TRIES", "ldaps_domain_policy", 22, 4, "attempts")
        wrong_unit = measured("LIN-SSH-MAX-AUTH-TRIES", "ssh_read_only", 22, 4, "seconds")
        wrong_type = measured("LIN-SSH-MAX-AUTH-TRIES", "ssh_read_only", 22, True, "attempts")
        chosen = {"platformThresholds": {"linuxSshAuthTriesMax": 4}}
        cases = [run([correct, correct]), run([wrong_method]), run([wrong_unit]), run([wrong_type]),
                 run([correct], source="import"), run([correct], demo=True), run([correct], source="neighbor_cache")]
        for source in cases:
            with self.subTest(source=source):
                result = enrich(source, {"policy": chosen})
                self.assertEqual(result["checkMetrics"]["known"], 0)
                self.assertEqual(result["findings"], [])


if __name__ == "__main__":
    unittest.main()
