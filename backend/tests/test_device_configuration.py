"""Strict interpretation of reported equipment configuration."""
import unittest

from arkon.device_configuration import DEVICE_EVALUATORS


def assessments(section, values):
    return {control: (assessment, details)
            for control, _title, assessment, details, _reason in DEVICE_EVALUATORS[section](values)}


class DeviceConfigurationTests(unittest.TestCase):
    def test_network_checks_record_only_the_declared_management_settings(self):
        for vlan in (1, 4094):
            with self.subTest(vlan=vlan):
                self.assertEqual(assessments("network", {
                    "managementVlanId": vlan, "managementAclBound": False, "rules": ["test-raw-rule"],
                }), {
                    "NET-MGMT-VLAN": ("observed", {"managementVlanId": vlan}),
                    "NET-MGMT-ACL": ("observed", {"managementAclBound": False}),
                })
        for vlan in (True, 0, 4095, "42", 42.0):
            with self.subTest(vlan=vlan):
                self.assertEqual(assessments("network", {
                    "managementVlanId": vlan, "managementAclBound": True,
                }), {
                    "NET-MGMT-VLAN": ("not_checked", {}),
                    "NET-MGMT-ACL": ("observed", {"managementAclBound": True}),
                })

    def test_flags_require_json_booleans(self):
        for section, control, field in (
            ("network", "NET-MGMT-ACL", "managementAclBound"),
            ("printer", "PRN-COMPLETED-JOBS", "retainCompletedJobs"),
            ("iot", "IOT-CLOUD-SERVICE", "cloudServiceEnabled"),
        ):
            for value in (True, False, 0, 1, "true", "false", None, []):
                with self.subTest(section=section, value=value):
                    expected = ("observed", {field: value}) if type(value) is bool else ("not_checked", {})
                    self.assertEqual(assessments(section, {field: value, "password": "test-secret"})[control], expected)

    def test_nvr_fixed_and_capacity_based_retention(self):
        for days in (1, 30, 2_147_483_647):
            with self.subTest(days=days):
                evidence = {"retentionMode": "fixed_days", "configuredRetentionDays": days}
                self.assertEqual(assessments("nvr", {**evidence, "recordingUrl": "test-url"}), {
                    "NVR-RETENTION-CONFIG": ("observed", evidence),
                })
        for evidence in ({"retentionMode": "capacity_based"},
                         {"retentionMode": "capacity_based", "configuredRetentionDays": None}):
            self.assertEqual(assessments("nvr", evidence), {
                "NVR-RETENTION-CONFIG": ("observed", {"retentionMode": "capacity_based"}),
            })

    def test_nvr_missing_invalid_and_contradictory_retention_is_unassessed(self):
        candidates = [{"retentionMode": "fixed_days", "configuredRetentionDays": days}
                      for days in (None, 0, -1, True, 30.0, "30", 2_147_483_648)] + [
            {"retentionMode": "capacity_based", "configuredRetentionDays": 30},
            {"retentionMode": "capacity_based", "configuredRetentionDays": "invalid"},
            {"retentionMode": "unknown", "configuredRetentionDays": 30},
            {"retentionMode": "unknown"}, {"retentionMode": "invalid"}, {"configuredRetentionDays": 30},
        ]
        for evidence in candidates:
            with self.subTest(evidence=evidence):
                self.assertEqual(assessments("nvr", evidence), {"NVR-RETENTION-CONFIG": ("not_checked", {})})

    def test_missing_or_non_object_sections_have_no_assessable_settings(self):
        for section in DEVICE_EVALUATORS:
            for evidence in (None, True, "settings", [], {}):
                with self.subTest(section=section, evidence=evidence):
                    outcomes = assessments(section, evidence)
                    self.assertTrue(outcomes)
                    self.assertEqual(set(outcome for outcome, _details in outcomes.values()), {"not_checked"})
                    self.assertFalse(any(details for _outcome, details in outcomes.values()))
