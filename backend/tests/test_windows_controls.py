"""Windows control outcomes from controlled CIM subprocess responses."""
import json
import unittest
from unittest.mock import patch

from backend.arkon import collectors
from backend.arkon.analysis import enrich, validate_compliance


def observed(key, rows, *, truncated=False):
    return {"key": key, "status": "observed", "data": rows, "truncated": truncated}


def collect_records(*records):
    response = json.dumps({"connected": True, "records": records}).encode("utf-8")
    with patch.object(collectors.sys, "platform", "win32"), patch.object(collectors.subprocess, "Popen") as popen:
        popen.return_value.communicate.return_value = (response, b"")
        return collectors.collect_windows("127.0.0.1", {"username": "test-user", "password": "test-password"})


def checks_by_id(result):
    return {item["id"]: item for item in result["checks"]}


def firewall_rows(enabled=1):
    return [
        {"Name": name, "Enabled": enabled, "DefaultInboundAction": 4, "DefaultOutboundAction": 2}
        for name in ("Domain", "Private", "Public")
    ]


def smb_rows(enabled):
    return [{"EnableSMB1Protocol": enabled, "EnableSMB2Protocol": True,
             "RequireSecuritySignature": True, "EncryptData": False}]


def bitlocker_rows(status):
    return [{"DriveLetter": "C:", "ProtectionStatus": status, "ConversionStatus": 1}]


def defender_rows():
    return [{"AntivirusEnabled": True, "AMServiceEnabled": True, "RealTimeProtectionEnabled": True,
             "AntivirusSignatureLastUpdated": None}]


class WindowsControlTests(unittest.TestCase):
    def assert_outcome(self, checks, control, outcome):
        self.assertIn(control, checks)
        self.assertEqual(checks[control]['outcome'], outcome)

    def test_smb_finding_counts_against_compliance(self):
        result = collect_records(observed("defender", defender_rows()), observed("smb", smb_rows(True)))
        catalog = validate_compliance({"requirements": [
            {"id": "DEFENDER", "title": "Defender antivirusi", "checkIds": ["WIN-ANTIVIRUSENABLED"]},
            {"id": "SMB1", "title": "SMBv1 o‘chirilgan", "checkIds": ["WIN-SMB1"]},
        ]})
        audit = enrich({"devices": [{"id": "local", "checks": result["checks"]}],
                        "findings": result["findings"]}, {"compliance": catalog})

        self.assertEqual([item["checkId"] for item in audit["findings"]], ["WIN-SMB1"])
        self.assertEqual(audit["checkMetrics"]["compliancePercent"], 66.7)
        self.assertEqual(audit["compliance"]["percentage"], 50.0)
        mapped_smb = audit["compliance"]["requirements"][1]
        self.assertEqual(mapped_smb["status"], "finding")
        self.assertEqual(mapped_smb["missingChecks"], [])
        self.assertTrue(mapped_smb["coverageComplete"])

    def test_complete_controls_pass_with_explicit_safe_values(self):
        result = collect_records(observed("firewall", firewall_rows()),
                                 observed("smb", smb_rows(False)),
                                 observed("bitlocker", bitlocker_rows(1)))
        checks = checks_by_id(result)

        for control in ("WIN-FIREWALL-PROFILE", "WIN-SMB1", "WIN-BITLOCKER-PROTECTION"):
            with self.subTest(control=control):
                self.assert_outcome(checks, control, "pass")
                self.assertIsNotNone(checks[control]["evidence"])
        self.assertEqual(result["findings"], [])

    def test_firewall_and_bitlocker_findings_share_their_check_evidence(self):
        profiles = firewall_rows()
        profiles[1]["Enabled"] = 0
        result = collect_records(observed("firewall", profiles), observed("bitlocker", bitlocker_rows(0)))
        checks = checks_by_id(result)
        findings = {item["checkId"]: item for item in result["findings"]}

        for control in ("WIN-FIREWALL-PROFILE", "WIN-BITLOCKER-PROTECTION"):
            with self.subTest(control=control):
                self.assert_outcome(checks, control, "finding")
                self.assertEqual(checks[control]["evidence"], findings[control]["evidence"])

    def test_unknown_control_values_never_become_a_pass_or_finding(self):
        cases = [
            ("firewall", "WIN-FIREWALL-PROFILE", "Enabled", firewall_rows(), (None, "1", "True", 2, 0.0, [])),
            ("smb", "WIN-SMB1", "EnableSMB1Protocol", smb_rows(False), (None, "False", 0, 1, {})),
            ("bitlocker", "WIN-BITLOCKER-PROTECTION", "ProtectionStatus", bitlocker_rows(1),
             (None, "1", 2, False, True, 0.0)),
        ]
        for key, control, field, complete_rows, invalid_values in cases:
            incomplete_rows = [dict(row) for row in complete_rows]
            del incomplete_rows[0][field]
            invalid_rows = [[], incomplete_rows]
            for value in invalid_values:
                rows = [dict(row) for row in complete_rows]
                rows[0][field] = value
                invalid_rows.append(rows)
            for rows in invalid_rows:
                with self.subTest(control=control, rows=rows):
                    result = collect_records(observed(key, rows))
                    self.assert_outcome(checks_by_id(result), control, "not_checked")
                    self.assertEqual(result["findings"], [])

    def test_incomplete_firewall_profile_set_does_not_pass(self):
        domain, private, public = firewall_rows()
        for profiles in ([domain, private], [domain, private, private], [domain, private, dict(public, Name=None)]):
            with self.subTest(profiles=profiles):
                result = collect_records(observed("firewall", profiles))
                self.assert_outcome(checks_by_id(result), "WIN-FIREWALL-PROFILE", "not_checked")

    def test_malformed_and_denied_classes_preserve_other_class_outcomes(self):
        result = collect_records(
            None, observed("os", [7]),
            observed("firewall", [None, *firewall_rows()]),
            {"key": "bitlocker", "status": "permission_denied", "errorType": "CimException"},
            observed("smb", smb_rows(False)),
        )
        checks = checks_by_id(result)

        self.assert_outcome(checks, "WIN-FIREWALL-PROFILE", "not_checked")
        self.assert_outcome(checks, "WIN-BITLOCKER-PROTECTION", "permission_denied")
        self.assert_outcome(checks, "WIN-SMB1", "pass")

    def test_invalid_data_container_preserves_other_class_outcomes(self):
        for invalid_data in (None, "bad", {"ProtectionStatus": 1}):
            with self.subTest(invalid_data=invalid_data):
                result = collect_records(observed("bitlocker", invalid_data), observed("smb", smb_rows(False)))
                checks = checks_by_id(result)

                self.assert_outcome(checks, "WIN-BITLOCKER-PROTECTION", "not_checked")
                self.assert_outcome(checks, "WIN-SMB1", "pass")

    def test_truncated_controls_never_pass_and_keep_explicit_findings(self):
        result = collect_records(observed("defender", defender_rows(), truncated=True),
                                 observed("firewall", firewall_rows(), truncated=True),
                                 observed("smb", [None, *smb_rows(True)], truncated=True),
                                 observed("bitlocker", bitlocker_rows(1), truncated=True))
        checks = checks_by_id(result)

        for control in ("WIN-ANTIVIRUSENABLED", "WIN-REALTIMEPROTECTIONENABLED",
                        "WIN-FIREWALL-PROFILE", "WIN-BITLOCKER-PROTECTION"):
            with self.subTest(control=control):
                self.assert_outcome(checks, control, "not_checked")
                self.assertTrue(checks[control]["evidence"]["details"]["truncated"])
        self.assert_outcome(checks, "WIN-SMB1", "finding")
        self.assertEqual([item["checkId"] for item in result["findings"]], ["WIN-SMB1"])

    def test_missing_or_invalid_truncation_metadata_never_allows_pass(self):
        for record in ({"key": "smb", "status": "observed", "data": smb_rows(False)},
                       observed("smb", smb_rows(False), truncated="false"),
                       observed("smb", smb_rows(False), truncated=0)):
            with self.subTest(record=record):
                result = collect_records(record)
                self.assert_outcome(checks_by_id(result), "WIN-SMB1", "not_checked")

    def test_repeated_singleton_class_outcome_does_not_pass(self):
        result = collect_records(observed("smb", smb_rows(False) * 2))

        self.assert_outcome(checks_by_id(result), "WIN-SMB1", "not_checked")


if __name__ == "__main__":
    unittest.main()
