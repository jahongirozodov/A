"""Windows control outcomes from controlled CIM subprocess responses."""
import json
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from backend.arkon import collectors, network
from backend.arkon.analysis import enrich, validate_compliance
from backend.arkon.engine import AuditEngine
from backend.tests.test_engine import authorized, until


def observed(key, rows, *, truncated=False):
    return {"key": key, "status": "observed", "data": rows, "truncated": truncated}


@contextmanager
def windows_response(*records):
    response = json.dumps({"connected": True, "records": records}).encode("utf-8")
    with (
        patch.object(collectors, "sys", SimpleNamespace(platform="win32")),
        patch.object(collectors.subprocess, "Popen") as popen,
    ):
        popen.return_value.communicate.return_value = (response, b"")
        yield


def collect_records(*records):
    with windows_response(*records):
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

    def test_unusable_inventory_does_not_count_as_executed_or_checked(self):
        credential = {"kind": "windows", "scope": "127.0.0.1", "username": "test-user", "password": "test-password"}
        cases = (
            ("os", []), ("os", [7]), ("os", [{}]),
            ("os", [{"Caption": "Windows Test"}]), ("os", [{"Version": "10.0"}]),
            ("os", [{"Caption": "Windows Test", "Version": " "}]), ("os", [{"Caption": 10, "Version": "10.0"}]),
            ("shares", [{"Name": None, "Type": None, "Description": None}]),
            ("shares", [{"Name": "", "Type": [], "Description": {}}, {"Name": " \t", "Type": None, "Description": None}]),
        )
        for key, rows in cases:
            with self.subTest(key=key, rows=rows):
                engine = AuditEngine(credential_lookup=lambda _id: credential)
                with (
                    windows_response(observed(key, rows)),
                    patch.object(network.socket, "create_connection", side_effect=TimeoutError),
                ):
                    try:
                        engine.start(authorized(credentialIds=["windows-test"]))
                        audit = enrich(until(engine), {})
                    finally:
                        engine.shutdown()

                device, = audit["devices"]
                self.assertEqual(device["status"], "limited")
                self.assertFalse(device["responsive"])
                self.assertEqual(audit["coverage"]["checked"], 0)
                self.assertEqual(audit["checkMetrics"]["executed"], 0)
                self.assertIsNone(device["os"])
                self.assertNotIn(key, device["inventory"])
                self.assert_outcome(checks_by_id(device), "WIN-" + key.upper(), "not_checked")

    def test_empty_inventory_lists_are_observed_with_usable_os_identity(self):
        os_row = {"Caption": "Windows Test", "Version": "10.0", "BuildNumber": "12345",
                  "LastBootUpTime": None, "CSName": "SAMPLE"}
        result = collect_records(observed("os", [os_row]), observed("updates", []), observed("shares", []))
        checks = checks_by_id(result)

        self.assert_outcome(checks, "WIN-OS", "observed")
        self.assertEqual(result["inventory"]["osName"], "Windows Test")
        self.assertEqual(result["inventory"]["osVersion"], "10.0")
        for key in ("updates", "shares"):
            self.assert_outcome(checks, "WIN-" + key.upper(), "observed")
            self.assertEqual(result["inventory"][key], [])

    def test_inventory_rows_require_usable_values(self):
        cases = (
            ("updates", [7], "not_checked", None),
            ("shares", [None, "invalid", {}], "not_checked", None),
            ("shares", [{"Name": None, "Type": 0, "Description": ""}], "observed",
             [{"Name": None, "Type": 0, "Description": ""}]),
            ("localAccounts", [{"Name": "", "Disabled": False}], "observed", [{"Name": "", "Disabled": False}]),
        )
        for key, rows, outcome, inventory in cases:
            with self.subTest(key=key, rows=rows):
                result = collect_records(observed(key, rows))
                self.assert_outcome(checks_by_id(result), "WIN-" + key.upper(), outcome)
                self.assertEqual(result["inventory"].get(key), inventory)

    def test_smb_finding_counts_against_compliance(self):
        result = collect_records(observed("defender", defender_rows()), observed("smb", smb_rows(True)))
        catalog = validate_compliance({"requirements": [
            {"id": "DEFENDER", "title": "Defender antivirusi", "checkIds": ["WIN-ANTIVIRUSENABLED"]},
            {"id": "SMB1", "title": "SMBv1 o‘chirilgan", "checkIds": ["WIN-SMB1"]},
        ]})
        audit = enrich({"devices": [{"id": "local", "checks": result["checks"]}],
                        "findings": result["findings"]}, {"compliance": catalog})

        self.assertEqual([item["checkId"] for item in audit["findings"]], ["WIN-SMB1"])
        self.assertEqual(audit["checkMetrics"]["compliancePercent"], 75.0)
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

    def test_defender_service_uses_its_own_boolean_evidence(self):
        for service_enabled, expected in ((True, "pass"), (False, "finding")):
            with self.subTest(service_enabled=service_enabled):
                row = dict(defender_rows()[0], AMServiceEnabled=service_enabled)
                result = collect_records(observed("defender", [row]))
                checks = checks_by_id(result)
                self.assert_outcome(checks, "WIN-DEFENDER-SERVICE", expected)
                self.assert_outcome(checks, "WIN-ANTIVIRUSENABLED", "pass")
                self.assertEqual(checks["WIN-DEFENDER-SERVICE"]["evidence"]["details"]["records"], [row])
                if service_enabled:
                    self.assertEqual(result["findings"], [])
                else:
                    item, = result["findings"]
                    self.assertEqual(item["checkId"], "WIN-DEFENDER-SERVICE")
                    self.assertEqual(item["evidence"], checks["WIN-DEFENDER-SERVICE"]["evidence"])

    def test_defender_service_needs_complete_unambiguous_evidence(self):
        service = defender_rows()[0]
        absent = dict(service)
        del absent["AMServiceEnabled"]
        safe = observed("defender", [service])
        cases = (
            ((observed("defender", [absent]),), "not_checked"),
            ((observed("defender", [dict(service, AMServiceEnabled=1)]),), "not_checked"),
            ((observed("defender", [dict(service, AMServiceEnabled="true")]),), "not_checked"),
            ((observed("defender", [service, service]),), "not_checked"),
            ((safe, safe), "not_checked"),
            (({"key": "defender", "status": "permission_denied"},), "permission_denied"),
        )
        for records, expected in cases:
            with self.subTest(records=records):
                result = collect_records(*records)
                control, = [item for item in result["checks"] if item["id"] == "WIN-DEFENDER-SERVICE"]
                self.assertEqual(control["outcome"], expected)
                self.assertEqual(result["findings"], [])

    def test_bitlocker_protection_requires_consistent_conversion_evidence(self):
        encrypted, = bitlocker_rows(1)
        for conversion in (0, 2, 3, 4, 5, None, True, "1", 1.0):
            with self.subTest(conversion=conversion):
                other = dict(encrypted, DriveLetter="D:", ConversionStatus=conversion)
                if conversion is None:
                    del other["ConversionStatus"]
                result = collect_records(observed("bitlocker", [encrypted, other]))
                self.assert_outcome(checks_by_id(result), "WIN-BITLOCKER-PROTECTION", "not_checked")
                self.assertEqual(result["findings"], [])

    def test_bitlocker_explicit_unprotected_volume_is_a_finding_with_no_conversion_value(self):
        result = collect_records(observed("bitlocker", [{"DriveLetter": "C:", "ProtectionStatus": 0}]))
        check = checks_by_id(result)["WIN-BITLOCKER-PROTECTION"]
        item, = result["findings"]
        self.assertEqual(check["outcome"], "finding")
        self.assertEqual(item["checkId"], check["id"])
        self.assertEqual(item["evidence"], check["evidence"])

    def test_bitlocker_duplicate_drive_letters_do_not_pass(self):
        encrypted, = bitlocker_rows(1)
        rows = [dict(encrypted, DriveLetter="C:"), dict(encrypted, DriveLetter="c:")]
        result = collect_records(observed("bitlocker", rows))
        self.assert_outcome(checks_by_id(result), "WIN-BITLOCKER-PROTECTION", "not_checked")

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

        for control in ("WIN-ANTIVIRUSENABLED", "WIN-REALTIMEPROTECTIONENABLED", "WIN-DEFENDER-SERVICE",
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

    def test_duplicate_smb_envelopes_yield_one_conservative_compliance_observation(self):
        safe = observed("smb", smb_rows(False))
        unsafe = observed("smb", smb_rows(True))
        cases = (
            ("conflict", safe, unsafe, "finding"),
            ("repeated finding", unsafe, unsafe, "finding"),
            ("incomplete with explicit finding", safe, observed("smb", [7, *smb_rows(True)], truncated=True), "finding"),
            ("repeated pass", safe, safe, "not_checked"),
            ("truncated", safe, observed("smb", smb_rows(False), truncated=True), "not_checked"),
            ("invalid data", safe, observed("smb", None), "not_checked"),
            ("invalid state", safe, observed("smb", smb_rows("False")), "not_checked"),
            ("denied", safe, {"key": "smb", "status": "permission_denied", "errorType": "CimException"}, "not_checked"),
        )
        catalog = validate_compliance({"requirements": [
            {"id": "SMB1", "title": "SMBv1 o‘chirilgan", "checkIds": ["WIN-SMB1"]},
        ]})
        for label, first, second, outcome in cases:
            for order, pair in enumerate(((first, second), (second, first))):
                with self.subTest(case=label, order=order):
                    result = collect_records(*pair, observed("defender", defender_rows()))
                    checks = result["checks"]
                    self.assertEqual([item["outcome"] for item in checks if item["id"] == "WIN-SMB"], ["not_checked"])
                    control, = [item for item in checks if item["id"] == "WIN-SMB1"]
                    self.assertEqual(control["outcome"], outcome)
                    self.assertEqual(len(checks), len({item["id"] for item in checks}))
                    expected_findings = ["WIN-SMB1"] if outcome == "finding" else []
                    self.assertEqual([item["checkId"] for item in result["findings"]], expected_findings)
                    if expected_findings:
                        self.assertEqual(control["evidence"], result["findings"][0]["evidence"])
                        self.assertTrue(any(row["EnableSMB1Protocol"] is True
                                            for row in control["evidence"]["details"]["records"]))

                    audit = enrich({"devices": [{"id": "local", "checks": checks}],
                                    "findings": result["findings"]}, {"compliance": catalog})
                    mapped, = audit["compliance"]["requirements"]
                    self.assertEqual(mapped["observations"], 1)
                    self.assertEqual(mapped["status"], outcome)
                    self.assertEqual(mapped["coverageComplete"], outcome == "finding")
                    self.assertEqual(audit["checkMetrics"]["compliancePercent"],
                                     75.0 if outcome == "finding" else 100.0)
                    self.assertEqual(audit["checkMetrics"]["executed"], 5 if outcome == "finding" else 4)

    def test_duplicate_os_envelopes_do_not_assign_an_arbitrary_identity(self):
        first = observed("os", [{"Caption": "Windows Test A", "Version": "1"}])
        second = observed("os", [{"Caption": "Windows Test B", "Version": "2"}])
        for pair in ((first, second), (second, first)):
            with self.subTest(pair=pair):
                result = collect_records(*pair)
                self.assertEqual([(item["id"], item["outcome"]) for item in result["checks"]],
                                 [("WIN-OS", "not_checked")])
                self.assertNotIn("osName", result["inventory"])
                self.assertNotIn("osVersion", result["inventory"])


if __name__ == "__main__":
    unittest.main()
