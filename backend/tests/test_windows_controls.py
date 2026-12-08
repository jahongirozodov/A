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


def collect_records(*records, port=5986):
    with windows_response(*records):
        return collectors.collect_windows("127.0.0.1", {"username": "test-user", "password": "test-password", "port": port})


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
    def test_smb_signing_does_not_apply_when_both_smb_versions_are_disabled(self):
        rows = [{"EnableSMB1Protocol": False, "EnableSMB2Protocol": False,
                 "RequireSecuritySignature": False, "EncryptData": False}]
        result = collect_records(observed("smb", rows))
        checks = checks_by_id(result)
        self.assert_outcome(checks, "WIN-SMB-SIGNING", "not_applicable")
        self.assert_outcome(checks, "WIN-SMB-ENCRYPTION", "observed")
        self.assertEqual(result["findings"], [])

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

    def test_build_revision_requires_successful_registry_reads(self):
        valid = {"CurrentBuildNumber": "22631", "CurrentBuildNumberResult": 0, "UBR": 3155, "UBRResult": 0}
        checks = checks_by_id(collect_records(observed("osBuild", [valid])))
        self.assert_outcome(checks, "WIN-OSBUILD", "observed")
        self.assertEqual(checks["WIN-OSBUILD"]["evidence"]["details"]["records"], [valid])
        for changes, outcome in (({"UBRResult": 5}, "permission_denied"), ({"CurrentBuildNumberResult": 5}, "permission_denied"),
                                 ({"UBRResult": 2}, "not_checked"), ({"UBR": None}, "not_checked"),
                                 ({"UBR": "3155"}, "not_checked"), ({"UBR": -1}, "not_checked"),
                                 ({"UBR": True}, "not_checked"), ({"CurrentBuildNumber": "022631"}, "not_checked"),
                                 ({"CurrentBuildNumber": "22631a"}, "not_checked"), ({"UBRResult": "0"}, "not_checked")):
            with self.subTest(changes=changes):
                checks = checks_by_id(collect_records(observed("osBuild", [{**valid, **changes}])))
                self.assert_outcome(checks, "WIN-OSBUILD", outcome)
        checks = checks_by_id(collect_records(observed("osBuild", [valid, valid])))
        self.assert_outcome(checks, "WIN-OSBUILD", "not_checked")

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
        self.assertEqual(audit["checkMetrics"]["compliancePercent"], 80.0)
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

    def test_smb_signing_reports_only_a_server_requirement(self):
        for required, expected in ((True, "pass"), (False, "finding")):
            with self.subTest(required=required):
                row = dict(smb_rows(False)[0], RequireSecuritySignature=required)
                result = collect_records(observed("smb", [row]))
                status = checks_by_id(result)["WIN-SMB-SIGNING"]
                self.assertEqual(status["outcome"], expected)
                self.assertEqual(status["evidence"]["details"]["records"], [row])
                if required:
                    self.assertEqual(result["findings"], [])
                else:
                    item, = result["findings"]
                    self.assertEqual(item["checkId"], "WIN-SMB-SIGNING")
                    self.assertEqual(item["evidence"], status["evidence"])

    def test_smb_encryption_reports_configuration_as_observed(self):
        reasons = {}
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                row = dict(smb_rows(False)[0], EncryptData=enabled)
                result = collect_records(observed("smb", [row]))
                status = checks_by_id(result)["WIN-SMB-ENCRYPTION"]
                self.assertEqual(status["outcome"], "observed")
                self.assertEqual(status["evidence"]["details"]["records"], [row])
                self.assertEqual(result["findings"], [])
                reasons[enabled] = status["reason"]
        self.assertNotEqual(reasons[True], reasons[False])

    def test_new_smb_controls_require_complete_unambiguous_boolean_values(self):
        valid = observed("smb", smb_rows(False))
        off = dict(smb_rows(False)[0], RequireSecuritySignature=False, EncryptData=True)
        bad_value = dict(off, RequireSecuritySignature=1, EncryptData="true")
        missing = {"EnableSMB1Protocol": False}
        cases = (
            ((observed("smb", [missing]),), "not_checked"),
            ((observed("smb", [bad_value]),), "not_checked"),
            ((observed("smb", [off], truncated=True),), "not_checked"),
            ((observed("smb", [off, off]),), "not_checked"),
            ((valid, observed("smb", [off])), "not_checked"),
            (({"key": "smb", "status": "permission_denied"},), "permission_denied"),
        )
        for records, expected in cases:
            with self.subTest(records=records):
                result = collect_records(*records)
                for identifier in ("WIN-SMB-SIGNING", "WIN-SMB-ENCRYPTION"):
                    self.assert_outcome(checks_by_id(result), identifier, expected)
                self.assertFalse(result["findings"])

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

    def test_firewall_default_inbound_action_assesses_complete_profile_configuration(self):
        profiles = firewall_rows()
        result = collect_records(observed("firewall", profiles))
        self.assert_outcome(checks_by_id(result), "WIN-FIREWALL-DEFAULT-INBOUND", "pass")
        self.assertFalse(result["findings"])

        profiles[1]["DefaultInboundAction"] = 2
        result = collect_records(observed("firewall", profiles))
        status = checks_by_id(result)["WIN-FIREWALL-DEFAULT-INBOUND"]
        self.assertEqual(status["outcome"], "finding")
        item, = result["findings"]
        self.assertEqual(item["checkId"], status["id"])
        self.assertEqual(item["evidence"], status["evidence"])

    def test_firewall_default_inbound_action_requires_typed_values_and_complete_profiles(self):
        for label, rows, truncated in (
            ("missing", firewall_rows()[:2], False),
            ("duplicate", firewall_rows() + firewall_rows()[:1], False),
            ("truncated", firewall_rows(), True),
            ("unknown enum", [dict(row, DefaultInboundAction=0) for row in firewall_rows()], False),
            ("invalid type", [dict(row, DefaultInboundAction="4") for row in firewall_rows()], False),
            ("disabled", firewall_rows(enabled=0), False),
        ):
            with self.subTest(case=label):
                result = collect_records(observed("firewall", rows, truncated=truncated))
                self.assert_outcome(checks_by_id(result), "WIN-FIREWALL-DEFAULT-INBOUND", "not_checked")
                self.assertFalse(any(item["checkId"] == "WIN-FIREWALL-DEFAULT-INBOUND" for item in result["findings"]))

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

    def test_defender_signature_age_is_a_measurement_at_the_evidence_time(self):
        cases = (
            ("2025-03-01T14:59:58.900+05:00", 2),
            ("2025-03-01T10:00:00.2499999Z", 1),
            ("/Date(1740823200000)/", 1),
            ("/Date(1740823199000+0500)/", 2),
        )
        for raw, seconds in cases:
            with self.subTest(raw=raw), patch.object(network, "utc_now", return_value="2025-03-01T10:00:00.250Z"):
                row = dict(defender_rows()[0], AntivirusSignatureLastUpdated=raw)
                result = collect_records(observed("defender", [row]), port=15986)
                status = checks_by_id(result)["WIN-DEFENDER-SIGNATURE-AGE"]
                self.assertEqual(status["outcome"], "observed")
                self.assertEqual(status["measurement"], {"value": seconds, "unit": "seconds"})
                self.assertEqual(status["port"], 15986)
                self.assertEqual(status["evidence"]["method"], "winrm_https_cim")
                self.assertEqual(status["evidence"]["details"]["records"], [row])
                self.assertFalse(result["findings"])

    def test_defender_signature_age_rejects_ambiguous_future_or_incomplete_evidence(self):
        complete = dict(defender_rows()[0], AntivirusSignatureLastUpdated="2025-03-01T09:59:59Z")
        cases = [((observed("defender", [dict(complete, AntivirusSignatureLastUpdated=value)]),), "not_checked")
                 for value in (None, True, [], "", "bad", "2025-03-01T09:59:59", "2025-03-01T09:59:59-00:00",
                               "2025-03-01T10:00:00.2500001Z", "0001-01-01T00:00:00Z", "/Date(0)/",
                               "/Date(1740823200000+0599)/", "/Date(9999999999999)/")]
        cases += [
            ((observed("defender", [complete], truncated=True),), "not_checked"),
            (({"key": "defender", "status": "observed", "data": [complete]},), "not_checked"),
            ((observed("defender", [complete, complete]),), "not_checked"),
            ((observed("defender", [complete]), observed("defender", [complete])), "not_checked"),
            (({"key": "defender", "status": "permission_denied"},), "permission_denied"),
        ]
        for records, expected in cases:
            with self.subTest(records=records), patch.object(network, "utc_now", return_value="2025-03-01T10:00:00.250Z"):
                result = collect_records(*records)
                status = checks_by_id(result)["WIN-DEFENDER-SIGNATURE-AGE"]
                self.assertEqual(status["outcome"], expected)
                self.assertNotIn("measurement", status)
                self.assertFalse(result["findings"])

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
