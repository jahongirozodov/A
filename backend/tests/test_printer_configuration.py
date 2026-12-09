"""Printer and IT IoT settings from operator-supplied equipment evidence (sections ``printer`` and ``iot``)."""
from __future__ import annotations

import json
import unittest

from backend.arkon.configuration_evidence import DEVICE_CONFIGURATION_FORMAT, configuration_checks, configuration_sections
from backend.arkon.device_configuration import DEVICE_EVALUATORS


def assessments(section, values):
    return {control: (assessment, details) for control, _title, assessment, details, _reason in DEVICE_EVALUATORS[section](values)}


def outcomes(section, values):
    return {control: assessment for control, (assessment, _details) in assessments(section, values).items()}


GOOD_PRINTER = {"retainCompletedJobs": False, "telnetEnabled": False, "ftpEnabled": False, "lpdEnabled": False, "rawPrintEnabled": False,
                "managementHttpsOnly": True, "snmpV1V2cEnabled": False, "snmpDefaultCommunityInUse": False, "factoryDefaultCredentialsInUse": False,
                "managementAuthenticationRequired": True, "documentStorageEncrypted": True, "completedJobRetentionHours": 24, "maxCompletedJobRetentionHours": 72}
GOOD_IOT = {"cloudServiceEnabled": False, "p2pEnabled": False, "remoteSupportEnabled": False, "ddnsEnabled": False, "telnetEnabled": False,
            "ftpEnabled": False, "httpEnabled": False, "managementHttpsOnly": True, "factoryDefaultCredentialsInUse": False, "managementAuthenticationRequired": True}


class PrinterTests(unittest.TestCase):
    def test_complete_good_evidence_passes_every_judged_control_and_the_job_setting_is_only_observed(self):
        result = outcomes("printer", GOOD_PRINTER)
        self.assertEqual(set(result), {"PRN-COMPLETED-JOBS", "PRN-LEGACY-PROTOCOLS", "PRN-MANAGEMENT-CHANNEL", "PRN-SNMP-CONFIG", "PRN-AUTHENTICATION-CONFIG", "PRN-DOCUMENT-STORAGE"})
        self.assertEqual(result["PRN-COMPLETED-JOBS"], "observed")
        self.assertEqual({value for key, value in result.items() if key != "PRN-COMPLETED-JOBS"}, {"pass"})

    def test_each_bad_setting_is_a_finding_of_its_own_control_only(self):
        cases = {"PRN-LEGACY-PROTOCOLS": {"lpdEnabled": True}, "PRN-MANAGEMENT-CHANNEL": {"managementHttpsOnly": False}, "PRN-SNMP-CONFIG": {"snmpDefaultCommunityInUse": True},
                 "PRN-AUTHENTICATION-CONFIG": {"factoryDefaultCredentialsInUse": True}, "PRN-DOCUMENT-STORAGE": {"documentStorageEncrypted": False}}
        for control, change in cases.items():
            result = outcomes("printer", {**GOOD_PRINTER, **change})
            self.assertEqual(result[control], "finding", control)
            self.assertEqual({key for key, value in result.items() if value == "finding"}, {control}, control)
        for change in ({"snmpV1V2cEnabled": True}, {"telnetEnabled": True}):
            self.assertIn("finding", outcomes("printer", {**GOOD_PRINTER, **change}).values())
        self.assertEqual(outcomes("printer", {**GOOD_PRINTER, "managementAuthenticationRequired": False})["PRN-AUTHENTICATION-CONFIG"], "finding")
        self.assertEqual(outcomes("printer", {**GOOD_PRINTER, "completedJobRetentionHours": 100})["PRN-DOCUMENT-STORAGE"], "finding")

    def test_a_missing_or_non_boolean_value_never_passes(self):
        for key, control in (("telnetEnabled", "PRN-LEGACY-PROTOCOLS"), ("snmpV1V2cEnabled", "PRN-SNMP-CONFIG"), ("managementAuthenticationRequired", "PRN-AUTHENTICATION-CONFIG"),
                             ("managementHttpsOnly", "PRN-MANAGEMENT-CHANNEL")):
            for value in (None, 0, 1, "false", "true", [], {}):
                changed = {**GOOD_PRINTER, key: value}
                self.assertEqual(assessments("printer", changed)[control], ("not_checked", {}), (key, value))
            missing = {name: value for name, value in GOOD_PRINTER.items() if name != key}
            # A control with other fields present is unknown; one whose only field is absent is not produced at all.
            self.assertEqual(assessments("printer", missing).get(control, ("not_checked",))[0], "not_checked", key)

    def test_a_known_bad_value_wins_over_an_unknown_one_but_unknowns_stay_unknown(self):
        self.assertEqual(outcomes("printer", {"telnetEnabled": True, "ftpEnabled": "x"})["PRN-LEGACY-PROTOCOLS"], "finding")
        self.assertEqual(outcomes("printer", {"telnetEnabled": False, "ftpEnabled": "x"})["PRN-LEGACY-PROTOCOLS"], "not_checked")

    def test_document_storage_needs_valid_numbers_and_never_guesses(self):
        for hours in (-1, 8761, True, 1.5, "24", None):
            result = assessments("printer", {**GOOD_PRINTER, "completedJobRetentionHours": hours})["PRN-DOCUMENT-STORAGE"]
            self.assertEqual(result, ("not_checked", {}), hours)
        self.assertEqual(assessments("printer", {"documentStorageEncrypted": True})["PRN-DOCUMENT-STORAGE"][0], "observed")
        self.assertEqual(assessments("printer", {"completedJobRetentionHours": 5})["PRN-DOCUMENT-STORAGE"], ("observed", {"completedJobRetentionHours": 5}))
        self.assertEqual(assessments("printer", {"documentStorageEncrypted": True, "completedJobRetentionHours": 5})["PRN-DOCUMENT-STORAGE"][0], "observed")
        self.assertEqual(assessments("printer", {**GOOD_PRINTER, "completedJobRetentionHours": 72})["PRN-DOCUMENT-STORAGE"][0], "pass")

    def test_only_allowlisted_fields_are_stored_and_nothing_secret_is_copied(self):
        polluted = {**GOOD_PRINTER, "password": "test-secret", "communityString": "test-secret", "jobs": ["secret-doc.pdf"], "serialNumber": "SN-1"}
        text = json.dumps([assessments("printer", polluted), DEVICE_EVALUATORS["printer"](polluted)])
        for forbidden in ("test-secret", "secret-doc", "SN-1"):
            self.assertNotIn(forbidden, text)

    def test_controls_other_than_the_original_one_appear_only_with_their_fields(self):
        self.assertEqual(set(outcomes("printer", {"retainCompletedJobs": False})), {"PRN-COMPLETED-JOBS"})
        self.assertEqual(set(outcomes("printer", {})), {"PRN-COMPLETED-JOBS"})
        self.assertEqual(set(outcomes("printer", {"managementHttpsOnly": True})), {"PRN-COMPLETED-JOBS", "PRN-MANAGEMENT-CHANNEL"})


class IotTests(unittest.TestCase):
    def test_complete_good_evidence_passes_every_judged_control_and_the_cloud_setting_is_only_observed(self):
        result = outcomes("iot", GOOD_IOT)
        self.assertEqual(set(result), {"IOT-CLOUD-SERVICE", "IOT-EXTERNAL-SERVICES", "IOT-LEGACY-PROTOCOLS", "IOT-MANAGEMENT-CHANNEL", "IOT-AUTHENTICATION-CONFIG"})
        self.assertEqual(result["IOT-CLOUD-SERVICE"], "observed")
        self.assertEqual({value for key, value in result.items() if key != "IOT-CLOUD-SERVICE"}, {"pass"})

    def test_each_bad_setting_is_a_finding_of_its_own_control_only(self):
        cases = {"IOT-EXTERNAL-SERVICES": {"remoteSupportEnabled": True}, "IOT-LEGACY-PROTOCOLS": {"httpEnabled": True}, "IOT-MANAGEMENT-CHANNEL": {"managementHttpsOnly": False},
                 "IOT-AUTHENTICATION-CONFIG": {"factoryDefaultCredentialsInUse": True}}
        for control, change in cases.items():
            result = outcomes("iot", {**GOOD_IOT, **change})
            self.assertEqual(result[control], "finding", control)
            self.assertEqual({key for key, value in result.items() if value == "finding"}, {control}, control)
        self.assertEqual(outcomes("iot", {**GOOD_IOT, "ddnsEnabled": True})["IOT-EXTERNAL-SERVICES"], "finding")
        self.assertEqual(outcomes("iot", {**GOOD_IOT, "p2pEnabled": "yes"})["IOT-EXTERNAL-SERVICES"], "not_checked")

    def test_controls_other_than_the_original_one_appear_only_with_their_fields(self):
        self.assertEqual(set(outcomes("iot", {"cloudServiceEnabled": True})), {"IOT-CLOUD-SERVICE"})
        self.assertEqual(set(outcomes("iot", {"ddnsEnabled": False})), {"IOT-CLOUD-SERVICE", "IOT-EXTERNAL-SERVICES"})
        self.assertEqual(assessments("iot", {"ddnsEnabled": False})["IOT-EXTERNAL-SERVICES"], ("not_checked", {}))


class ImportRecordTests(unittest.TestCase):
    def test_a_device_row_becomes_import_checks_that_are_observed_or_not_checked_never_a_live_pass(self):
        provenance = {"format": DEVICE_CONFIGURATION_FORMAT, "fileName": "evidence.json", "row": 1}
        sections = configuration_sections({"ip": "192.0.2.12", "printer": GOOD_PRINTER, "iot": GOOD_IOT}, DEVICE_CONFIGURATION_FORMAT)
        results = configuration_checks("192.0.2.12", sections, provenance)
        self.assertTrue(results)
        for item in results:
            self.assertIn(item["outcome"], {"observed", "not_checked"})
            self.assertEqual(item["evidence"]["source"], "import")
            self.assertIn(item["assessment"], {"pass", "finding", "observed", "not_checked"})
        by_name = {item["id"]: item for item in results}
        self.assertEqual((by_name["PRN-SNMP-CONFIG"]["assessment"], by_name["PRN-SNMP-CONFIG"]["outcome"]), ("pass", "observed"))
        duplicated = configuration_checks("192.0.2.12", sections, provenance, duplicate=True)
        self.assertEqual({item["outcome"] for item in duplicated}, {"not_checked"})


if __name__ == "__main__":
    unittest.main()
