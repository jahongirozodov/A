"""Camera and recorder settings from operator-supplied equipment evidence (sections ``recorder`` and ``camera``)."""
from __future__ import annotations

import json
import unittest

from backend.arkon.configuration_evidence import DEVICE_CONFIGURATION_FORMAT, configuration_checks, configuration_sections
from backend.arkon.device_configuration import DEVICE_EVALUATORS


def assessments(section, values):
    return {control: (assessment, details) for control, _title, assessment, details, _reason in DEVICE_EVALUATORS[section](values)}


GOOD_RECORDER = {"channelCount": 4, "channelsConnected": 4, "channelsRecording": 4, "disks": [{"slot": "1", "state": "healthy"}, {"slot": "2", "state": "healthy"}],
                 "effectiveRetentionDays": 30, "requiredRetentionDays": 30, "adminAccountCount": 1, "maxAdminAccounts": 2, "securityLogEnabled": True,
                 "logForwardingConfigured": True, "configurationBackupConfigured": True, "lastBackupDate": "2026-12-01", "ntpEnabled": True}
GOOD_CAMERA = {"telnetEnabled": False, "ftpEnabled": False, "httpEnabled": False, "streamEncryptionEnabled": True, "multicastEnabled": False,
               "managementHttpsOnly": True, "factoryDefaultCredentialsInUse": False, "cloudServiceEnabled": False, "p2pEnabled": False,
               "adminAccountCount": 1, "securityLogEnabled": True, "logForwardingConfigured": True, "configurationBackupConfigured": True, "ntpEnabled": True}


def outcomes(section, values):
    return {control: assessment for control, (assessment, _details) in assessments(section, values).items()}


class RecorderTests(unittest.TestCase):
    def test_complete_good_evidence_passes_every_control(self):
        self.assertEqual(set(outcomes("recorder", GOOD_RECORDER).values()), {"pass"})
        self.assertEqual(set(outcomes("recorder", GOOD_RECORDER)), {"NVR-CHANNELS", "NVR-RECORDING", "NVR-DISKS", "NVR-EFFECTIVE-RETENTION", "NVR-ADMIN-ACCOUNTS",
                                                                    "NVR-SECURITY-LOG", "NVR-CONFIG-BACKUP", "NVR-NTP"})

    def test_each_bad_setting_is_a_finding_of_its_own_control_only(self):
        cases = {"NVR-CHANNELS": {"channelsConnected": 3}, "NVR-RECORDING": {"channelsRecording": 0},
                 "NVR-DISKS": {"disks": [{"slot": "1", "state": "healthy"}, {"slot": "2", "state": "failed"}]},
                 "NVR-EFFECTIVE-RETENTION": {"effectiveRetentionDays": 10}, "NVR-ADMIN-ACCOUNTS": {"adminAccountCount": 5},
                 "NVR-SECURITY-LOG": {"securityLogEnabled": False}, "NVR-CONFIG-BACKUP": {"configurationBackupConfigured": False}, "NVR-NTP": {"ntpEnabled": False}}
        for control, change in cases.items():
            result = outcomes("recorder", {**GOOD_RECORDER, **change})
            self.assertEqual(result[control], "finding", control)
            self.assertEqual({key for key, value in result.items() if value == "finding"}, {control}, control)

    def test_disk_states_and_lists_are_strict(self):
        for state in ("degraded", "failed", "missing"):
            self.assertEqual(outcomes("recorder", {"disks": [{"slot": "1", "state": state}]})["NVR-DISKS"], "finding")
        for disks in ([], "healthy", [{"slot": "1", "state": "ok"}], [{"slot": "1", "state": "healthy"}, {"slot": "1", "state": "healthy"}],
                      [{"slot": "", "state": "healthy"}], [{"slot": "1", "state": "healthy", "serial": "x"}], [{"state": "healthy"}], ["1"],
                      [{"slot": str(index), "state": "healthy"} for index in range(65)]):
            self.assertEqual(assessments("recorder", {"disks": disks})["NVR-DISKS"], ("not_checked", {}), disks)

    def test_counts_must_be_consistent_integers(self):
        for change in ({"channelCount": 0}, {"channelCount": True}, {"channelCount": 4.0}, {"channelCount": "4"}, {"channelsConnected": 5}, {"channelsConnected": -1},
                       {"channelsRecording": 5}, {"channelsRecording": None}):
            result = assessments("recorder", {**GOOD_RECORDER, **change})
            self.assertTrue(result["NVR-CHANNELS"][0] == "not_checked" or result["NVR-RECORDING"][0] == "not_checked", change)
        self.assertEqual(assessments("recorder", {**GOOD_RECORDER, "channelCount": 4096, "channelsConnected": 4096})["NVR-CHANNELS"][0], "pass")

    def test_retention_and_account_criteria_come_only_from_the_evidence(self):
        self.assertEqual(assessments("recorder", {"effectiveRetentionDays": 12})["NVR-EFFECTIVE-RETENTION"], ("observed", {"effectiveRetentionDays": 12}))
        for value in (-1, 36501, True, 12.0, "12", None):
            self.assertEqual(assessments("recorder", {"effectiveRetentionDays": value})["NVR-EFFECTIVE-RETENTION"], ("not_checked", {}), value)
        self.assertEqual(assessments("recorder", {"adminAccountCount": 3})["NVR-ADMIN-ACCOUNTS"][0], "observed")
        self.assertEqual(assessments("recorder", {"adminAccountCount": 3, "maxAdminAccounts": 0})["NVR-ADMIN-ACCOUNTS"][0], "observed")
        self.assertEqual(assessments("recorder", {"adminAccountCount": 1001})["NVR-ADMIN-ACCOUNTS"][0], "not_checked")

    def test_log_and_backup_do_not_claim_more_than_reported(self):
        self.assertEqual(assessments("recorder", {"securityLogEnabled": True, "logForwardingConfigured": False})["NVR-SECURITY-LOG"][0], "observed")
        self.assertEqual(assessments("recorder", {"securityLogEnabled": True})["NVR-SECURITY-LOG"][0], "observed")
        self.assertEqual(assessments("recorder", {"securityLogEnabled": "yes"})["NVR-SECURITY-LOG"], ("not_checked", {}))
        details = assessments("recorder", {"configurationBackupConfigured": True, "lastBackupDate": "2026-02-30"})["NVR-CONFIG-BACKUP"]
        self.assertEqual(details, ("pass", {"configurationBackupConfigured": True}))
        self.assertEqual(assessments("recorder", {"configurationBackupConfigured": 1})["NVR-CONFIG-BACKUP"], ("not_checked", {}))

    def test_unlisted_fields_are_never_copied(self):
        values = {**GOOD_RECORDER, "password": "test-secret", "disks": [{"slot": "1", "state": "healthy"}], "rtspUrl": "rtsp://user:pass@x/y", "serialNumber": "S1"}
        self.assertNotIn("test-secret", json.dumps(assessments("recorder", values)))
        self.assertNotIn("rtsp://", json.dumps(assessments("recorder", values)))


class CameraTests(unittest.TestCase):
    def test_complete_good_evidence_passes_every_control(self):
        self.assertEqual(set(outcomes("camera", GOOD_CAMERA).values()) - {"observed"}, {"pass"})
        self.assertEqual(outcomes("camera", GOOD_CAMERA)["CAMERA-ADMIN-ACCOUNTS"], "observed")

    def test_each_bad_setting_is_a_finding(self):
        cases = {"CAMERA-LEGACY-PROTOCOLS": {"telnetEnabled": True}, "CAMERA-STREAM-PROTECTION": {"streamEncryptionEnabled": False},
                 "CAMERA-MANAGEMENT-CHANNEL": {"managementHttpsOnly": False}, "CAMERA-DEFAULT-ACCOUNT": {"factoryDefaultCredentialsInUse": True},
                 "CAMERA-CLOUD-P2P": {"p2pEnabled": True}, "CAMERA-SECURITY-LOG": {"securityLogEnabled": False},
                 "CAMERA-CONFIG-BACKUP": {"configurationBackupConfigured": False}, "CAMERA-NTP": {"ntpEnabled": False}}
        for control, change in cases.items():
            result = outcomes("camera", {**GOOD_CAMERA, **change})
            self.assertEqual(result[control], "finding", control)
            self.assertEqual({key for key, value in result.items() if value == "finding"}, {control}, control)
        self.assertEqual(outcomes("camera", {**GOOD_CAMERA, "multicastEnabled": True})["CAMERA-STREAM-PROTECTION"], "finding")
        self.assertEqual(outcomes("camera", {**GOOD_CAMERA, "ftpEnabled": True, "httpEnabled": True})["CAMERA-LEGACY-PROTOCOLS"], "finding")
        self.assertEqual(outcomes("camera", {**GOOD_CAMERA, "cloudServiceEnabled": True})["CAMERA-CLOUD-P2P"], "finding")

    def test_a_missing_or_non_boolean_value_is_unknown_not_safe(self):
        for key, control in (("telnetEnabled", "CAMERA-LEGACY-PROTOCOLS"), ("streamEncryptionEnabled", "CAMERA-STREAM-PROTECTION"),
                             ("managementHttpsOnly", "CAMERA-MANAGEMENT-CHANNEL"), ("factoryDefaultCredentialsInUse", "CAMERA-DEFAULT-ACCOUNT"),
                             ("cloudServiceEnabled", "CAMERA-CLOUD-P2P"), ("ntpEnabled", "CAMERA-NTP")):
            for value in ("missing", 0, 1, "false", None, []):
                values = {k: v for k, v in GOOD_CAMERA.items() if k != key} if value == "missing" else {**GOOD_CAMERA, key: value}
                self.assertEqual(assessments("camera", values)[control], ("not_checked", {}), (key, value))

    def test_a_known_bad_value_wins_over_an_unknown_one(self):
        self.assertEqual(outcomes("camera", {"telnetEnabled": True})["CAMERA-LEGACY-PROTOCOLS"], "finding")
        self.assertEqual(outcomes("camera", {"multicastEnabled": True})["CAMERA-STREAM-PROTECTION"], "finding")
        self.assertEqual(outcomes("camera", {"streamEncryptionEnabled": True})["CAMERA-STREAM-PROTECTION"], "not_checked")


class ImportShapeTests(unittest.TestCase):
    def test_sections_are_accepted_and_produce_checks_without_secrets(self):
        row = {"ip": "10.0.0.2", "recorder": {**GOOD_RECORDER, "password": "test-secret"}, "camera": {**GOOD_CAMERA, "token": "test-secret"}}
        sections = configuration_sections(row, DEVICE_CONFIGURATION_FORMAT)
        self.assertEqual(set(sections), {"recorder", "camera"})
        provenance = {"format": DEVICE_CONFIGURATION_FORMAT, "filename": "evidence.json", "sha256": "a" * 64}
        checks = configuration_checks("10.0.0.2", sections, provenance)
        self.assertEqual(len(checks), 17)
        self.assertNotIn("test-secret", json.dumps(checks))
        self.assertTrue(all(item["outcome"] in {"observed", "not_checked"} and item["evidence"]["method"] == "offline_device_configuration" for item in checks))
        self.assertTrue(all(item["evidence"]["source"] == "import" for item in checks))
        self.assertEqual({item["assessment"] for item in checks}, {"pass", "observed"})

    def test_a_duplicated_row_gives_no_assessment(self):
        sections = {"recorder": GOOD_RECORDER}
        checks = configuration_checks("10.0.0.2", sections, {"format": DEVICE_CONFIGURATION_FORMAT}, duplicate=True)
        self.assertEqual({item["assessment"] for item in checks}, {"not_checked"})


if __name__ == "__main__":
    unittest.main()
