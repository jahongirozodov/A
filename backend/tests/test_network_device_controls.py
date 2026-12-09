"""NET-10 … NET-13 and NET-15 from supplied device configuration evidence."""
from __future__ import annotations

from datetime import date, timedelta
import json
import unittest

from arkon.configuration_evidence import DEVICE_CONFIGURATION_FORMAT, configuration_checks
from arkon.device_configuration import DEVICE_EVALUATORS


def assess(settings):
    return {identifier: (assessment, details, reason)
            for identifier, _title, assessment, details, reason in DEVICE_EVALUATORS["network"](settings)
            if identifier in {"NET-10", "NET-11", "NET-12", "NET-13", "NET-15"}}


class EvidenceScopeTests(unittest.TestCase):
    def test_a_control_is_reported_only_when_the_evidence_addresses_it(self):
        self.assertEqual(assess({}), {})
        self.assertEqual(assess({"managementVlanId": 10, "managementAclBound": True}), {})
        self.assertEqual(set(assess({"ntpServers": ["10.0.0.1"], "loggingEnabled": True})), {"NET-10", "NET-11"})
        self.assertEqual(assess("not an object"), {})

    def test_import_never_turns_these_assessments_into_a_live_pass(self):
        provenance = {"format": DEVICE_CONFIGURATION_FORMAT, "sha256": "0" * 64}
        sections = {"network": {"ntpServers": ["ntp.local"], "ntpSynchronized": True, "password": "test-secret"}}
        checks = configuration_checks("10.0.0.2", sections, provenance)
        item = next(check for check in checks if check["id"] == "NET-10")
        self.assertEqual((item["assessment"], item["outcome"], item["evidence"]["source"]), ("pass", "observed", "import"))
        self.assertNotIn("test-secret", json.dumps(checks))
        self.assertNotIn("ntp.local", json.dumps(item["evidence"]["details"]))


class TimeSyncTests(unittest.TestCase):
    def test_outcomes(self):
        cases = [({"ntpServers": ["a", "b"], "ntpSynchronized": True}, "pass"),
                 ({"ntpServers": ["a"], "ntpSynchronized": False}, "finding"),
                 ({"ntpServers": []}, "finding"),
                 ({"ntpServers": ["a"]}, "observed"),
                 ({"ntpSynchronized": True}, "not_checked"),
                 ({"ntpServers": "a"}, "not_checked"), ({"ntpServers": [""]}, "not_checked"), ({"ntpServers": [1]}, "not_checked"),
                 ({"ntpServers": ["a"], "ntpSynchronized": "yes"}, "not_checked"),
                 ({"ntpServers": ["x"] * 17}, "not_checked")]
        for settings, expected in cases:
            with self.subTest(settings=settings):
                self.assertEqual(assess(settings)["NET-10"][0], expected)


    def test_the_same_server_written_twice_counts_once(self):
        outcome, details, reason = assess({"ntpServers": ["ntp.local", "NTP.local", "ntp.local"], "ntpSynchronized": True})["NET-10"]
        self.assertEqual((outcome, details["ntpServerCount"]), ("pass", 1))
        self.assertIn("1 ta NTP serveri", reason)
        self.assertEqual(assess({"ntpServers": ["a", "b", "a"], "ntpSynchronized": True})["NET-10"][1]["ntpServerCount"], 2)


class LoggingTests(unittest.TestCase):
    def test_the_same_syslog_server_written_twice_counts_once(self):
        outcome, details, _reason = assess({"loggingEnabled": True, "syslogServers": ["10.0.0.9", "10.0.0.9"]})["NET-11"]
        self.assertEqual((outcome, details["syslogServerCount"]), ("pass", 1))

    def test_outcomes(self):
        cases = [({"loggingEnabled": True, "syslogServers": ["10.0.0.9"]}, "pass"),
                 ({"loggingEnabled": False, "syslogServers": ["10.0.0.9"]}, "finding"),
                 ({"loggingEnabled": True, "syslogServers": []}, "observed"),
                 ({"loggingEnabled": True}, "observed"),
                 ({"syslogServers": ["10.0.0.9"]}, "not_checked"),
                 ({"loggingEnabled": 1}, "not_checked"), ({"loggingEnabled": True, "syslogServers": "x"}, "not_checked")]
        for settings, expected in cases:
            with self.subTest(settings=settings):
                self.assertEqual(assess(settings)["NET-11"][0], expected)
        self.assertIn("faqat qurilmaning o‘zida", assess({"loggingEnabled": True, "syslogServers": []})["NET-11"][2])


class BackupTests(unittest.TestCase):
    def test_backup_is_never_called_a_pass(self):
        today = date.today()
        recent = (today - timedelta(days=3)).isoformat()
        self.assertEqual(assess({"configBackupEnabled": True, "lastConfigBackupAt": recent})["NET-12"][:2],
                         ("observed", {"configBackupEnabled": True, "lastConfigBackupDate": recent}))
        self.assertEqual(assess({"configBackupEnabled": True, "lastConfigBackupAt": recent + "T10:00:00Z"})["NET-12"][1]["lastConfigBackupDate"], recent)
        self.assertEqual(assess({"configBackupEnabled": True})["NET-12"][0], "observed")
        self.assertEqual(assess({"configBackupEnabled": False})["NET-12"][0], "finding")

    def test_invalid_or_future_dates_and_types_are_unassessed(self):
        future = (date.today() + timedelta(days=2)).isoformat()
        for settings in ({"configBackupEnabled": True, "lastConfigBackupAt": future},
                         {"configBackupEnabled": True, "lastConfigBackupAt": "kecha"},
                         {"configBackupEnabled": True, "lastConfigBackupAt": 20260101},
                         {"configBackupEnabled": "true"}, {"lastConfigBackupAt": "2026-01-01"}):
            with self.subTest(settings=settings):
                self.assertEqual(assess(settings)["NET-12"][0], "not_checked")


class SeparationTests(unittest.TestCase):
    def test_outcomes(self):
        base = {"managementVlanId": 99, "userVlanIds": [10, 20, 30]}
        cases = [({**base, "managementAclBound": True}, "pass"),
                 ({**base, "managementAclBound": False}, "observed"),
                 (base, "observed"),
                 ({**base, "userVlanIds": [10, 99], "managementAclBound": True}, "finding"),
                 ({**base, "userVlanIds": []}, "not_checked"), ({**base, "userVlanIds": [0]}, "not_checked"),
                 ({**base, "userVlanIds": [True]}, "not_checked"), ({**base, "userVlanIds": "10"}, "not_checked"),
                 ({"userVlanIds": [10]}, "not_checked"), ({**base, "managementVlanId": 4095}, "not_checked"),
                 ({**base, "managementVlanId": True}, "not_checked"), ({**base, "managementAclBound": "yes"}, "not_checked")]
        for settings, expected in cases:
            with self.subTest(settings=settings):
                self.assertEqual(assess(settings)["NET-13"][0], expected)


class AccessTests(unittest.TestCase):
    def test_outcomes(self):
        cases = [({"centralAuthentication": True, "roleBasedAccess": True}, "pass"),
                 ({"centralAuthentication": False, "roleBasedAccess": True}, "finding"),
                 ({"centralAuthentication": True, "roleBasedAccess": False}, "finding"),
                 ({"centralAuthentication": True}, "observed"), ({"roleBasedAccess": True}, "observed"),
                 ({"centralAuthentication": None, "roleBasedAccess": None}, "not_checked"),
                 ({"centralAuthentication": "yes"}, "not_checked"), ({"roleBasedAccess": 1}, "not_checked")]
        for settings, expected in cases:
            with self.subTest(settings=settings):
                self.assertEqual(assess(settings)["NET-15"][0], expected)


if __name__ == "__main__":
    unittest.main()
