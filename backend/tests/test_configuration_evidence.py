"""Offline configuration evidence must keep its authority separate from live audit results."""
from __future__ import annotations

import hashlib
import unittest
from unittest.mock import patch

from arkon.analysis import enrich
from arkon.imports import parse_import
from arkon.reports import render_report
from arkon.storage import canonical


FORMAT = "arkon-platform-evidence-v1"


def console_export(devices, **extra):
    return canonical({"format": FORMAT, "devices": devices, **extra})


def checks_by_id(snapshot):
    return {check["id"]: check for item in snapshot["devices"] for check in item["checks"]}


class ConfigurationEvidenceTests(unittest.TestCase):
    def test_platform_assessments_flow_to_export_with_offline_provenance(self):
        data = console_export([
            {"ip": "192.0.2.2", "windows": {"enableLua": 1, "secureBoot": "disabled"}},
            {"ip": "192.0.2.3", "linux": {"appArmorEnabled": True, "appArmorEnforceProfiles": 8,
                                         "appArmorComplainProfiles": 2, "profileName": "REDACT-TEST-PROFILE"}},
            {"ip": "192.0.2.4", "activeDirectory": {"complete": True, "policies": [
                {"minPasswordLength": 16, "passwordHistoryCount": 10, "complexityEnabled": True,
                 "reversibleEncryptionEnabled": False, "lockoutThreshold": 5, "principal": "REDACT-TEST-ACCOUNT"},
            ]}},
            {"ip": "198.51.100.1", "windows": {"enableLua": True}},
        ], findings=[{"ip": "192.0.2.2", "title": "REDACT-TEST-FORGED-FINDING"}])
        spec = {"requirements": [{"id": "SECURE_BOOT", "title": "Secure Boot mezoni", "checkIds": ["WIN-SECURE-BOOT"]}]}
        with (patch("socket.getaddrinfo", side_effect=AssertionError("Synchronous resolution during import")),
              patch("socket.create_connection", side_effect=AssertionError("Network contact during import"))):
            snapshot = enrich(parse_import("platform.json", data, "192.0.2.0/24"), {"compliance": spec})
        results = checks_by_id(snapshot)
        self.assertEqual(results["WIN-UAC-ENABLELUA"]["assessment"], "pass")
        self.assertEqual(results["WIN-SECURE-BOOT"]["assessment"], "finding")
        self.assertEqual(results["LIN-APPARMOR-ENABLED"]["assessment"], "pass")
        self.assertEqual(results["AD-FGPP-COMPLEXITY"]["assessment"], "pass")
        self.assertEqual(results["AD-FGPP-REVERSIBLE"]["assessment"], "pass")
        self.assertEqual(results["WIN-SECURE-BOOT"]["status"], "observed")
        self.assertEqual(results["WIN-SECURE-BOOT"]["evidence"]["source"], "import")
        self.assertEqual(results["WIN-SECURE-BOOT"]["evidence"]["provenance"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(snapshot["importSummary"]["outOfScope"], 1)
        self.assertEqual(snapshot["coverage"]["checked"], 0)
        self.assertEqual(snapshot["checkMetrics"]["executed"], 0)
        self.assertIsNone(snapshot["checkMetrics"]["compliancePercent"])
        self.assertEqual(snapshot["compliance"]["requirements"][0]["status"], "not_checked")
        self.assertEqual(snapshot["findings"], [])
        self.assertNotIn("REDACT-TEST", repr(snapshot))
        html = render_report(snapshot, "html")[0].decode()
        self.assertIn("WIN-SECURE-BOOT", html)
        self.assertIn("Taqdim etilgan dalilda", html)
        self.assertIn("LIN-APPARMOR-ENABLED", html)
        self.assertIn("AD-FGPP-REVERSIBLE", html)

    def test_duplicate_device_rows_have_no_derived_result(self):
        data = console_export([
            {"ip": "192.0.2.2", "windows": {"enableLua": 1, "secureBoot": "enabled"}},
            {"ip": "192.0.2.2", "linux": {"appArmorEnabled": True}},
        ])
        snapshot = parse_import("platform.json", data)
        self.assertEqual(snapshot["importSummary"]["duplicates"], 1)
        results = checks_by_id(snapshot)
        for key in ("WIN-UAC-ENABLELUA", "WIN-SECURE-BOOT", "LIN-APPARMOR-ENABLED"):
            self.assertEqual(results[key]["assessment"], "not_checked")
            self.assertIn("takror", results[key]["reason"].lower())

    def test_duplicate_json_property_is_rejected_for_typed_configuration_import(self):
        data = b'{"format":"arkon-platform-evidence-v1","devices":[{"ip":"192.0.2.2","windows":{"enableLua":false,"enableLua":true}}]}'
        with self.assertRaises(ValueError):
            parse_import("platform.json", data)

    def test_duplicate_format_cannot_downgrade_configuration_to_an_ordinary_import(self):
        for first, last in (("arkon-platform-evidence-v1", "ordinary"), ("ordinary", "arkon-platform-evidence-v1")):
            with self.subTest(first=first), self.assertRaises(ValueError):
                parse_import("platform.json", (
                    f'{{"format":"{first}","format":"{last}","devices":[{{"ip":"192.0.2.2","windows":{{"enableLua":true}}}}]}}'
                ).encode())

    def test_ordinary_import_cannot_inject_checks_or_typed_configuration(self):
        data = canonical({"devices": [{"ip": "192.0.2.2", "windows": {"secureBoot": "enabled"},
                                        "checks": [{"id": "WIN-SECURE-BOOT", "status": "pass"}]}]})
        snapshot = parse_import("inventory.json", data)
        self.assertFalse(snapshot["devices"][0]["checks"])

    def test_rejects_typed_file_without_configuration_sections(self):
        with self.assertRaises(ValueError):
            parse_import("platform.json", console_export([{"ip": "192.0.2.2", "checks": []}]))

    def test_unsupported_configuration_version_is_not_an_ordinary_inventory_file(self):
        data = console_export([{"ip": "192.0.2.2", "windows": {"secureBoot": "enabled"}}],
                              format="arkon-platform-evidence-v2")
        with self.assertRaises(ValueError):
            parse_import("platform.json", data)


if __name__ == "__main__":
    unittest.main()
