"""The synthetic stored checks of the control tests are the same records the real SNMPv3 collector writes for the same loopback device."""
from __future__ import annotations

import importlib.util
import unittest

from backend.tests import device_stored as stored

HAS_PYSNMP = importlib.util.find_spec("pysnmp") is not None
VOLATILE = {"requestCount", "requestLimit", "oids", "values"}
SCENARIOS = (
    ("printer", {}),
    ("printer", {"alerts": ((4, 8, 1101), (3, 8, 1102)), "channels": ((44, 3),), "supplies": ((3, 3, "Black toner", 19, 100, 0), (4, 4, "Waste toner", 19, 100, 0)),
                 "status": 4, "device_status": 3, "error_state": b"\x04\x00", "storage": ((2, "RAM"),)}),
    ("printer", {"chassis": False}),
    ("printer", {"entity": False}),
    ("printer", {"mac": ""}),
    ("printer", {"firmware": "", "software": "9.9"}),
    ("ups", {}),
    ("ups", {"ups_software": None, "ups_agent": None}),
    ("both", {}),
)


def comparable(rows):
    result = {}
    for item in rows:
        proof = item.get("evidence")
        details = {key: value for key, value in (proof or {}).get("details", {}).items() if key not in VOLATILE or key == "values" and item["id"] == "SNMP-UPS-IDENT"}
        if item["id"] == "SNMP-SYSTEM":
            details = {"securityLevel": details.get("securityLevel"), "authProtocol": details.get("authProtocol"), "privProtocol": details.get("privProtocol")}
        result[item["id"]] = (item["outcome"], (proof or {}).get("method"), (proof or {}).get("source"), details)
    return result


@unittest.skipUnless(HAS_PYSNMP, "Optional pysnmp is not installed")
class ContractTests(unittest.TestCase):
    def test_the_synthetic_checks_match_the_real_collector_for_every_scenario(self):
        for kind, options in SCENARIOS:
            with self.subTest(kind=kind, options=options):
                real_checks, real_inventory = stored.real(kind, **options)
                fake_checks, fake_inventory = stored.synthetic(kind, **options)
                snmp = [item for item in real_checks if item["id"].startswith("SNMP-") and item["id"] not in {"SNMP-INTERFACES", "SNMP-WALK-COVERAGE"}]
                self.assertEqual(sorted(item["id"] for item in snmp), sorted(item["id"] for item in fake_checks))
                self.assertEqual(comparable(snmp), comparable(fake_checks))
                self.assertEqual({key: value for key, value in real_inventory.items() if key in fake_inventory or key in {"deviceRole", "category", "deviceType", "iotClass"}},
                                 fake_inventory)


if __name__ == "__main__":
    unittest.main()
