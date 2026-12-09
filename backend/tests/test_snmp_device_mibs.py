"""Standard-MIB profile (printer / IT IoT) of the SNMPv3 collector, against a real authPriv agent on loopback only."""
from __future__ import annotations

import importlib.util
import json
import unittest
from unittest.mock import patch

from backend.arkon.snmp import MAX_REQUESTS, collect_snmp
from backend.arkon.snmp_device_mibs import MAX_DEVICE_REQUESTS
from backend.tests.device_fixtures import printer_cells, ups_cells
from backend.tests.test_snmp import credential, snmp_agent

HAS_PYSNMP = importlib.util.find_spec("pysnmp") is not None
PROFILE = {"deviceProfile": "printer-iot"}
ALERT_TEXT_COLUMN = (1, 3, 6, 1, 2, 1, 43, 18, 1, 1, 8)


def collect(state, **updates):
    return collect_snmp("127.0.0.1", credential(state["port"], scope="127.0.0.1/32", **{**PROFILE, **updates}), timeout=12)


def by_id(result):
    return {item["id"]: item for item in result["checks"]}


def rows(result, check_id):
    return by_id(result)[check_id]["evidence"]["details"]["rows"]


@unittest.skipUnless(HAS_PYSNMP, "Optional pysnmp is not installed")
class DeviceProfileTests(unittest.TestCase):
    def test_a_printer_is_read_through_the_standard_tables_and_declares_its_own_role(self):
        with snmp_agent(extra_records=printer_cells(alerts=((4, 8, 1101),))) as state:
            result = collect(state)
        checks = by_id(result)
        for identifier in ("SNMP-HR-DEVICES", "SNMP-HR-PRINTER", "SNMP-PRT-GENERAL", "SNMP-PRT-SUPPLIES", "SNMP-PRT-ALERTS",
                           "SNMP-PRT-CHANNELS", "SNMP-HR-STORAGE", "SNMP-ENTITY", "SNMP-IP-MAC"):
            self.assertEqual(checks[identifier]["outcome"], "observed", (identifier, checks[identifier]["reason"]))
        self.assertEqual(checks["SNMP-UPS-IDENT"]["outcome"], "not_applicable")
        self.assertEqual(result["inventory"]["category"], "printer")
        self.assertEqual(result["inventory"]["deviceRole"], "printer")
        self.assertEqual(result["inventory"]["deviceType"], "Printer")
        self.assertEqual(result["inventory"]["vendor"], "Loopback Imaging")
        self.assertEqual(rows(result, "SNMP-HR-PRINTER"), [{"hrDeviceIndex": 2, "status": 3, "errorState": "0000"}])
        self.assertEqual(rows(result, "SNMP-PRT-SUPPLIES")[0]["level"], 60)
        self.assertEqual(rows(result, "SNMP-PRT-CHANNELS"),
                         [{"hrDeviceIndex": 2, "channelIndex": index, "type": kind, "state": 3} for index, kind in ((1, 11), (2, 44))])
        self.assertEqual(rows(result, "SNMP-HR-STORAGE"), [{"hrStorageIndex": 1, "type": "1.3.6.1.2.1.25.2.1.4", "descr": "Fixed disk"}])
        self.assertEqual(checks["SNMP-IP-MAC"]["evidence"]["details"]["mac"], "02:00:00:00:00:aa")
        chassis = [row for row in rows(result, "SNMP-ENTITY") if row["class"] == 3]
        self.assertEqual((chassis[0]["firmwareRev"], chassis[0]["modelName"]), ("4.2.1", "LP-200"))

    def test_only_read_requests_of_bounded_number_and_no_free_text_is_asked_for_or_stored(self):
        with snmp_agent(extra_records=printer_cells(alerts=((4, 8, 1101),))) as state:
            result = collect(state)
        self.assertEqual(state["write"], 0)
        self.assertLessEqual(state["get"] + state["next"], MAX_REQUESTS + MAX_DEVICE_REQUESTS)
        self.assertFalse([oid for request in state["next_requests"] for oid in request if oid[:len(ALERT_TEXT_COLUMN)] == ALERT_TEXT_COLUMN])
        # Serial numbers, job and display tables are never part of any request.
        for forbidden in ((1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 11), (1, 3, 6, 1, 2, 1, 43, 18, 1, 1, 8), (1, 3, 6, 1, 2, 1, 43, 19), (1, 3, 6, 1, 2, 1, 43, 16)):
            self.assertFalse([oid for request in state["next_requests"] for oid in request if oid[:len(forbidden)] == forbidden], forbidden)
        text = json.dumps(result)
        for forbidden in ("DISPLAY-TEXT-DO-NOT-READ", "local-test-auth-key", "local-test-priv-key"):
            self.assertNotIn(forbidden, text)

    def test_without_the_profile_none_of_the_standard_tables_is_read(self):
        with snmp_agent(extra_records=printer_cells()) as state:
            result = collect_snmp("127.0.0.1", credential(state["port"], scope="127.0.0.1/32"), timeout=8)
        self.assertFalse([item for item in result["checks"] if item["id"].startswith(("SNMP-HR", "SNMP-PRT", "SNMP-ENTITY", "SNMP-UPS", "SNMP-IP"))])
        self.assertNotIn("category", result["inventory"])
        self.assertLessEqual(state["get"] + state["next"], MAX_REQUESTS)
        self.assertEqual(state["get"], 1)

    def test_a_ups_declares_itself_through_ups_mib_and_no_printer_table_is_read(self):
        cells = {**printer_cells(printer=False, mac="02:00:00:00:00:bb", firmware="2.0.1", manufacturer="Loopback Power", model="UPS-1000"), **ups_cells()}
        with snmp_agent(extra_records=cells) as state:
            result = collect(state)
        checks = by_id(result)
        self.assertEqual(checks["SNMP-UPS-IDENT"]["outcome"], "observed")
        self.assertEqual(checks["SNMP-UPS-IDENT"]["evidence"]["details"]["values"]["model"], "UPS-1000")
        self.assertEqual((result["inventory"]["deviceRole"], result["inventory"]["iotClass"], result["inventory"]["deviceType"]), ("iot", "ups", "IT IoT"))
        self.assertEqual(checks["SNMP-HR-PRINTER"]["outcome"], "not_applicable")
        self.assertEqual(checks["SNMP-PRT-GENERAL"]["outcome"], "not_applicable")
        self.assertNotIn("SNMP-PRT-SUPPLIES", checks)
        self.assertNotIn("SNMP-HR-STORAGE", checks)
        self.assertEqual(checks["SNMP-ENTITY"]["outcome"], "observed")
        self.assertFalse([oid for request in state["next_requests"] for oid in request if oid[:8] == (1, 3, 6, 1, 2, 1, 43, 11)])

    def test_a_device_that_declares_nothing_gets_no_role(self):
        with snmp_agent() as state:
            result = collect(state)
        checks = by_id(result)
        self.assertNotIn("category", result["inventory"])
        self.assertNotIn("deviceRole", result["inventory"])
        self.assertEqual(checks["SNMP-UPS-IDENT"]["outcome"], "not_applicable")
        self.assertEqual(checks["SNMP-HR-PRINTER"]["outcome"], "not_applicable")
        self.assertNotIn("SNMP-ENTITY", checks)

    def test_a_device_that_declares_both_roles_gets_none(self):
        with snmp_agent(extra_records={**printer_cells(), **ups_cells()}) as state:
            result = collect(state)
        self.assertNotIn("deviceRole", result["inventory"])
        self.assertNotIn("category", result["inventory"])
        self.assertTrue(any("tur tanlanmadi" in text for text in result["limitations"]))

    def test_a_value_of_the_wrong_type_makes_the_table_incomplete_and_is_not_stored(self):
        from pysnmp.proto import rfc1902
        cells = printer_cells()
        cells[(1, 3, 6, 1, 2, 1, 25, 3, 5, 1, 1, 2)] = rfc1902.OctetString("not-a-status")  # hrPrinterStatus must be an INTEGER
        with snmp_agent(extra_records=cells) as state:
            result = collect(state)
        item = by_id(result)["SNMP-HR-PRINTER"]
        self.assertEqual(item["outcome"], "not_checked")
        self.assertTrue(item["evidence"]["details"]["truncated"])
        self.assertNotIn("not-a-status", json.dumps(result))

    def test_an_out_of_range_integer_and_an_overlong_string_are_rejected(self):
        from pysnmp.proto import rfc1902
        cells = printer_cells()
        cells[(1, 3, 6, 1, 2, 1, 25, 3, 5, 1, 1, 2)] = rfc1902.Integer32(9)  # status 1..5
        cells[(1, 3, 6, 1, 2, 1, 43, 5, 1, 1, 16, 2)] = rfc1902.OctetString("N" * 300)
        with snmp_agent(extra_records=cells) as state:
            result = collect(state)
        checks = by_id(result)
        self.assertEqual(checks["SNMP-HR-PRINTER"]["outcome"], "not_checked")
        self.assertEqual(checks["SNMP-PRT-GENERAL"]["outcome"], "not_checked")
        self.assertNotIn("NNNNNNNNNN", json.dumps(result))

    def test_a_large_table_is_bounded_and_marked_truncated(self):
        supplies = tuple((3, 3, f"Toner {index}", 19, 100, 50) for index in range(40))
        with snmp_agent(extra_records=printer_cells(supplies=supplies)) as state:
            result = collect(state)
        item = by_id(result)["SNMP-PRT-SUPPLIES"]
        self.assertEqual(item["outcome"], "not_checked")
        self.assertTrue(item["evidence"]["details"]["truncated"])
        self.assertFalse(item["evidence"]["details"]["complete"])
        self.assertEqual(len(item["evidence"]["details"]["rows"]), 16)
        self.assertLessEqual(state["get"] + state["next"], MAX_REQUESTS + MAX_DEVICE_REQUESTS)

    def test_a_denied_read_is_permission_denied_and_does_not_replace_observed_system_data(self):
        from pysnmp.hlapi.v3arch import asyncio as api

        async def denied(*_args, **_kwargs):
            return None, 6, 0, []

        with snmp_agent(extra_records=printer_cells()) as state, patch.object(api, "next_cmd", new=denied):
            result = collect(state)
        checks = by_id(result)
        self.assertEqual(checks["SNMP-SYSTEM"]["outcome"], "observed")
        self.assertEqual(checks["SNMP-HR-DEVICES"]["outcome"], "permission_denied")
        self.assertNotIn("deviceRole", result["inventory"])
        self.assertEqual(result["inventory"].get("snmpInterfaces", []), [])

    def test_an_unexpected_failure_of_the_profile_stage_keeps_the_earlier_snmp_results(self):
        with snmp_agent(extra_records=printer_cells()) as state, patch("backend.arkon.snmp.read_device_mibs", side_effect=ValueError("secret-detail")):
            result = collect(state)
        checks = by_id(result)
        self.assertEqual(checks["SNMP-SYSTEM"]["outcome"], "observed")
        self.assertIn("SNMP-INTERFACES", checks)
        self.assertEqual(checks["SNMP-DEVICE-PROFILE"]["outcome"], "not_checked")
        self.assertIn("ValueError", checks["SNMP-DEVICE-PROFILE"]["reason"])
        self.assertNotIn("secret-detail", json.dumps(result, ensure_ascii=False))
        self.assertNotIn("deviceRole", result["inventory"])
        self.assertNotIn("SNMP-HR-PRINTER", checks)

    def test_missing_ip_table_entry_leaves_the_mac_unknown(self):
        with snmp_agent(extra_records=printer_cells(mac=None)) as state:
            result = collect(state)
        item = by_id(result)["SNMP-IP-MAC"]
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIsNone(item["evidence"]["details"]["interfaceIndex"])

    def test_a_zero_broadcast_or_group_physical_address_is_not_a_mac(self):
        for mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01"):
            with self.subTest(mac=mac), snmp_agent(extra_records=printer_cells(mac=mac)) as state:
                result = collect(state)
            item = by_id(result)["SNMP-IP-MAC"]
            self.assertEqual(item["outcome"], "not_checked")
            self.assertIsNone(item["evidence"]["details"]["mac"])

    def test_two_chassis_rows_leave_the_vendor_unset(self):
        from pysnmp.proto import rfc1902
        cells = printer_cells()
        cells[(1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 5, 2)] = rfc1902.Integer32(3)
        with snmp_agent(extra_records=cells) as state:
            result = collect(state)
        self.assertNotIn("vendor", result["inventory"])

    def test_the_stop_gate_ends_the_profile_without_inventing_rows_or_a_role(self):
        with snmp_agent(extra_records=printer_cells()) as state:
            result = collect_snmp("127.0.0.1", credential(state["port"], scope="127.0.0.1/32", **PROFILE), timeout=8,
                                  gate=lambda: state["get"] + state["next"] < 4)
        checks = by_id(result)
        self.assertNotIn("deviceRole", result["inventory"])
        self.assertNotIn("SNMP-PRT-SUPPLIES", checks)
        self.assertNotEqual(checks["SNMP-HR-DEVICES"]["outcome"], "observed")
        self.assertLessEqual(state["get"] + state["next"], 4)

    def test_invalid_profile_name_is_rejected_before_any_transport(self):
        from pysnmp.hlapi.v3arch import asyncio as api
        for value in ("printer", "bridge-lldp", 7, ["printer-iot"]):
            with self.subTest(value=value), patch.object(api, "SnmpEngine") as engine:
                result = collect_snmp("127.0.0.1", credential(scope="127.0.0.1/32", deviceProfile=value))
                self.assertEqual(result["checks"][0]["outcome"], "not_checked")
                engine.assert_not_called()

    def test_the_profile_respects_the_scope_of_the_credential(self):
        from pysnmp.hlapi.v3arch import asyncio as api
        with patch.object(api, "SnmpEngine") as engine:
            result = collect_snmp("127.0.0.1", credential(scope="127.0.0.2", **PROFILE))
            engine.assert_not_called()
        self.assertEqual(result["checks"][0]["outcome"], "not_applicable")


if __name__ == "__main__":
    unittest.main()
