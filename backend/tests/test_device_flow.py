"""Printer and IT IoT controls inside a real audit run: collection result, controls, signed knowledge, policy, reports and snapshot."""
from __future__ import annotations

import importlib.util
import socket
import threading
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from backend.arkon.analysis import compliance_for, enrich, validate_policy
from backend.arkon.engine import AuditEngine, _device_firmware_observations
from backend.arkon.reports import render_report
from backend.tests import device_stored as stored
from backend.tests.device_stored import by_id, mutate_details
from backend.tests.test_camera_flow import FlowBase
from backend.tests.test_engine import authorized, until

HAS_PYSNMP = importlib.util.find_spec("pysnmp") is not None
PRINTER = "Loopback Imaging LP-200"
UPS = "Loopback Power UPS-1000"
PRINTER_ADVISORY = {"id": "CVE-2026-3001", "product": PRINTER, "evidenceKind": "printer-firmware", "severity": "high", "cvss": 7.5, "versions": ["4.2.1"]}
UPS_ADVISORY = {"id": "CVE-2026-3002", "product": UPS, "evidenceKind": "iot-firmware", "severity": "medium", "cvss": 5.5, "versions": ["1.2.3"]}
FORBIDDEN = ("local-test-auth-key", "local-test-priv-key")


@contextmanager
def listener():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    try:
        yield server.getsockname()[1]
    finally:
        server.close()


class DeviceFlow(FlowBase):
    def audit(self, collected, catalogue=None, ports=(65534,)):
        checks, inventory = collected
        result = {"checks": checks, "findings": [], "inventory": inventory, "limitations": []}
        engine = AuditEngine(credential_lookup=lambda _id: {"scope": ["127.0.0.1"], "protocol": "snmp"})
        self.engines.append(engine)
        with patch("backend.arkon.engine.collect_for_host", return_value=result):
            engine.start(authorized(ports=list(ports), credentialIds=["cred"], concurrency=1),
                         knowledge_matcher=catalogue.match_inventory if catalogue else None)
            snapshot = until(engine, timeout=15)
        return snapshot, snapshot["devices"][0]


class AuditFlowTests(DeviceFlow):
    def test_a_printer_audit_stores_its_controls_findings_and_type(self):
        snapshot, device = self.audit(stored.printer(), ports=(21, 23, 515, 9100))
        checks = by_id(device["checks"])
        for identifier in ("PRN-01", "PRN-02", "PRN-03", "PRN-04", "PRN-05", "PRN-06", "PRN-07", "PRN-08", "PRN-11", "PRN-12", "PRN-13"):
            self.assertIn(identifier, checks, identifier)
        self.assertEqual((device["category"], device["type"], device["vendor"]), ("printer", "Printer", "Loopback Imaging"))
        self.assertEqual(checks["PRN-01"]["outcome"], "observed")
        # The collector's own fixture channel table says a RAW/9100 channel accepts data; the closed port does not hide that.
        self.assertEqual(checks["PRN-05"]["outcome"], "finding")
        self.assertTrue(any(item["checkId"] == "PRN-05" and item["deviceId"] == device["id"] and item["device"] == device["name"] for item in snapshot["findings"]))
        self.assertFalse([name for name in checks if name.startswith("IOT-")])
        self.assertNotIn("PRN-09", checks)  # the policy results exist only when a snapshot is read
        for text in FORBIDDEN:
            self.assertNotIn(text, repr(snapshot))

    def test_a_clean_printer_with_every_legacy_port_refused_passes_prn05_and_prn13(self):
        _snapshot, device = self.audit(stored.printer(channels=((44, 3),), supplies=((3, 3, "Black toner", 19, 100, 60),)), ports=(21, 23, 515, 9100))
        checks = by_id(device["checks"])
        self.assertEqual((checks["PRN-05"]["outcome"], checks["PRN-13"]["outcome"]), ("pass", "pass"))
        self.assertEqual(checks["PRN-05"]["evidence"]["details"]["closedPorts"], [21, 23, 515, 9100])

    def test_an_it_iot_audit_is_typed_and_has_its_own_controls(self):
        snapshot, device = self.audit(stored.ups(), ports=(21, 23))
        checks = by_id(device["checks"])
        for identifier in ("IOT-01", "IOT-02", "IOT-03", "IOT-04", "IOT-05", "IOT-06", "IOT-07", "IOT-10"):
            self.assertIn(identifier, checks, identifier)
        self.assertEqual((device["category"], device["type"], device["vendor"]), ("printer", "IT IoT", "Loopback Power"))
        self.assertEqual((checks["IOT-01"]["outcome"], checks["IOT-06"]["outcome"], checks["IOT-10"]["outcome"]), ("observed", "pass", "not_checked"))
        self.assertFalse([name for name in checks if name.startswith("PRN-")])
        self.assertEqual(snapshot["devices"][0]["inventory"]["iotClass"], "ups")

    def test_a_device_without_a_declared_role_gets_neither_set_of_controls(self):
        checks, inventory = stored.printer()
        plain = [item for item in checks if item["id"] not in {"SNMP-HR-DEVICES", "SNMP-HR-PRINTER", "SNMP-PRT-GENERAL"}]
        _snapshot, device = self.audit((plain, {}))
        self.assertFalse([name for name in by_id(device["checks"]) if name.startswith(("PRN-", "IOT-"))])

    def test_open_ports_come_from_this_audit_only_and_are_listed_for_the_iot_device(self):
        with listener() as port:
            _snapshot, device = self.audit(stored.ups(), ports=(port, 21, 23))
        item = by_id(device["checks"])["IOT-04"]
        self.assertEqual((item["outcome"], [row["port"] for row in item["evidence"]["details"]["openPorts"]]), ("observed", [port]))


@unittest.skipUnless(HAS_PYSNMP, "Optional pysnmp is not installed")
class RealCollectorFlowTests(DeviceFlow):
    """The same audit flow, with the checks written by the real SNMPv3 collector from a loopback agent."""

    def test_a_printer_and_an_it_iot_device_read_through_a_loopback_agent_get_their_controls(self):
        _snapshot, printer = self.audit(stored.real("printer", channels=((44, 3),)), ports=(21, 23, 515, 9100))
        checks = by_id(printer["checks"])
        self.assertEqual((checks["PRN-01"]["outcome"], checks["PRN-05"]["outcome"], checks["PRN-13"]["outcome"]), ("observed", "pass", "pass"))
        self.assertEqual((printer["type"], printer["vendor"]), ("Printer", "Loopback Imaging"))
        _snapshot, iot = self.audit(stored.real("ups"), ports=(21, 23))
        checks = by_id(iot["checks"])
        self.assertEqual((checks["IOT-01"]["outcome"], checks["IOT-06"]["outcome"], iot["type"]), ("observed", "pass", "IT IoT"))
        self.assertFalse([name for name in by_id(iot["checks"]) if name.startswith("PRN-")])


class PrintPortTests(DeviceFlow):
    def test_a_raw_print_port_is_only_connected_to_and_never_sent_any_data(self):
        server = socket.socket()
        try:
            server.bind(("127.0.0.1", 9100))
        except OSError:
            server.close()
            self.skipTest("TCP/9100 is not free on this computer")
        server.listen(4)
        server.settimeout(8)
        received, accepted = [], threading.Event()

        def serve():
            while not accepted.is_set():
                try:
                    connection, _address = server.accept()
                except OSError:
                    return
                connection.settimeout(1.5)
                try:
                    received.append(connection.recv(4096))
                except OSError:
                    received.append(b"")
                connection.close()
                accepted.set()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            engine = AuditEngine()
            self.engines.append(engine)
            engine.start(authorized(ports=[9100], concurrency=1))
            device = until(engine, timeout=15)["devices"][0]
            accepted.wait(8)
        finally:
            server.close()
            thread.join(timeout=3)
        self.assertEqual(received, [b""])
        service = next(entry for entry in device["services"] if entry["port"] == 9100)
        self.assertEqual((service["name"], service["confidence"], service["protocolConfirmed"]), ("RAW/JetDirect", "port_hint", False))


class FirmwareCveTests(DeviceFlow):
    def test_a_printer_firmware_match_is_a_candidate_never_a_finding_or_a_pass(self):
        catalogue = self.install([PRINTER_ADVISORY, {**PRINTER_ADVISORY, "id": "CVE-2026-3003", "versions": ["9.9.9"]},
                                  {**PRINTER_ADVISORY, "id": "CVE-2026-3004", "evidenceKind": "camera-firmware"}], "1.1")
        snapshot, device = self.audit(stored.printer(), catalogue)
        item = by_id(device["checks"])["PRN-04"]
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("1 ta CVE nomzodi", item["reason"])
        self.assertEqual(item["evidence"]["details"]["confirmedVulnerabilities"], 0)
        candidate, = device["advisories"]
        self.assertEqual((candidate["advisoryId"], candidate["evidenceKind"], candidate["matchStatus"], candidate["confidence"]),
                         ("CVE-2026-3001", "printer-firmware", "candidate", "tentative"))
        self.assertEqual((candidate["observedProduct"], candidate["observedVersion"]), (PRINTER, "4.2.1"))
        self.assertTrue(candidate["manualValidationRequired"])
        self.assertIn("SNMP", candidate["limitation"])
        self.assertEqual(candidate["evidence"]["details"]["inventoryCheckId"], "SNMP-ENTITY")
        self.assertEqual(candidate["evidence"]["details"]["inventoryEvidenceSha256"], by_id(device["checks"])["SNMP-ENTITY"]["evidence"]["sha256"])
        self.assertFalse([entry for entry in snapshot["findings"] if "CVE" in str(entry.get("checkId"))])

    def test_an_iot_firmware_match_uses_the_ups_software_version_and_not_the_agent_version(self):
        catalogue = self.install([UPS_ADVISORY, {**UPS_ADVISORY, "id": "CVE-2026-3005", "versions": ["9.8.7"]}], "1.1")
        _snapshot, device = self.audit(stored.ups(firmware="", software=""), catalogue)
        item = by_id(device["checks"])["IOT-03"]
        self.assertEqual(item["outcome"], "observed")
        candidate, = device["advisories"]
        self.assertEqual((candidate["advisoryId"], candidate["evidenceKind"], candidate["observedVersion"]), ("CVE-2026-3002", "iot-firmware", "1.2.3"))
        self.assertEqual(candidate["evidence"]["details"]["inventoryCheckId"], "SNMP-UPS-IDENT")

    def test_a_different_version_is_observed_without_candidates_and_never_a_pass(self):
        catalogue = self.install([{**PRINTER_ADVISORY, "versions": ["9.9.9"]}], "1.1")
        _snapshot, device = self.audit(stored.printer(), catalogue)
        item = by_id(device["checks"])["PRN-04"]
        self.assertEqual((item["outcome"], device["advisories"]), ("observed", []))
        self.assertIn("zaiflik yo‘qligini tasdiqlamaydi", item["reason"])

    def test_without_a_catalogue_or_firmware_text_the_control_is_not_checked(self):
        _snapshot, device = self.audit(stored.printer())
        self.assertEqual(by_id(device["checks"])["PRN-04"]["outcome"], "not_checked")
        catalogue = self.install([PRINTER_ADVISORY], "1.1")
        _snapshot, device = self.audit(stored.printer(firmware="", software=""), catalogue)
        self.assertEqual((by_id(device["checks"])["PRN-04"]["outcome"], device["advisories"]), ("not_checked", []))
        _snapshot, device = self.audit(stored.printer(manufacturer=""), catalogue)
        self.assertEqual((by_id(device["checks"])["PRN-04"]["outcome"], device["advisories"]), ("not_checked", []))
        # An advisory for another product leaves a candidate list that is empty and says so; it is never a pass.
        catalogue = self.install([{**PRINTER_ADVISORY, "product": "Another Vendor X-1"}], "1.1")
        _snapshot, device = self.audit(stored.printer(), catalogue)
        item = by_id(device["checks"])["PRN-04"]
        self.assertEqual((item["outcome"], device["advisories"]), ("observed", []))
        self.assertIn("zaiflik yo‘qligini tasdiqlamaydi", item["reason"])

    def test_observations_need_vendor_model_and_version_from_verified_evidence(self):
        checks, _inventory = stored.printer()
        self.assertEqual([(item.product, item.version, item.kind, item.check_id) for item in _device_firmware_observations(checks)],
                         [(PRINTER, "4.2.1", "printer-firmware", "SNMP-ENTITY")])
        ups, _inventory = stored.ups(firmware="", software="")
        self.assertEqual([(item.product, item.version, item.kind) for item in _device_firmware_observations(ups)], [(UPS, "1.2.3", "iot-firmware")])
        forged = stored.printer()[0]
        next(item for item in forged if item["id"] == "SNMP-ENTITY")["evidence"]["source"] = "import"
        self.assertEqual(_device_firmware_observations(forged), [])
        for key, value in (("mfgName", ""), ("modelName", "x�y"), ("firmwareRev", "9" * 200)):
            changed, _inventory = stored.printer(software="")
            row = next(item for item in changed if item["id"] == "SNMP-ENTITY")["evidence"]["details"]["rows"][0]
            row[key] = value
            row["softwareRev"] = ""
            self.assertEqual(_device_firmware_observations(changed), [], key)
        self.assertEqual(_device_firmware_observations([]), [])

    def test_the_agent_version_alone_is_never_a_firmware_version(self):
        checks, _inventory = stored.ups(ups_software=None, firmware="", software="")
        self.assertEqual(_device_firmware_observations(checks), [])


class PolicyAndSurfacingTests(DeviceFlow):
    def test_the_policy_results_appear_when_a_snapshot_is_read_and_open_services_are_judged_by_category(self):
        with listener() as port:
            snapshot, device = self.audit(stored.printer(), ports=(port,))
        self.assertNotIn("PRN-10", by_id(device["checks"]))
        stored_checks = len(device["checks"])
        policy = validate_policy({"serviceAllowlist": {"byCategory": {"printer": [631]}}})
        result = enrich(snapshot, {"policy": policy})
        checks = by_id(result["devices"][0]["checks"])
        self.assertEqual((checks["NET-07"]["outcome"], checks["PRN-10"]["outcome"]), ("finding", "finding"))
        self.assertEqual(checks["PRN-10"]["evidence"]["details"]["sources"][0]["checkId"], "NET-07")
        self.assertEqual(len(device["checks"]), stored_checks)  # the stored snapshot is not changed
        self.assertEqual([item["checkId"] for item in result["findings"]].count("NET-07"), 1)
        self.assertEqual(checks["PRN-09"]["outcome"], "not_checked")
        allowed = enrich(snapshot, {"policy": validate_policy({"serviceAllowlist": {"byCategory": {"printer": [port]}}})})
        self.assertEqual(by_id(allowed["devices"][0]["checks"])["PRN-10"]["outcome"], "pass")

    def test_the_approved_inventory_result_is_read_for_an_it_iot_device(self):
        snapshot, _device = self.audit(stored.ups())
        policy = validate_policy({"approvedInventory": [{"ip": "127.0.0.9"}]})
        checks = by_id(enrich(snapshot, {"policy": policy})["devices"][0]["checks"])
        self.assertEqual((checks["NET-01"]["outcome"], checks["IOT-09"]["outcome"]), ("finding", "finding"))
        self.assertEqual(checks["IOT-08"]["outcome"], "not_checked")
        self.assertNotIn("PRN-09", checks)

    def test_the_compliance_matrix_reads_printer_controls_by_their_check_id(self):
        snapshot, device = self.audit(stored.printer())
        specification = {"version": 1, "requirements": [
            {"id": "R-LEGACY", "title": "Eskirgan kanallar", "checkIds": ["PRN-05"], "deviceIds": [device["id"]]},
            {"id": "R-STATE", "title": "Printer holati", "checkIds": ["PRN-12"], "deviceIds": [device["id"]]},
            {"id": "R-ABSENT", "title": "Mavjud bo‘lmagan band", "checkIds": ["PRN-99"], "deviceIds": [device["id"]]}]}
        result = {item["id"]: item["status"] for item in compliance_for(enrich(snapshot, {}), specification)["requirements"]}
        self.assertEqual(result, {"R-LEGACY": "finding", "R-STATE": "not_checked", "R-ABSENT": "not_checked"})

    def test_reports_carry_printer_findings_and_unknown_controls_without_secrets(self):
        snapshot, _device = self.audit(stored.printer(), ports=(21, 23, 515, 9100))
        enriched = enrich(snapshot, {})
        for fmt in ("json", "html", "csv"):
            content, _mime, _name = render_report(enriched, fmt, {})
            text = content.decode("utf-8")
            self.assertIn("PRN-05", text, fmt)
            for forbidden in FORBIDDEN + ("DISPLAY-TEXT-DO-NOT-READ",):
                self.assertNotIn(forbidden, text, fmt)
        metrics = enriched["checkMetrics"]
        self.assertGreater(metrics["unknown"], 0)
        self.assertLess(metrics["compliant"], metrics["planned"])


if __name__ == "__main__":
    unittest.main()
