"""IOT-01 ... IOT-10 controls and the PRN-09/PRN-10/IOT-08/IOT-09 policy links, judged from stored checks (loopback SNMPv3 agent plus TCP/web checks)."""
from __future__ import annotations

import json
import unittest
from copy import deepcopy

from backend.arkon.analysis import enrich
from backend.arkon.device_policy_links import apply_device_links
from backend.arkon.iot_controls import iot_checks
from backend.arkon.network import check, evidence
from backend.tests import device_stored as stored
from backend.tests.device_stored import by_id, mutate_details, replace, without



def run(checks, inventory=None):
    results, findings = iot_checks("127.0.0.1", checks, inventory or {})
    return by_id(results), findings


def codes(findings):
    return sorted(item["checkId"] for item in findings)


class RoleAndIdentityTests(unittest.TestCase):
    def test_only_a_device_that_declared_a_ups_gets_it_controls(self):
        checks, inventory = stored.ups()
        self.assertEqual((inventory["deviceRole"], inventory["iotClass"], inventory["deviceType"]), ("iot", "ups", "IT IoT"))
        controls, _ = run(checks)
        self.assertEqual(sorted(controls), ["IOT-01", "IOT-02", "IOT-04", "IOT-05", "IOT-06", "IOT-07", "IOT-10"])
        printer, _inventory = stored.printer()
        self.assertEqual(iot_checks("127.0.0.1", printer, {}), ([], []))
        both, _inventory = stored.both()
        self.assertEqual(iot_checks("127.0.0.1", both, {}), ([], []))
        self.assertEqual(iot_checks("127.0.0.1", stored.network(opened=(80, 443)), {}), ([], []))
        self.assertEqual(iot_checks("127.0.0.1", [], {}), ([], []))

    def test_type_manufacturer_and_model_are_the_devices_own_statement(self):
        checks, _inventory = stored.ups()
        controls, findings = run(checks)
        details = controls["IOT-01"]["evidence"]["details"]
        self.assertEqual((controls["IOT-01"]["outcome"], details["deviceClass"], details["manufacturer"], details["model"], details["deviceReported"]),
                         ("observed", "ups", "Loopback Power", "UPS-1000", True))
        # The UPS identification wins over the ENTITY-MIB chassis (often the network card); the two are never mixed.
        self.assertEqual({item["checkId"] for item in controls["IOT-01"]["evidence"]["details"]["sources"]}, {"SNMP-UPS-IDENT"})
        self.assertNotIn("card", json.dumps(controls["IOT-01"]))
        self.assertIn("o‘z ma’lumoti", controls["IOT-01"]["reason"])
        self.assertEqual(findings, [])

    def test_missing_model_is_not_observed_and_the_entity_chassis_is_a_fallback_only(self):
        checks, _inventory = stored.ups(ups_model=None, model="")
        controls, _ = run(checks)
        self.assertEqual(controls["IOT-01"]["outcome"], "not_checked")
        fallback, _inventory = stored.ups(ups_model=None, ups_manufacturer=None)
        controls, _ = run(fallback)
        self.assertEqual((controls["IOT-01"]["outcome"], controls["IOT-01"]["evidence"]["details"]["model"]), ("observed", "UPS-1000 card"))

    def test_versions_name_the_ups_firmware_and_never_mix_in_the_agent_version(self):
        checks, _inventory = stored.ups()
        controls, _ = run(checks)
        details = controls["IOT-02"]["evidence"]["details"]
        self.assertEqual((controls["IOT-02"]["outcome"], details["upsSoftwareVersion"], details["agentSoftwareVersion"]), ("observed", "1.2.3", "9.8.7"))
        agent_only, _inventory = stored.ups(ups_software=None, firmware="", software="")
        controls, _ = run(agent_only)
        self.assertEqual(controls["IOT-02"]["outcome"], "not_checked")
        self.assertIn("agent", controls["IOT-02"]["reason"])
        none, _inventory = stored.ups(ups_software=None, ups_agent=None, firmware="", software="")
        self.assertEqual(run(none)[0]["IOT-02"]["outcome"], "not_checked")

    def test_a_denied_ups_read_is_mirrored_or_leaves_the_control_unchecked(self):
        checks, _inventory = stored.ups()
        # Without the UPS identification group the device declares no role at all: no IOT control is produced.
        denied = replace(checks, "SNMP-UPS-IDENT", outcome="permission_denied", status="permission_denied", evidence=None, reason="rad etildi")
        self.assertEqual(iot_checks("127.0.0.1", denied, {}), ([], []))


class ServiceAndProtocolTests(unittest.TestCase):
    def test_open_services_are_a_list_of_observations_with_port_names_as_hints_only(self):
        checks, _inventory = stored.ups()
        controls, findings = run(checks + stored.network(opened=(80, 443), refused=(23,)))
        details = controls["IOT-04"]["evidence"]["details"]
        self.assertEqual([row["port"] for row in details["openPorts"]], [80, 443])
        self.assertFalse(any(row["protocolConfirmed"] for row in details["openPorts"]))
        self.assertFalse(details["portHintIsProof"])
        self.assertEqual(controls["IOT-04"]["outcome"], "observed")
        self.assertNotIn("IOT-04", codes(findings))
        quiet, _ = run(checks + stored.network(refused=(80, 443)))
        self.assertIn("hech biri ochiq emas", quiet["IOT-04"]["reason"])

    def test_a_silent_port_is_never_counted_closed_and_no_sweep_means_no_list(self):
        checks, _inventory = stored.ups()
        controls, _ = run(checks + stored.network(refused=(80,), timed_out=(443,)))
        self.assertEqual(controls["IOT-04"]["outcome"], "not_checked")
        self.assertEqual(run(checks)[0]["IOT-04"]["outcome"], "not_checked")

    def test_legacy_ports_are_findings_and_a_pass_needs_both_refused(self):
        checks, _inventory = stored.ups()
        controls, findings = run(checks + stored.network(refused=(21, 23)))
        self.assertEqual(controls["IOT-06"]["outcome"], "pass")
        self.assertIn("UDP xizmatlar", controls["IOT-06"]["reason"])
        controls, findings = run(checks + stored.network(opened=(23,), refused=(21,)))
        self.assertEqual(controls["IOT-06"]["outcome"], "finding")
        self.assertEqual([(item["port"], item["severity"]) for item in findings if item["checkId"] == "IOT-06"], [(23, "Yuqori")])
        controls, _ = run(checks + stored.network(refused=(21,)))
        self.assertEqual(controls["IOT-06"]["outcome"], "not_checked")
        controls, _ = run(checks + stored.network(refused=(21, 23)) + [stored.protocol_matrix(443, "finding")])
        self.assertEqual(controls["IOT-06"]["outcome"], "finding")
        self.assertEqual(run(checks + stored.network(refused=(21, 23)) + [stored.protocol_matrix(443, "error")])[0]["IOT-06"]["outcome"], "not_checked")


class InterfaceAndAuthenticationTests(unittest.TestCase):
    def test_management_interface_verdicts(self):
        checks, _inventory = stored.ups()
        controls, _ = run(checks)
        self.assertEqual(controls["IOT-05"]["outcome"], "not_checked")
        controls, findings = run(checks + stored.web_port("https", 443))
        self.assertEqual(controls["IOT-05"]["outcome"], "pass")
        self.assertIn("HEAD", controls["IOT-05"]["reason"])
        self.assertNotIn("IOT-05", codes(findings))
        controls, findings = run(checks + stored.web_port("http", 80, **{"WEB-06": "finding"}))
        self.assertEqual(controls["IOT-05"]["outcome"], "finding")
        self.assertEqual(codes(findings), ["IOT-05"])
        controls, _ = run(checks + stored.web_port("https", 443, **{"WEB-05": "not_checked"}))
        self.assertEqual(controls["IOT-05"]["outcome"], "observed")

    def test_authentication_is_a_finding_only_for_basic_over_http_and_nobody_logs_in(self):
        checks, _inventory = stored.ups()
        basic = stored.web_check("WEB-06", "finding", 80, "http", status=401, authenticationSchemes=["basic"])
        controls, findings = run(checks + [stored.web_discovery((80, "http", 401, True)), basic])
        self.assertEqual(controls["IOT-07"]["outcome"], "finding")
        self.assertFalse(controls["IOT-07"]["evidence"]["details"]["passwordTested"])
        self.assertEqual([(item["port"], item["severity"]) for item in findings if item["checkId"] == "IOT-07"], [(80, "Yuqori")])
        controls, findings = run(checks + [stored.web_discovery((443, "https", 200, False))])
        self.assertEqual(controls["IOT-07"]["outcome"], "observed")
        self.assertNotIn("IOT-07", codes(findings))
        self.assertEqual(run(checks)[0]["IOT-07"]["outcome"], "not_checked")

    def test_external_service_settings_are_never_read_live(self):
        checks, _inventory = stored.ups()
        controls, _ = run(checks + stored.network(opened=(80,)))
        self.assertEqual(controls["IOT-10"]["outcome"], "not_checked")
        self.assertIn("oflayn konfiguratsiya dalili", controls["IOT-10"]["reason"])
        self.assertIsNone(controls["IOT-10"]["evidence"])


class DamagedEvidenceTests(unittest.TestCase):
    def test_a_reshaped_record_leaves_only_its_own_controls_without_a_verdict(self):
        checks, _inventory = stored.ups()
        damaged = deepcopy(checks)
        next(item for item in damaged if item["id"] == "SNMP-UPS-IDENT")["evidence"]["details"]["values"] = ["not", "a", "dict"]
        # The role is no longer declared, so nothing is judged (never a pass).
        self.assertEqual(iot_checks("127.0.0.1", damaged, {}), ([], []))
        broken_network = checks + stored.network(refused=(21, 23))
        next(item for item in broken_network if item["id"] == "NET-REACHABILITY")["evidence"]["details"]["openPorts"] = "x"
        controls, _ = run(broken_network)
        self.assertEqual(controls["IOT-04"]["outcome"], "not_checked")
        self.assertEqual(controls["IOT-01"]["outcome"], "observed")

    def test_no_secret_or_serial_reaches_a_result(self):
        checks, _inventory = stored.ups()
        controls, findings = run(checks + stored.network(refused=(21, 23)) + stored.web_port("https", 443))
        text = json.dumps([list(controls.values()), findings])
        for forbidden in ("local-test-auth-key", "local-test-priv-key", "arkon-test", "serial"):
            self.assertNotIn(forbidden, text)
        valid = {"observed", "pass", "finding", "tentative", "not_checked", "permission_denied", "unreachable", "not_applicable", "error"}
        self.assertTrue(all(item["outcome"] in valid and item["status"] == item["outcome"] for item in controls.values()))


def snapshot(*devices, source="network", demo=False):
    return {"auditId": "AUD-TEST", "source": source, "demo": demo, "devices": list(devices), "findings": [], "coverage": {"planned": len(devices)}}


def net_control(identifier, outcome, reason="fixture", **extra):
    item = check(identifier, identifier, outcome, evidence("network_policy_facts", "127.0.0.1", {"ip": "127.0.0.1"}), reason)
    item.update(extra)
    return item


def device_of(checks, **fields):
    return {"id": "device-1", "name": "d", "ip": "127.0.0.1", "checks": checks, "findings": [], "responsive": True, "status": "checked", "category": "printer", **fields}


class PolicyLinkTests(unittest.TestCase):
    def linked(self, checks, *net):
        item = device_of(checks + list(net))
        result = snapshot(item)
        apply_device_links(result)
        return by_id(result["devices"][0]["checks"]), result

    def test_a_printer_reads_segmentation_and_services_and_an_iot_device_segmentation_and_inventory(self):
        printer, _inventory = stored.printer()
        controls, result = self.linked(printer, net_control("NET-09", "finding", policyCriterion={"field": "segmentation"}),
                                       net_control("NET-07", "pass"), net_control("NET-01", "finding"))
        self.assertEqual((controls["PRN-09"]["outcome"], controls["PRN-10"]["outcome"]), ("finding", "pass"))
        self.assertNotIn("IOT-08", controls)
        self.assertNotIn("IOT-09", controls)
        self.assertEqual(controls["PRN-09"]["evidence"]["details"]["sources"][0]["checkId"], "NET-09")
        self.assertEqual(result["findings"], [])
        ups, _inventory = stored.ups()
        controls, _ = self.linked(ups, net_control("NET-09", "observed"), net_control("NET-07", "finding"), net_control("NET-01", "pass"))
        self.assertEqual((controls["IOT-08"]["outcome"], controls["IOT-09"]["outcome"]), ("observed", "pass"))
        self.assertNotIn("PRN-09", controls)
        self.assertNotIn("PRN-10", controls)

    def test_related_findings_are_listed_and_never_duplicated(self):
        printer, _inventory = stored.printer()
        item = device_of(printer + [net_control("NET-07", "finding")], findings=[{"id": "f1", "checkId": "NET-07"}, {"id": "f2", "checkId": "NET-09"}])
        result = snapshot(item)
        apply_device_links(result)
        self.assertEqual(by_id(result["devices"][0]["checks"])["PRN-10"]["evidence"]["details"]["relatedFindingIds"], ["f1"])
        self.assertEqual(result["findings"], [])

    def test_a_policy_that_was_not_applied_stays_not_checked_and_an_unknown_verdict_never_passes(self):
        printer, _inventory = stored.printer()
        controls, _ = self.linked(printer, net_control("NET-09", "not_checked", "Siyosat belgilanmagan"))
        self.assertEqual(controls["PRN-09"]["outcome"], "not_checked")
        self.assertIn("Siyosat belgilanmagan", controls["PRN-09"]["reason"])
        controls, _ = self.linked(printer, net_control("NET-09", "surprise"))
        self.assertEqual(controls["PRN-09"]["outcome"], "not_checked")
        controls, _ = self.linked(printer, check("NET-07", "NET-07", "not_checked", reason="Port tekshiruvi yo‘q"))
        self.assertEqual((controls["PRN-10"]["outcome"], controls["PRN-10"]["evidence"]), ("not_checked", None))

    def test_a_device_without_a_declared_role_or_without_the_net_result_gets_nothing(self):
        printer, _inventory = stored.printer()
        controls, _ = self.linked(printer)
        self.assertFalse([name for name in controls if name in {"PRN-09", "PRN-10", "IOT-08", "IOT-09"}])
        controls, _ = self.linked(stored.network(opened=(9100,)), net_control("NET-09", "finding"), net_control("NET-07", "finding"))
        self.assertFalse([name for name in controls if name.startswith(("PRN", "IOT"))])
        for source, demo in (("offline", False), ("network", True)):
            result = snapshot(device_of(printer + [net_control("NET-09", "finding")]), source=source, demo=demo)
            apply_device_links(result)
            self.assertNotIn("PRN-09", by_id(result["devices"][0]["checks"]))

    def test_enrich_adds_the_links_on_a_copy_once_and_the_stored_snapshot_is_unchanged(self):
        printer, _inventory = stored.printer()
        stored_snapshot = snapshot(device_of(printer + [net_control("NET-09", "observed"), net_control("NET-07", "pass")]))
        before = deepcopy(stored_snapshot)
        first = enrich(stored_snapshot, {})
        self.assertEqual(stored_snapshot, before)
        self.assertEqual([item["id"] for item in first["devices"][0]["checks"]].count("PRN-09"), 1)
        again = enrich(first, {})
        self.assertEqual([item["id"] for item in again["devices"][0]["checks"]].count("PRN-09"), 1)

    def test_reshaped_checks_do_not_stop_the_other_devices(self):
        printer, _inventory = stored.printer()
        broken = device_of(printer + [net_control("NET-09", "finding")])
        broken["checks"][0] = "not a check"
        good = device_of(printer + [net_control("NET-09", "finding")], id="device-2", ip="127.0.0.2")
        result = snapshot(broken, good)
        apply_device_links(result)
        self.assertIn("PRN-09", by_id(result["devices"][1]["checks"]))


if __name__ == "__main__":
    unittest.main()
