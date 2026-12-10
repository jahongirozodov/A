"""LAN-05: device classification with the reason and the confidence, from stored evidence only (controlled localhost fixtures and hand-built rows)."""
from __future__ import annotations

import json
import unittest
from copy import deepcopy
from tempfile import TemporaryDirectory

from backend.arkon.device_classification import LEVELS, ROLES, RULES_VERSION, apply_classification, classify
from unittest.mock import patch

from backend.arkon import collectors, network
from backend.arkon.engine import AuditEngine
from backend.arkon.network import check, evidence
from backend.arkon.storage import Store
from backend.tests import device_stored as stored, onvif_fixtures as fx, windows_fixtures as winfx
from backend.tests.test_engine import authorized, http_server, until
from backend.tests.test_onvif_extended import collect


def system_check(**values):
    return check("SNMP-SYSTEM", "SNMP system inventari", "observed", evidence("snmpv3_authpriv_get", "127.0.0.1:161", {"values": values}))


def windows(role, outcome="observed"):
    proof = evidence("winrm_https_cim", "127.0.0.1", {"query": "computerSystem"})
    return {"checks": [check("WIN-COMPUTER", "Windows kompyuter", outcome, proof if outcome == "observed" else None)],
            "inventory": {"computer": [{"DomainRole": role}]}}


def linux(units, truncated=False, os_text="Debian GNU/Linux 12"):
    lines = "\n".join(f"{unit} loaded active running {unit}" for unit in units)
    proof = evidence("ssh_command", "127.0.0.1", {"output": lines, "truncated": truncated})
    return {"checks": [check("LIN-SERVICES", "Linux xizmatlari", "observed", proof)], "inventory": {"LIN-OS": os_text}}


class NothingKnownTests(unittest.TestCase):
    def test_a_device_with_only_open_ports_is_unknown_and_says_why(self):
        ports = [check("NET-REACHABILITY", "Portlar", "observed", evidence("tcp_connect_summary", "127.0.0.1", {"openPorts": [22, 80, 443, 9100, 554]}))]
        record = classify({"ip": "127.0.0.1", "checks": ports, "inventory": {}, "services": [{"port": 9100, "name": "jetdirect"}, {"port": 554, "name": "rtsp"}]})
        self.assertEqual((record["role"], record["confidence"], record["rule"], record["conflict"]), ("unknown", "unknown", None, False))
        self.assertIn("faqat ochiq port", record["reasons"][0])
        self.assertEqual((record["evidence"], record["alternatives"], record["rulesVersion"]), ([], [], RULES_VERSION))

    def test_empty_or_damaged_input_never_raises_and_never_invents_a_role(self):
        for device in (None, {}, [], "x", {"checks": None}, {"checks": [None, 1, "x"], "inventory": 5}, {"checks": [{"id": "SNMP-SYSTEM"}], "inventory": []}):
            self.assertEqual(classify(device)["role"], "unknown", device)

    def test_banners_and_mac_prefixes_never_decide_a_role(self):
        device = {"ip": "127.0.0.1", "mac": "00:11:22:33:44:55", "banner": "HP LaserJet printer", "checks": [], "inventory": {"vendor": "Hewlett Packard", "title": "Hikvision DVR"},
                  "services": [{"port": 631, "name": "ipp", "banner": "printer"}]}
        self.assertEqual(classify(device)["role"], "unknown")


class StructuredFactTests(unittest.TestCase):
    def test_windows_domain_role_is_confirmed_and_every_value_is_mapped(self):
        expected = {0: "endpoint", 1: "endpoint", 2: "server", 3: "server", 4: "domain_controller", 5: "domain_controller"}
        for value, role in expected.items():
            record = classify(windows(value))
            self.assertEqual((record["role"], record["confidence"], record["rule"]), (role, "confirmed", "CLS-WIN-DOMAINROLE"), value)
            self.assertIn(f"DomainRole = {value}", record["reasons"][0])
            self.assertEqual(record["evidence"][0]["checkId"], "WIN-COMPUTER")
            self.assertEqual(len(record["evidence"][0]["sha256"]), 64)

    def test_windows_role_that_is_out_of_range_not_observed_or_not_unique_gives_no_vote(self):
        for value in (6, -1, None, True, "4", 2.0):
            self.assertEqual(classify(windows(value))["role"], "unknown", value)
        self.assertEqual(classify(windows(2, outcome="permission_denied"))["role"], "unknown")
        two = windows(2)
        two["inventory"]["computer"] = [{"DomainRole": 2}, {"DomainRole": 5}]
        self.assertEqual(classify(two)["role"], "unknown")
        imported = windows(2)
        imported["checks"][0]["evidence"]["source"] = "import"
        self.assertEqual(classify(imported)["role"], "unknown")

    def test_ldap_root_dse_makes_a_domain_controller(self):
        proof = evidence("ldaps_rootdse", "127.0.0.1:636", {"defaultNamingContext": "DC=lab,DC=local"})
        record = classify({"checks": [check("AD-ROOTDSE", "RootDSE", "observed", proof)], "inventory": {}})
        self.assertEqual((record["role"], record["confidence"], record["rule"]), ("domain_controller", "confirmed", "CLS-AD-ROOTDSE"))
        empty = evidence("ldaps_rootdse", "127.0.0.1:636", {})
        self.assertEqual(classify({"checks": [check("AD-ROOTDSE", "RootDSE", "observed", empty)], "inventory": {}})["role"], "unknown")
        denied = check("AD-ROOTDSE", "RootDSE", "permission_denied")
        self.assertEqual(classify({"checks": [denied], "inventory": {}})["role"], "unknown")

    def test_printer_ups_and_camera_come_from_what_the_device_declared(self):
        checks, inventory = stored.printer()
        record = classify({"checks": checks, "inventory": inventory})
        self.assertEqual((record["role"], record["confidence"], record["rule"]), ("printer", "confirmed", "CLS-SNMP-PRINTER"))
        self.assertTrue(all(ref["sha256"] for ref in record["evidence"]))
        checks, inventory = stored.ups()
        record = classify({"checks": checks, "inventory": inventory})
        self.assertEqual((record["role"], record["confidence"], record["rule"]), ("it_iot", "confirmed", "CLS-SNMP-UPS"))
        result, _state = collect(fx.device())
        record = classify({"checks": result["checks"], "inventory": result["inventory"]})
        self.assertEqual((record["role"], record["confidence"], record["rule"]), ("camera", "confirmed", "CLS-ONVIF-IDENTITY"))

    def test_a_device_that_declared_both_printer_and_ups_is_not_classified_by_either(self):
        checks, inventory = stored.both()
        self.assertEqual(classify({"checks": checks, "inventory": inventory})["role"], "unknown")


class SnmpSystemTests(unittest.TestCase):
    def role(self, **values):
        return classify({"checks": [system_check(**values)], "inventory": {}})

    def test_layer_bits_give_a_likely_network_role_never_confirmed(self):
        expected = {4: "router", 2: "switch", 6: "network_device", 3: "switch", 5: "router", 7: "network_device"}
        for value, role in expected.items():
            record = self.role(sysServices=value)
            self.assertEqual((record["role"], record["confidence"], record["rule"]), (role, "likely", "CLS-SNMP-SERVICES"), value)
            self.assertIn(f"sysServices = {value}", record["reasons"][0])

    def test_the_application_bit_blocks_the_network_reading(self):
        for value in (72, 78, 76, 64, 66):
            self.assertEqual(self.role(sysServices=value)["role"], "unknown", value)

    def test_invalid_services_values_declare_nothing(self):
        for value in (0, 1, 8, 128, 255, -2, True, "6", 6.0, None):
            self.assertEqual(self.role(sysServices=value)["role"], "unknown", value)

    def test_description_words_are_tentative_whole_words_and_the_first_row_only(self):
        record = self.role(sysDescr="FortiGate 60F firewall v7.2")
        self.assertEqual((record["role"], record["confidence"], record["rule"]), ("firewall", "tentative", "CLS-SNMP-DESCR"))
        self.assertEqual(self.role(sysDescr="Cisco 24 port Switch IOS")["role"], "switch")
        self.assertEqual(self.role(sysDescr="Linux box with the wireless-switchboard daemon")["role"], "unknown")
        self.assertEqual(self.role(sysDescr="")["role"], "unknown")
        self.assertEqual(self.role(sysDescr=123)["role"], "unknown")
        both = self.role(sysDescr="FortiGate switch controller")
        self.assertEqual(both["role"], "firewall")

    def test_a_stronger_declaration_wins_and_the_weaker_one_is_listed_as_an_alternative(self):
        device = {"checks": [system_check(sysServices=6, sysDescr="Acme switch")], "inventory": {}}
        record = classify(device)
        self.assertEqual((record["role"], record["confidence"], record["conflict"]), ("network_device", "likely", False))
        self.assertEqual([item["role"] for item in record["alternatives"]], ["switch"])

    def test_one_text_never_claims_several_roles(self):
        record = classify({"checks": [system_check(sysDescr="Edge router FortiGate")], "inventory": {}})
        self.assertEqual((record["role"], record["alternatives"]), ("firewall", []))

    def test_snmp_evidence_that_was_not_observed_or_came_from_an_import_declares_nothing(self):
        item = system_check(sysServices=6)
        item["outcome"] = "not_checked"
        self.assertEqual(classify({"checks": [item], "inventory": {}})["role"], "unknown")
        item = system_check(sysServices=6)
        item["evidence"]["source"] = "import"
        self.assertEqual(classify({"checks": [item], "inventory": {}})["role"], "unknown")


class DescriptionRoleTests(unittest.TestCase):
    """The roles that only the device's own sysDescr text can suggest (firewall, access point, NAS, virtualization, router, switch): every one is tentative.

    Each role has a positive row, a negative row (the word only inside a longer word, a compound name or a different product) and the unknown inputs
    (not observed, imported)."""

    ROWS = {
        "firewall": (("FortiGate 60F v7.2", "pfSense 2.7 amd64", "Palo Alto Networks PA-220", "SonicWall NSa 2700"), ("Linux firewalld-helper 5", "myfortigate 1")),
        "access_point": (("UniFi AP 6 Lite", "Wireless Access Point AP-305", "Cisco access point 1815"), ("Acme UniFi APX", "Linux apple box", "Cisco access pointer")),
        "nas": (("Synology DiskStation DS920+", "QNAP TS-453D", "TrueNAS-SCALE 23.10", "NetApp Release 9.12 (Data ONTAP)"), ("nas-box", "Linux nas", "mysynology 3")),
        "virtualization": (("VMware ESXi 7.0.3 build-20036589", "Proxmox VE 8.1", "Citrix Hypervisor 8.2"), ("VMware Workstation 17", "esxiserver", "Linux proxmoxy")),
        "router": (("MikroTik RouterOS 7.12", "Cisco IOS router C2900", "Edge Router 4"), ("Linux router-config-tool 2", "MikroTikX 1", "routers.example")),
        "switch": (("Cisco 24 port Switch IOS", "HP 1920 Switch", "D-Link Switch DGS-1210"), ("Linux wireless-switchboard 1", "switchover helper", "core-switch-agent")),
    }

    def classified(self, text):
        return classify({"checks": [system_check(sysDescr=text)], "inventory": {}})

    def test_every_description_role_is_found_from_the_device_text_and_stays_tentative(self):
        for role, (positive, _negative) in self.ROWS.items():
            for text in positive:
                record = self.classified(text)
                self.assertEqual((record["role"], record["confidence"], record["rule"], record["conflict"]), (role, "tentative", "CLS-SNMP-DESCR", False), text)
                self.assertEqual(record["evidence"][0]["checkId"], "SNMP-SYSTEM", text)
                self.assertIn("tasdiqlangan dalil emas", record["reasons"][0], text)

    def test_a_word_inside_a_longer_word_or_a_compound_name_declares_nothing(self):
        for role, (_positive, negative) in self.ROWS.items():
            for text in negative:
                self.assertEqual(self.classified(text)["role"], "unknown", (role, text))

    def test_description_evidence_that_was_not_observed_imported_or_is_not_text_declares_nothing(self):
        for text in ("Synology DiskStation DS920+", "UniFi AP 6 Lite", "VMware ESXi 7.0.3", "MikroTik RouterOS 7.12"):
            item = system_check(sysDescr=text)
            item["outcome"] = "not_checked"
            self.assertEqual(classify({"checks": [item], "inventory": {}})["role"], "unknown", text)
            item = system_check(sysDescr=text)
            item["evidence"]["source"] = "import"
            self.assertEqual(classify({"checks": [item], "inventory": {}})["role"], "unknown", text)
        for value in (None, 5, ["Synology"], {"x": "QNAP"}, "   "):
            self.assertEqual(self.classified(value)["role"], "unknown", value)

    def test_description_roles_never_fill_the_stored_category(self):
        for text in ("Synology DiskStation", "UniFi AP 6", "VMware ESXi 7", "MikroTik RouterOS"):
            device = {"checks": [system_check(sysDescr=text)], "inventory": {}}
            apply_classification(device)
            self.assertEqual(device["classification"]["confidence"], "tentative", text)
            self.assertNotIn("category", device)

    def test_a_layer_declaration_outranks_the_text_and_a_text_that_names_a_server_role_is_not_merged_with_it(self):
        device = {"checks": [system_check(sysServices=4, sysDescr="Synology DiskStation")], "inventory": {}}
        record = classify(device)
        self.assertEqual((record["role"], record["confidence"]), ("router", "likely"))
        self.assertEqual([item["role"] for item in record["alternatives"]], ["nas"])


class RecorderRoleTests(unittest.TestCase):
    """NVR: the ONVIF receiver and recording services decide it; the model name alone is only tentative; unverified reads decide nothing."""

    def result(self, spec=None, mutate=None):
        result, _state = collect(spec or fx.recorder())
        if mutate:
            mutate(result)
        return classify({"checks": result["checks"], "inventory": result["inventory"]})

    def test_a_recorder_that_declared_receivers_and_recording_services_is_a_confirmed_nvr(self):
        record = self.result()
        self.assertEqual((record["role"], record["confidence"], record["rule"], record["conflict"]), ("nvr", "confirmed", "CLS-ONVIF-IDENTITY", False))
        self.assertTrue(record["reasons"] and all(isinstance(text, str) for text in record["reasons"]))
        self.assertTrue(record["evidence"] and all(ref["checkId"].startswith("ONVIF-") and len(ref["sha256"]) == 64 for ref in record["evidence"]))
        result, _state = collect(fx.recorder())
        device = {"category": None, "checks": result["checks"], "inventory": result["inventory"]}
        apply_classification(device)
        self.assertEqual((device["category"], device["type"]), ("camera", "NVR / DVR"))

    def test_the_model_name_alone_is_only_a_tentative_nvr_and_never_a_stored_category(self):
        def drop_structure(result):
            result["checks"] = [item for item in result["checks"] if item["id"] not in {"ONVIF-RECEIVERS", "ONVIF-RECORDINGS", "ONVIF-RECORDING-JOBS", "ONVIF-RECORDING-SUMMARY",
                                                                                          "ONVIF-SERVICES", "ONVIF-CAPABILITIES", "ONVIF-VIDEO-SOURCES"}]
        record = self.result(mutate=drop_structure)
        self.assertEqual((record["role"], record["confidence"]), ("nvr", "tentative"))
        result, _state = collect(fx.recorder())
        drop_structure(result)
        device = {"category": None, "checks": result["checks"], "inventory": result["inventory"]}
        apply_classification(device)
        self.assertIsNone(device["category"])

    def test_a_single_video_source_camera_is_a_camera_not_an_nvr(self):
        record = self.result(fx.device())
        self.assertEqual((record["role"], record["confidence"]), ("camera", "confirmed"))

    def test_an_unverified_not_observed_imported_or_duplicated_onvif_read_declares_no_role(self):
        def unverified(result):
            for item in result["checks"]:
                if item["id"] == "ONVIF-DEVICE":
                    item["evidence"]["details"]["tlsVerified"] = False

        def not_observed(result):
            for item in result["checks"]:
                if item["id"] == "ONVIF-DEVICE":
                    item["outcome"] = "permission_denied"

        def imported(result):
            for item in result["checks"]:
                if str(item["id"]).startswith("ONVIF-") and isinstance(item.get("evidence"), dict):
                    item["evidence"]["source"] = "import"

        def duplicated(result):
            result["checks"] = result["checks"] + [dict(item) for item in result["checks"] if item["id"] == "ONVIF-DEVICE"]

        for change in (unverified, not_observed, imported, duplicated):
            record = self.result(mutate=change)
            self.assertEqual((record["role"], record["confidence"]), ("unknown", "unknown"), change.__name__)

    def test_a_recorder_text_inside_a_longer_word_is_not_a_recorder_name(self):
        spec = fx.device()
        spec["info"] = {**spec["info"], "Model": "NVRAM-1", "HardwareId": "Convr-2"}
        self.assertNotEqual(self.result(spec)["role"], "nvr")


class EveryRoleTests(unittest.TestCase):
    """The TZ list «server, DC, endpoint, router, switch, firewall, AP, kamera, NVR, printer, NAS, virtualizatsiya, IT IoT, noma’lum»: each role is produced by stored evidence."""

    def test_every_role_of_the_requirement_is_reachable_and_has_a_reason_a_level_and_evidence_where_it_has_any(self):
        def snmp(**values):
            return {"checks": [system_check(**values)], "inventory": {}}

        def onvif(spec):
            result, _state = collect(spec)
            return {"checks": result["checks"], "inventory": result["inventory"]}

        printer_checks, printer_inventory = stored.printer()
        ups_checks, ups_inventory = stored.ups()
        cases = {
            "domain_controller": (windows(5), "confirmed"), "server": (windows(3), "confirmed"), "endpoint": (windows(1), "confirmed"),
            "network_device": (snmp(sysServices=6), "likely"), "router": (snmp(sysServices=4), "likely"), "switch": (snmp(sysServices=2), "likely"),
            "firewall": (snmp(sysDescr="FortiGate 60F v7.2"), "tentative"), "access_point": (snmp(sysDescr="UniFi AP 6 Lite"), "tentative"),
            "camera": (onvif(fx.device()), "confirmed"), "nvr": (onvif(fx.recorder()), "confirmed"),
            "printer": ({"checks": printer_checks, "inventory": printer_inventory}, "confirmed"), "nas": (snmp(sysDescr="Synology DiskStation DS920+"), "tentative"),
            "virtualization": (linux(["sshd.service", "libvirtd.service"]), "likely"), "it_iot": ({"checks": ups_checks, "inventory": ups_inventory}, "confirmed"),
            "unknown": ({"checks": [], "inventory": {}}, "unknown"),
        }
        self.assertEqual(set(cases), set(ROLES), "every role the module can return has a case here, and no case names a role that does not exist")
        for role, (device, level) in cases.items():
            record = classify(device)
            self.assertEqual((record["role"], record["confidence"], record["conflict"]), (role, level, False), role)
            self.assertEqual(record["label"], ROLES[role][0], role)
            self.assertTrue(record["reasons"] and all(isinstance(text, str) and text for text in record["reasons"]), role)
            self.assertEqual(bool(record["evidence"]), role != "unknown", role)


class ConflictTests(unittest.TestCase):
    def test_two_confirmed_roles_that_disagree_leave_the_device_unknown_and_show_both(self):
        device = windows(5)
        checks, inventory = stored.printer()
        device["checks"] += checks
        device["inventory"].update(inventory)
        record = classify(device)
        self.assertEqual((record["role"], record["confidence"], record["conflict"], record["rule"]), ("unknown", "unknown", True, None))
        self.assertIn("zid", record["reasons"][0])
        self.assertIn("Printer / MFP", record["reasons"][0])
        self.assertIn("Domen kontrolleri", record["reasons"][0])

    def test_domain_controller_with_ldap_and_windows_agree(self):
        device = windows(5)
        proof = evidence("ldaps_rootdse", "127.0.0.1:636", {"defaultNamingContext": "DC=lab,DC=local"})
        device["checks"].append(check("AD-ROOTDSE", "RootDSE", "observed", proof))
        record = classify(device)
        self.assertEqual((record["role"], record["confidence"], record["conflict"]), ("domain_controller", "confirmed", False))
        self.assertEqual({ref["checkId"] for ref in record["evidence"]}, {"WIN-COMPUTER", "AD-ROOTDSE"})

    def test_the_same_strength_in_a_refinement_chain_takes_the_specific_role(self):
        device = windows(3)  # a member server that also answers as a directory server: the specific reading is not a disagreement
        proof = evidence("ldaps_rootdse", "127.0.0.1:636", {"defaultNamingContext": "DC=lab,DC=local"})
        device["checks"].append(check("AD-ROOTDSE", "RootDSE", "observed", proof))
        record = classify(device)
        self.assertEqual((record["role"], record["conflict"]), ("domain_controller", False))

    def test_windows_workstation_against_ldap_controller_is_a_conflict_not_a_merge(self):
        device = windows(1)
        proof = evidence("ldaps_rootdse", "127.0.0.1:636", {"defaultNamingContext": "DC=lab,DC=local"})
        device["checks"].append(check("AD-ROOTDSE", "RootDSE", "observed", proof))
        self.assertTrue(classify(device)["conflict"])


class LinuxTests(unittest.TestCase):
    def test_hypervisor_and_desktop_units_are_likely_and_a_plain_host_is_only_tentative(self):
        record = classify(linux(["sshd.service", "libvirtd.service"]))
        self.assertEqual((record["role"], record["confidence"], record["rule"]), ("virtualization", "likely", "CLS-LINUX-HYPERVISOR"))
        record = classify(linux(["sshd.service", "gdm3.service"]))
        self.assertEqual((record["role"], record["confidence"]), ("endpoint", "likely"))
        record = classify(linux(["sshd.service", "cron.service"]))
        self.assertEqual((record["role"], record["confidence"], record["rule"]), ("server", "tentative", "CLS-LINUX-HEADLESS"))
        self.assertIn("isbotlamaydi", record["reasons"][0])

    def test_truncated_missing_or_foreign_service_output_gives_no_vote(self):
        self.assertEqual(classify(linux(["libvirtd.service"], truncated=True))["role"], "unknown")
        self.assertEqual(classify(linux(["libvirtd.service"], os_text=""))["role"], "unknown")
        self.assertEqual(classify({"checks": [], "inventory": {"LIN-OS": "Debian"}})["role"], "unknown")
        broken = linux(["libvirtd.service"])
        broken["checks"][0]["evidence"]["details"]["output"] = 5
        self.assertEqual(classify(broken)["role"], "unknown")


class ImportTests(unittest.TestCase):
    def test_an_import_declaration_is_tentative_and_never_a_stored_category(self):
        device = {"source": "import", "category": "printer", "checks": [], "inventory": {}}
        record = classify(device)
        self.assertEqual((record["role"], record["confidence"], record["rule"]), ("printer", "tentative", "CLS-IMPORT-DECLARED"))
        self.assertEqual(record["evidence"], [])
        self.assertIn("jonli tekshirmagan", record["reasons"][0])
        self.assertEqual(classify({"source": "import", "category": "toaster", "checks": []})["role"], "unknown")
        self.assertEqual(classify({"source": "network", "category": "printer", "checks": []})["role"], "unknown")


class ApplyTests(unittest.TestCase):
    def test_confirmed_fills_a_missing_category_and_type_and_keeps_the_record(self):
        device = {"ip": "127.0.0.1", "category": None, "checks": windows(5)["checks"], "inventory": windows(5)["inventory"]}
        record = apply_classification(device)
        self.assertEqual((device["category"], device["type"]), ("server", "Server"))
        self.assertEqual(device["classification"], record)
        json.dumps(device)

    def test_an_existing_category_is_never_overwritten(self):
        device = windows(5)
        device["category"], device["type"] = "workstation", "Ishchi stansiya"
        apply_classification(device)
        self.assertEqual((device["category"], device["type"]), ("workstation", "Ishchi stansiya"))
        self.assertEqual(device["classification"]["role"], "domain_controller")

    def test_tentative_and_unknown_records_never_touch_the_category(self):
        device = {"checks": [system_check(sysDescr="Acme switch")], "inventory": {}}
        apply_classification(device)
        self.assertEqual(device["classification"]["confidence"], "tentative")
        self.assertNotIn("category", device)
        device = {"checks": [], "inventory": {}}
        apply_classification(device)
        self.assertEqual(device["classification"]["role"], "unknown")
        self.assertNotIn("category", device)
        other = {"category": "other", "checks": windows(2)["checks"], "inventory": windows(2)["inventory"]}
        apply_classification(other)
        self.assertEqual(other["category"], "server")

    def test_classification_does_not_change_the_evidence_it_reads(self):
        device = windows(5)
        before = deepcopy(device)
        classify(device)
        self.assertEqual(device, before)

    def test_every_role_has_a_label_category_and_type_and_every_level_a_rank(self):
        for role, row in ROLES.items():
            self.assertEqual(len(row), 3, role)
            self.assertTrue(all(isinstance(part, str) and part for part in row), role)
        self.assertEqual(set(LEVELS), {"confirmed", "likely", "tentative"})


class CollectorCategoryTests(unittest.TestCase):
    """The Windows collector sets a stored category only from a DomainRole the device really reported (LAN-05): a missing or invalid role is unknown, never a workstation."""

    def category(self, role, present=True):
        row = {key: value for key, value in winfx.COMPUTER_ROW.items() if key != "DomainRole"}
        if present:
            row["DomainRole"] = role
        records = [item if item["key"] != "computer" else winfx.observed("computer", [row]) for item in winfx.base_records()]
        return collectors._interpret_windows_records(winfx.IP, 5986, records)["inventory"].get("category")

    def test_every_valid_domain_role_gives_a_category(self):
        self.assertEqual({role: self.category(role) for role in range(6)}, {0: "workstation", 1: "workstation", 2: "server", 3: "server", 4: "server", 5: "server"})

    def test_a_missing_or_invalid_domain_role_gives_no_category(self):
        self.assertIsNone(self.category(None, present=False))
        for value in (None, 6, -1, True, "4", 2.0, [], {}):
            self.assertIsNone(self.category(value), value)


class EngineTests(unittest.TestCase):
    def test_a_real_loopback_audit_stores_an_unknown_classification_because_a_web_server_proves_no_role(self):
        with http_server() as (port, _received, _entered, _release):
            with patch.object(network, "HTTP_PORTS", {port}):
                engine = AuditEngine()
                try:
                    engine.start(authorized(ports=[port]))
                    final = until(engine)
                finally:
                    engine.shutdown()
        device = final["devices"][0]
        self.assertTrue(device["responsive"])
        record = device["classification"]
        self.assertEqual((record["role"], record["confidence"], record["rulesVersion"]), ("unknown", "unknown", RULES_VERSION))
        self.assertNotIn(device.get("category"), {"server", "workstation", "network", "camera", "printer"})
        self.assertEqual(device.get("type") in (None, "Noma’lum", "Boshqa"), True)

    def test_an_unreachable_host_gets_no_classification(self):
        with patch.object(network.socket, "create_connection", side_effect=TimeoutError("timed out")):
            device = network.inspect_host("127.0.0.1", [49152], .2)
        self.assertFalse(device["responsive"])
        self.assertNotIn("classification", device)


class InventoryTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = Store(directory.name)
        self.addCleanup(self.store.close)

    def save(self, devices):
        return self.store.save_run({"auditId": "audit-1", "scope": "192.0.2.0/24", "source": "network", "complete": True, "resultStatus": "complete", "partial": False,
                                    "finishedAt": "2026-01-01T00:00:00Z", "devices": devices})

    def test_an_asset_of_an_older_audit_gets_a_classification_marked_as_computed_now_and_the_snapshot_stays_as_it_was(self):
        old = {"ip": "192.0.2.4", "status": "limited", "responsive": True, **windows(5)}
        stored_record = {**classify(windows(2)), "rulesVersion": "arkon-classification-0"}
        kept = {"ip": "192.0.2.5", "status": "limited", "responsive": True, "classification": stored_record, **windows(2)}
        self.save([old, kept])
        assets = {row["ip"]: row for row in self.store.get_inventory()}
        self.assertEqual((assets["192.0.2.4"]["classification"]["role"], assets["192.0.2.4"]["classification"]["computedOnRead"]), ("domain_controller", True))
        self.assertEqual(assets["192.0.2.5"]["classification"], stored_record)  # what the audit itself stored is never recomputed
        snapshot = self.store.get_run("audit-1")
        self.assertTrue(all("classification" not in row or "computedOnRead" not in row["classification"] for row in snapshot["devices"]))
        self.assertNotIn("classification", snapshot["devices"][0])

    def test_an_asset_without_evidence_is_unknown_not_missing_a_field(self):
        self.save([{"ip": "192.0.2.9", "status": "limited", "responsive": True}])
        row = self.store.get_inventory()[0]
        self.assertEqual((row["classification"]["role"], row["classification"]["confidence"]), ("unknown", "unknown"))


if __name__ == "__main__":
    unittest.main()
