"""PRN-01 ... PRN-13 controls judged from stored checks: the real SNMPv3 collector against a loopback agent plus TCP/web checks."""
from __future__ import annotations

import json
import unittest
from copy import deepcopy

from backend.arkon.network import check, evidence
from backend.arkon.printer_controls import printer_checks
from backend.tests import device_stored as stored
from backend.tests.device_stored import by_id, mutate_details, replace, without

CLOSED = (21, 23, 515, 9100)


def run(checks, inventory=None):
    results, findings = printer_checks("127.0.0.1", checks, inventory or {})
    return by_id(results), findings


def codes(findings):
    return sorted(item["checkId"] for item in findings)


def clean(**cells):
    """A printer whose reads are complete: no legacy channel, no alerts, healthy supplies."""
    cells = {"channels": ((44, 3),), "supplies": ((3, 3, "Black toner", 19, 100, 60), (4, 4, "Waste toner", 19, 100, 80)), **cells}
    return stored.printer(**cells)


class RoleTests(unittest.TestCase):
    def test_only_a_device_that_declares_itself_a_printer_gets_printer_controls(self):
        checks, _inventory = stored.printer()
        controls, _ = run(checks)
        self.assertEqual(sorted(controls), ["PRN-01", "PRN-02", "PRN-03", "PRN-05", "PRN-06", "PRN-07", "PRN-08", "PRN-11", "PRN-12", "PRN-13"])
        ups, _inventory = stored.ups()
        self.assertEqual(printer_checks("127.0.0.1", ups, {}), ([], []))
        both, _inventory = stored.both()
        self.assertEqual(printer_checks("127.0.0.1", both, {}), ([], []))
        self.assertEqual(printer_checks("127.0.0.1", [], {}), ([], []))
        self.assertEqual(printer_checks("127.0.0.1", stored.network(opened=(9100, 631)), {}), ([], []))

    def test_a_printer_without_the_table_it_declared_itself_through_is_not_judged(self):
        checks, _inventory = stored.printer()
        # Dropping the three tables that carry the declaration removes the role; a banner or port never replaces it.
        self.assertEqual(printer_checks("127.0.0.1", without(checks, "SNMP-HR-DEVICES", "SNMP-HR-PRINTER", "SNMP-PRT-GENERAL") + stored.network(opened=(9100,)), {}), ([], []))


class IdentityTests(unittest.TestCase):
    def test_manufacturer_model_and_firmware_are_the_devices_own_statement(self):
        checks, _inventory = stored.printer()
        controls, findings = run(checks)
        details = controls["PRN-01"]["evidence"]["details"]
        self.assertEqual((controls["PRN-01"]["outcome"], details["manufacturer"], details["model"], details["deviceReported"]), ("observed", "Loopback Imaging", "LP-200", True))
        self.assertEqual(details["printerNames"], ["Loopback LP-200"])
        self.assertEqual(details["sources"][0]["checkId"], "SNMP-ENTITY")
        self.assertEqual(len(details["sources"][0]["sha256"]), 64)
        self.assertEqual(controls["PRN-03"]["outcome"], "observed")
        self.assertEqual(controls["PRN-03"]["evidence"]["details"]["firmwareRevision"], "4.2.1")
        self.assertIn("o‘zi e’lon qilgan", controls["PRN-03"]["reason"])
        self.assertEqual(codes(findings), ["PRN-05"])  # the fixture channel table has a RAW/9100 channel that accepts data

    def test_missing_vendor_or_firmware_is_not_observed(self):
        checks, _inventory = stored.printer(manufacturer="", firmware="", software="")
        controls, _ = run(checks)
        self.assertEqual((controls["PRN-01"]["outcome"], controls["PRN-03"]["outcome"]), ("not_checked", "not_checked"))
        self.assertIn("ishlab chiqaruvchi", controls["PRN-01"]["reason"])
        checks, _inventory = stored.printer(software="9.9")
        controls, _ = run(checks)
        self.assertEqual(controls["PRN-03"]["evidence"]["details"]["firmwareRevision"], "4.2.1")

    def test_a_missing_or_ambiguous_chassis_row_gives_no_identity(self):
        checks, _inventory = stored.printer(chassis=False)
        controls, _ = run(checks)
        self.assertEqual((controls["PRN-01"]["outcome"], controls["PRN-03"]["outcome"]), ("not_checked", "not_checked"))
        self.assertIn("chassis", controls["PRN-01"]["reason"])
        checks, _inventory = stored.printer()
        row = deepcopy(next(item for item in checks if item["id"] == "SNMP-ENTITY")["evidence"]["details"]["rows"][0])
        duplicated = mutate_details(checks, "SNMP-ENTITY", rows=[row, {**row, "entPhysicalIndex": 7}])
        controls, _ = run(duplicated)
        self.assertEqual(controls["PRN-01"]["outcome"], "not_checked")

    def test_a_denied_entity_read_is_mirrored_and_never_observed(self):
        checks, _inventory = stored.printer()
        denied = replace(checks, "SNMP-ENTITY", outcome="permission_denied", status="permission_denied", evidence=None, reason="SNMP agenti rad etdi")
        controls, _ = run(denied)
        for identifier in ("PRN-01", "PRN-03"):
            self.assertEqual(controls[identifier]["outcome"], "permission_denied", identifier)

    def test_a_truncated_entity_table_is_not_used_for_identity(self):
        checks, _inventory = stored.printer()
        cut = replace(checks, "SNMP-ENTITY", outcome="not_checked", status="not_checked", reason="Jadval kesilgan")
        cut = mutate_details(cut, "SNMP-ENTITY", truncated=True, complete=False)
        controls, _ = run(cut)
        self.assertEqual(controls["PRN-01"]["outcome"], "not_checked")

    def test_serial_numbers_and_display_text_never_reach_a_result(self):
        checks, _inventory = stored.printer(alerts=((4, 8, 1101),))
        controls, findings = run(checks)
        text = json.dumps([list(controls.values()), findings])
        for forbidden in ("DISPLAY-TEXT-DO-NOT-READ", "local-test-auth-key", "local-test-priv-key", "serial"):
            self.assertNotIn(forbidden, text)


class AddressTests(unittest.TestCase):
    def lan(self, mac):
        return check("LAN-MAC", "MAC", "observed", evidence("os_neighbor_table", "127.0.0.1", {"mac": mac}, source="local_os"))

    def test_the_device_reported_mac_is_observed_and_compared_with_the_neighbor_table(self):
        checks, _inventory = stored.printer()
        controls, _ = run(checks)
        self.assertEqual((controls["PRN-02"]["outcome"], controls["PRN-02"]["evidence"]["details"]["snmpMac"]), ("observed", "02:00:00:00:00:aa"))
        controls, _ = run(checks + [self.lan("02:00:00:00:00:aa")])
        self.assertTrue(controls["PRN-02"]["evidence"]["details"]["consistent"])
        self.assertEqual(len(controls["PRN-02"]["evidence"]["details"]["sources"]), 2)

    def test_a_different_neighbor_table_mac_is_tentative_not_confirmed(self):
        checks, _inventory = stored.printer()
        controls, _ = run(checks + [self.lan("02:00:00:00:00:bb")])
        self.assertEqual(controls["PRN-02"]["outcome"], "tentative")
        self.assertFalse(controls["PRN-02"]["evidence"]["details"]["consistent"])

    def test_no_usable_mac_and_a_denied_read(self):
        checks, _inventory = stored.printer(mac="")
        controls, _ = run(checks)
        self.assertEqual(controls["PRN-02"]["outcome"], "not_checked")
        checks, _inventory = stored.printer()
        controls, _ = run(replace(checks, "SNMP-IP-MAC", outcome="permission_denied", status="permission_denied", evidence=None, reason="rad etildi"))
        self.assertEqual(controls["PRN-02"]["outcome"], "permission_denied")
        # A MAC recorded for another address, or an invalid one, is not the audited device's.
        forged = mutate_details(checks, "SNMP-IP-MAC", address="192.0.2.9")
        self.assertEqual(run(forged)[0]["PRN-02"]["outcome"], "not_checked")
        self.assertEqual(run(mutate_details(checks, "SNMP-IP-MAC", mac="01:00:5e:00:00:01"))[0]["PRN-02"]["outcome"], "not_checked")


class LegacyProtocolTests(unittest.TestCase):
    def test_pass_needs_every_legacy_port_refused_and_the_device_channel_table_read(self):
        checks, _inventory = clean()
        controls, findings = run(checks + stored.network(refused=CLOSED))
        self.assertEqual(controls["PRN-05"]["outcome"], "pass")
        self.assertEqual(controls["PRN-05"]["evidence"]["details"]["closedPorts"], list(CLOSED))
        self.assertIn("SNMPv1/v2c", controls["PRN-05"]["reason"])
        self.assertEqual(findings, [])

    def test_ports_that_were_not_scanned_leave_the_control_unchecked(self):
        checks, _inventory = clean()
        controls, _ = run(checks + stored.network(refused=(21, 23)))
        self.assertEqual(controls["PRN-05"]["outcome"], "not_checked")
        self.assertIn("515", controls["PRN-05"]["reason"])
        self.assertEqual(run(checks)[0]["PRN-05"]["outcome"], "not_checked")
        controls, _ = run(checks + stored.network(refused=(21, 23, 515), timed_out=(9100,)))
        self.assertEqual(controls["PRN-05"]["outcome"], "not_checked")

    def test_open_legacy_ports_are_findings_with_their_own_record_and_severity(self):
        checks, _inventory = clean()
        controls, findings = run(checks + stored.network(opened=(23, 9100), refused=(21, 515)))
        self.assertEqual(controls["PRN-05"]["outcome"], "finding")
        self.assertEqual(sorted((item["port"], item["severity"]) for item in findings if item["checkId"] == "PRN-05"), [(23, "Yuqori"), (9100, "Past")])
        self.assertIn("Port ochiqligi protokol ishlatilayotganini isbotlamaydi", controls["PRN-05"]["reason"])

    def test_a_channel_the_printer_says_accepts_raw_data_is_a_finding_without_any_probe(self):
        checks, _inventory = stored.printer(channels=((11, 3), (44, 3)))
        controls, findings = run(checks + stored.network(refused=CLOSED))
        self.assertEqual(controls["PRN-05"]["outcome"], "finding")
        self.assertEqual([item["port"] for item in findings if item["checkId"] == "PRN-05"], [9100])
        self.assertTrue(controls["PRN-05"]["evidence"]["details"]["deviceDeclaredLegacyChannels"])
        # A channel that is declared but not accepting data is not a problem; an unknown state is unknown, never a pass.
        quiet, _inventory = stored.printer(channels=((11, 4), (44, 3)))
        self.assertEqual(run(quiet + stored.network(refused=CLOSED))[0]["PRN-05"]["outcome"], "pass")
        unknown, _inventory = stored.printer(channels=((11, 1), (44, 3)))
        self.assertEqual(run(unknown + stored.network(refused=CLOSED))[0]["PRN-05"]["outcome"], "not_checked")

    def test_an_unreadable_channel_table_is_unknown_never_a_pass(self):
        checks, _inventory = clean()
        network = stored.network(refused=CLOSED)
        # Missing, denied, truncated and duplicated tables all leave a legacy channel on a non-standard port unexcluded.
        denied = replace(checks, "SNMP-PRT-CHANNELS", outcome="permission_denied", status="permission_denied", evidence=None, reason="rad etildi")
        cut = mutate_details(replace(checks, "SNMP-PRT-CHANNELS", outcome="not_checked", status="not_checked", reason="Jadval kesilgan"),
                             "SNMP-PRT-CHANNELS", truncated=True, complete=False)
        duplicated = checks + [next(deepcopy(item) for item in checks if item["id"] == "SNMP-PRT-CHANNELS")]
        for label, variant in (("missing", without(checks, "SNMP-PRT-CHANNELS")), ("denied", denied), ("truncated", cut), ("duplicated", duplicated)):
            with self.subTest(label):
                controls, findings = run(variant + network)
                self.assertEqual(controls["PRN-05"]["outcome"], "not_checked")
                self.assertIn("kanallar jadvali", controls["PRN-05"]["reason"])
                self.assertNotIn("PRN-05", codes(findings))
        # An open legacy port stays a finding even when the channel table cannot be read.
        controls, findings = run(without(checks, "SNMP-PRT-CHANNELS") + stored.network(opened=(23,), refused=(21, 515, 9100)))
        self.assertEqual(controls["PRN-05"]["outcome"], "finding")
        self.assertEqual([item["port"] for item in findings if item["checkId"] == "PRN-05"], [23])

    def test_legacy_tls_on_a_web_port_is_a_problem_and_an_unjudged_matrix_is_unknown(self):
        checks, _inventory = clean()
        controls, _ = run(checks + stored.network(refused=CLOSED) + [stored.protocol_matrix(443, "finding")])
        self.assertEqual(controls["PRN-05"]["outcome"], "finding")
        controls, _ = run(checks + stored.network(refused=CLOSED) + [stored.protocol_matrix(443, "not_checked")])
        self.assertEqual(controls["PRN-05"]["outcome"], "not_checked")
        controls, _ = run(checks + stored.network(refused=CLOSED) + [stored.protocol_matrix(443, "pass")])
        self.assertEqual(controls["PRN-05"]["outcome"], "pass")

    def test_a_duplicated_or_contradicting_port_record_is_unknown(self):
        checks, _inventory = clean()
        network = stored.network(opened=(9100,), refused=(21, 23, 515))
        duplicated = checks + network + [stored.tcp(9100)]
        self.assertEqual(run(duplicated)[0]["PRN-05"]["outcome"], "not_checked")
        contradicting = checks + stored.network(opened=(9100,), refused=(21, 23, 515, 9100))
        self.assertEqual(run(contradicting)[0]["PRN-05"]["outcome"], "not_checked")


class ManagementTests(unittest.TestCase):
    def test_a_web_interface_is_observed_but_no_compliance_is_claimed(self):
        checks, _inventory = clean()
        controls, findings = run(checks + [stored.web_discovery((443, "https", 200, False))] + stored.web_port("https", 443))
        self.assertEqual(controls["PRN-06"]["outcome"], "observed")
        self.assertFalse(controls["PRN-06"]["evidence"]["details"]["reachableFromOtherNetworksAssessed"])
        self.assertIn("muvofiqlik xulosasi yo‘q", controls["PRN-06"]["reason"])
        self.assertNotIn("PRN-06", codes(findings))

    def test_cleartext_http_management_is_a_finding(self):
        checks, _inventory = clean()
        extra = stored.web_port("http", 80, **{"WEB-06": "finding"})
        controls, findings = run(checks + [stored.web_discovery((80, "http", 200, False))] + extra)
        self.assertEqual(controls["PRN-06"]["outcome"], "finding")
        self.assertEqual([(item["port"], item["severity"]) for item in findings if item["checkId"] == "PRN-06"], [(80, "O‘rta")])
        # A redirect to HTTPS (WEB-06 pass) is not a finding.
        redirected, _ = run(checks + [stored.web_discovery((80, "http", 301, False))] + stored.web_port("http", 80))
        self.assertEqual(redirected["PRN-06"]["outcome"], "observed")

    def test_no_web_response_leaves_the_control_unchecked_and_a_denied_probe_is_mirrored(self):
        checks, _inventory = clean()
        self.assertEqual(run(checks)[0]["PRN-06"]["outcome"], "not_checked")
        self.assertEqual(run(checks + [stored.web_discovery((443, "https", None, False))])[0]["PRN-06"]["outcome"], "not_checked")
        denied = check("WEB-01", "Veb", "permission_denied", reason="ruxsat yo‘q")
        self.assertEqual(run(checks + [denied])[0]["PRN-06"]["outcome"], "permission_denied")


class SnmpSecurityTests(unittest.TestCase):
    def test_snmpv3_authpriv_read_is_observed_and_never_a_pass(self):
        checks, _inventory = clean()
        controls, _ = run(checks)
        self.assertEqual(controls["PRN-07"]["outcome"], "observed")
        details = controls["PRN-07"]["evidence"]["details"]
        self.assertEqual((details["securityLevel"], details["authProtocol"], details["snmpV1V2cTested"], details["writeAccessTested"]), ("authPriv", "SHA256", False, False))
        self.assertIn("SNMPv1/v2c yoqilganligi tekshirilmaydi", controls["PRN-07"]["reason"])
        self.assertNotIn("local-test", json.dumps(controls["PRN-07"]))

    def test_a_denied_or_unusable_system_read_is_mirrored(self):
        checks, _inventory = clean()
        denied = replace(checks, "SNMP-SYSTEM", outcome="permission_denied", status="permission_denied", evidence=None, reason="agent rad etdi")
        self.assertEqual(run(denied)[0]["PRN-07"]["outcome"], "permission_denied")
        weak = mutate_details(checks, "SNMP-SYSTEM", securityLevel="noAuthNoPriv")
        self.assertEqual(run(weak)[0]["PRN-07"]["outcome"], "not_checked")
        sha1 = mutate_details(checks, "SNMP-SYSTEM", authProtocol="SHA")
        self.assertIn("SHA-1", run(sha1)[0]["PRN-07"]["reason"])


class AuthenticationAndCertificateTests(unittest.TestCase):
    def test_basic_authentication_over_http_is_a_finding_and_nobody_logs_in(self):
        checks, _inventory = clean()
        basic = stored.web_check("WEB-06", "finding", 80, "http", status=401, authenticationSchemes=["basic"])
        controls, findings = run(checks + [stored.web_discovery((80, "http", 401, True)), basic])
        self.assertEqual(controls["PRN-08"]["outcome"], "finding")
        self.assertFalse(controls["PRN-08"]["evidence"]["details"]["loginAttempted"])
        self.assertFalse(controls["PRN-08"]["evidence"]["details"]["passwordTested"])
        self.assertEqual([(item["port"], item["severity"]) for item in findings if item["checkId"] == "PRN-08"], [(80, "Yuqori")])

    def test_an_unauthenticated_root_page_is_never_a_pass_or_a_finding(self):
        checks, _inventory = clean()
        controls, findings = run(checks + [stored.web_discovery((443, "https", 200, False))])
        self.assertEqual(controls["PRN-08"]["outcome"], "observed")
        self.assertIn("xulosa chiqarilmaydi", controls["PRN-08"]["reason"])
        self.assertNotIn("PRN-08", codes(findings))
        controls, _ = run(checks + [stored.web_discovery((443, "https", 401, True))])
        self.assertEqual(controls["PRN-08"]["outcome"], "observed")
        self.assertEqual(run(checks)[0]["PRN-08"]["outcome"], "not_checked")

    def test_certificate_verdicts(self):
        checks, _inventory = clean()
        controls, findings = run(checks + [stored.certificate(443, "pass")])
        self.assertEqual(controls["PRN-11"]["outcome"], "pass")
        self.assertIn("IPPS 631", controls["PRN-11"]["reason"])
        controls, findings = run(checks + [stored.certificate(443, "finding", "Sertifikat muddati tugagan")])
        self.assertEqual(controls["PRN-11"]["outcome"], "finding")
        self.assertEqual(codes(findings).count("PRN-11"), 1)
        self.assertEqual(run(checks)[0]["PRN-11"]["outcome"], "not_checked")
        self.assertEqual(run(checks + [stored.certificate(443, "pass"), stored.certificate(443, "pass")])[0]["PRN-11"]["outcome"], "not_checked")
        self.assertEqual(run(checks + [stored.certificate(443, "pass"), stored.certificate(8443, "not_checked")])[0]["PRN-11"]["outcome"], "not_checked")
        self.assertEqual(run(checks + [stored.certificate(443, "not_applicable")])[0]["PRN-11"]["outcome"], "not_applicable")


class DocumentStorageTests(unittest.TestCase):
    def test_a_declared_fixed_disk_is_an_observation_and_the_documents_are_never_read(self):
        checks, _inventory = clean()
        controls, findings = run(checks)
        self.assertEqual(controls["PRN-12"]["outcome"], "observed")
        details = controls["PRN-12"]["evidence"]["details"]
        self.assertEqual((details["fixedDisks"], details["settingsRead"]), (1, False))
        self.assertIn("oflayn konfiguratsiya dalili", controls["PRN-12"]["reason"])
        self.assertNotIn("PRN-12", codes(findings))

    def test_no_disk_is_not_a_pass_and_an_incomplete_table_is_unchecked(self):
        checks, _inventory = stored.printer(storage=((2, "RAM"),), channels=((44, 3),))
        controls, _ = run(checks)
        self.assertEqual(controls["PRN-12"]["outcome"], "observed")
        self.assertEqual(controls["PRN-12"]["evidence"]["details"]["fixedDisks"], 0)
        cut = replace(checks, "SNMP-HR-STORAGE", outcome="not_checked", status="not_checked", reason="Jadval kesilgan")
        cut = mutate_details(cut, "SNMP-HR-STORAGE", truncated=True, complete=False)
        self.assertEqual(run(cut)[0]["PRN-12"]["outcome"], "not_checked")
        denied = replace(checks, "SNMP-HR-STORAGE", outcome="permission_denied", status="permission_denied", evidence=None, reason="rad etildi")
        self.assertEqual(run(denied)[0]["PRN-12"]["outcome"], "permission_denied")


class StateTests(unittest.TestCase):
    def test_a_healthy_printer_passes_with_its_own_statement_named(self):
        checks, _inventory = clean()
        controls, findings = run(checks)
        self.assertEqual(controls["PRN-13"]["outcome"], "pass")
        self.assertIn("qurilmaning o‘z ma’lumoti", controls["PRN-13"]["reason"])
        self.assertIn("test sahifa chop etilmadi", controls["PRN-13"]["reason"])
        self.assertNotIn("PRN-13", codes(findings))

    def test_exhausted_supplies_paper_jam_and_critical_alerts_are_findings(self):
        empty, _inventory = clean(supplies=((3, 3, "Black toner", 19, 100, 0),))
        controls, findings = run(empty)
        self.assertEqual(controls["PRN-13"]["outcome"], "finding")
        self.assertIn("Black toner tugagan", controls["PRN-13"]["reason"])
        self.assertEqual([item["severity"] for item in findings if item["checkId"] == "PRN-13"], ["Past"])
        jam, _inventory = clean(error_state=b"\x04\x00")  # bit 5: jammed
        self.assertIn("qog‘oz tiqilgan", run(jam)[0]["PRN-13"]["reason"])
        down, _inventory = clean(device_status=5)
        self.assertEqual(run(down)[0]["PRN-13"]["outcome"], "finding")
        alert, _inventory = clean(alerts=((3, 8, 1101),))
        controls, _ = run(alert)
        self.assertEqual(controls["PRN-13"]["outcome"], "finding")
        self.assertEqual(controls["PRN-13"]["evidence"]["details"]["alerts"]["critical"], 1)
        # RFC 3805: a receptacle's level is the remaining space, so a waste container with none left is full.
        full, _inventory = clean(supplies=((4, 4, "Waste toner", 19, 100, 0),))
        controls, findings = run(full)
        self.assertEqual(controls["PRN-13"]["outcome"], "finding")
        self.assertIn("Waste toner to‘lgan", controls["PRN-13"]["reason"])
        self.assertEqual([item["severity"] for item in findings if item["checkId"] == "PRN-13"], ["Past"])
        # A full waste tank is a finding even when its capacity is unknown: the level alone says there is no space left.
        full_unknown, _inventory = clean(supplies=((4, 4, "Waste toner", 19, -2, 0),))
        self.assertEqual(run(full_unknown)[0]["PRN-13"]["outcome"], "finding")

    def test_low_supplies_or_warnings_are_observed_only(self):
        low, _inventory = clean(supplies=((3, 3, "Black toner", 19, 100, 5),))
        controls, findings = run(low)
        self.assertEqual(controls["PRN-13"]["outcome"], "observed")
        self.assertIn("Black toner kam (5%)", controls["PRN-13"]["reason"])
        self.assertNotIn("PRN-13", codes(findings))
        nearly_full, _inventory = clean(supplies=((4, 4, "Waste toner", 19, 100, 5),))  # 5% of the space is left
        controls, findings = run(nearly_full)
        self.assertEqual(controls["PRN-13"]["outcome"], "observed")
        self.assertIn("Waste toner to‘lishga yaqin", controls["PRN-13"]["reason"])
        self.assertNotIn("PRN-13", codes(findings))
        warning, _inventory = clean(alerts=((4, 8, 1101),))
        self.assertEqual(run(warning)[0]["PRN-13"]["outcome"], "observed")
        soft, _inventory = clean(error_state=b"\x80\x00")  # lowPaper
        self.assertEqual(run(soft)[0]["PRN-13"]["outcome"], "observed")

    def test_unknown_status_or_levels_never_pass(self):
        unknown, _inventory = clean(status=2)
        self.assertEqual(run(unknown)[0]["PRN-13"]["outcome"], "observed")
        unreadable, _inventory = clean(supplies=((3, 3, "Black toner", 19, 100, -2),))
        controls, _ = run(unreadable)
        self.assertEqual(controls["PRN-13"]["outcome"], "observed")
        self.assertIn("darajasi noma’lum", controls["PRN-13"]["reason"])
        self.assertEqual(run(without(unreadable, "SNMP-PRT-SUPPLIES"))[0]["PRN-13"]["outcome"], "observed")
        warm, _inventory = clean(device_status=1)
        self.assertEqual(run(warm)[0]["PRN-13"]["outcome"], "observed")

    def test_a_supply_of_unknown_capacity_is_never_judged_healthy(self):
        # Level 100 of a waste tank and level 1 of a toner mean nothing without a known positive capacity: other(-1), unknown(-2),
        # "some remaining"(-3) and zero all leave "full" and "low" unjudged, so the control is observed and names the reason.
        for kind, name, level in ((4, "Waste toner", 100), (4, "Waste toner", 1), (3, "Black toner", 1), (3, "Black toner", 60)):
            for capacity in (-1, -2, -3, 0):
                with self.subTest(kind=kind, level=level, capacity=capacity):
                    checks, _inventory = clean(supplies=((kind, 3 if kind == 3 else 4, name, 19, capacity, level),))
                    controls, findings = run(checks)
                    self.assertEqual(controls["PRN-13"]["outcome"], "observed")
                    self.assertIn("sig‘imi noma’lum", controls["PRN-13"]["reason"])
                    self.assertNotIn("sarf materiallari yetarli", controls["PRN-13"]["reason"])
                    self.assertEqual(controls["PRN-13"]["evidence"]["details"]["supplies"]["unknownCapacity"], 1)
                    self.assertNotIn("PRN-13", codes(findings))
        # One healthy row does not hide a row of unknown capacity.
        mixed, _inventory = clean(supplies=((3, 3, "Black toner", 19, 100, 60), (4, 4, "Waste toner", 19, -2, 100)))
        self.assertEqual(run(mixed)[0]["PRN-13"]["outcome"], "observed")
        # An exhausted supply is still reported when its capacity is unknown: level 0 needs no capacity.
        empty, _inventory = clean(supplies=((3, 3, "Black toner", 19, -2, 0),))
        self.assertEqual(run(empty)[0]["PRN-13"]["outcome"], "finding")
        # The same rows with a known positive capacity are judged and pass.
        known, _inventory = clean(supplies=((3, 3, "Black toner", 19, 100, 60), (4, 4, "Waste toner", 19, 100, 80)))
        controls, _ = run(known)
        self.assertEqual(controls["PRN-13"]["outcome"], "pass")
        self.assertEqual(controls["PRN-13"]["evidence"]["details"]["supplies"]["unknownCapacity"], 0)

    def test_an_incomplete_or_missing_table_is_never_a_pass(self):
        checks, _inventory = clean()
        cut = replace(checks, "SNMP-PRT-ALERTS", outcome="not_checked", status="not_checked", reason="Jadval kesilgan")
        cut = mutate_details(cut, "SNMP-PRT-ALERTS", truncated=True, complete=False)
        self.assertEqual(run(cut)[0]["PRN-13"]["outcome"], "observed")
        self.assertEqual(run(without(checks, "SNMP-PRT-ALERTS"))[0]["PRN-13"]["outcome"], "observed")
        denied = replace(checks, "SNMP-HR-PRINTER", outcome="permission_denied", status="permission_denied", evidence=None, reason="rad etildi")
        self.assertEqual(run(denied)[0]["PRN-13"]["outcome"], "permission_denied")

    def test_an_invalid_error_state_cell_is_unknown(self):
        checks, _inventory = clean()
        broken = deepcopy(checks)
        next(item for item in broken if item["id"] == "SNMP-HR-PRINTER")["evidence"]["details"]["rows"][0]["errorState"] = "zz"
        self.assertEqual(run(broken)[0]["PRN-13"]["outcome"], "observed")


class DamagedEvidenceTests(unittest.TestCase):
    def test_forged_duplicated_or_reshaped_snmp_evidence_is_not_used(self):
        checks, _inventory = clean()
        forged = deepcopy(checks)
        next(item for item in forged if item["id"] == "SNMP-ENTITY")["evidence"]["method"] = "web_response_analysis"
        self.assertEqual(run(forged)[0]["PRN-01"]["outcome"], "not_checked")
        duplicated = checks + [deepcopy(next(item for item in checks if item["id"] == "SNMP-ENTITY"))]
        self.assertEqual(run(duplicated)[0]["PRN-01"]["outcome"], "not_checked")
        reshaped = deepcopy(checks)
        next(item for item in reshaped if item["id"] == "SNMP-PRT-SUPPLIES")["evidence"]["details"]["rows"] = "not a list"
        controls, _ = run(reshaped)
        self.assertEqual(controls["PRN-13"]["outcome"], "observed")
        contradicting = mutate_details(checks, "SNMP-HR-STORAGE", complete=False)
        self.assertEqual(run(contradicting)[0]["PRN-12"]["outcome"], "not_checked")

    def test_every_control_has_a_valid_outcome_and_no_result_leaks_a_secret(self):
        checks, _inventory = clean()
        controls, findings = run(checks + stored.network(refused=CLOSED) + [stored.web_discovery((443, "https", 200, False))] + stored.web_port("https", 443) + [stored.certificate(443)])
        valid = {"observed", "pass", "finding", "tentative", "not_checked", "permission_denied", "unreachable", "not_applicable", "error"}
        self.assertTrue(all(item["outcome"] in valid and item["status"] == item["outcome"] for item in controls.values()))
        self.assertTrue(all(len(item["evidence"]["details"]["sources"]) >= 1 and item["evidence"]["method"] == "device_control_analysis" for item in controls.values() if item["evidence"]))
        text = json.dumps([list(controls.values()), findings])
        for secret in ("local-test-auth-key", "local-test-priv-key", "arkon-test"):
            self.assertNotIn(secret, text)

    def test_the_steps_are_independent(self):
        checks, _inventory = clean()
        broken = deepcopy(checks)
        next(item for item in broken if item["id"] == "SNMP-SYSTEM")["evidence"]["details"] = None
        controls, _ = run(broken)
        self.assertEqual(controls["PRN-07"]["outcome"], "not_checked")
        self.assertEqual(controls["PRN-01"]["outcome"], "observed")


if __name__ == "__main__":
    unittest.main()
