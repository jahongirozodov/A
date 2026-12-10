"""WIN-02, WIN-03, WIN-04, WIN-06, WIN-09, WIN-11, WIN-12, WIN-13, WIN-15 and WIN-17 judged from stored Windows evidence."""
from __future__ import annotations

from copy import deepcopy
from datetime import date, timedelta
import json
import unittest

from backend.arkon.windows_controls import CATALOGUE_FRESH_DAYS, DERIVED_METHOD, SENSE_NOT_ONBOARDED, windows_checks
from backend.arkon.windows_knowledge import WindowsRecords
from backend.tests import windows_fixtures as fx

TODAY = date(2026, 12, 9)
LIFECYCLE = {"kind": "windows-lifecycle", "windowsBuild": "10.0.19045", "product": "Windows 10 22H2", "endOfSupport": "2025-10-14", "source": "Fixture lifecycle 1"}
UPDATES = {"kind": "windows-updates", "windowsBuild": "10.0.19045", "catalogueDate": "2026-12-01", "source": "Fixture catalogue 1",
           "updates": [{"kb": "KB5031356", "releasedOn": "2026-10-10", "minimumRevision": 3570},
                       {"kb": "KB5032189", "releasedOn": "2026-11-14", "minimumRevision": 3693}]}
EDR = {"kind": "security-product", "role": "edr", "product": "Fixture EDR", "vendor": "Fixture", "serviceNames": ["FixtureEdrAgent"],
       "securityCenterNames": ["Fixture EDR Sensor"], "source": "Fixture products 1"}
ANTIVIRUS = {"kind": "security-product", "role": "antivirus", "product": "Fixture Shield", "vendor": "Fixture", "serviceNames": ["FixtureShield"],
             "securityCenterNames": [], "source": "Fixture products 1"}


class Pinned:
    """The lookups of a pinned package, built from the real record compilers."""

    def __init__(self, *records):
        self.records = WindowsRecords()
        for record in records:
            self.records.add(deepcopy(record))
        self.provenance = {"knowledgeSequence": 7, "knowledgeSha256": "a" * 64, "dataSchemaVersion": "1.5"}

    def windows_lifecycle_for(self, build, caption):
        row = self.records.lifecycle_for(build, caption)
        return None if row is None else {**row, **self.provenance}

    def windows_updates_for(self, build):
        row = self.records.updates_for(build)
        return None if row is None else {**row, **self.provenance}

    def security_products(self):
        return (self.records if self.records else None), dict(self.provenance)


def run(base=None, extended=(), knowledge=None, today=TODAY):
    checks = fx.device_checks(base, extended)
    results, findings = windows_checks(fx.IP, checks, knowledge, today)
    return checks, fx.by_id(results), findings


class ApplicabilityTests(unittest.TestCase):
    def test_a_device_without_windows_evidence_has_no_windows_control(self):
        self.assertEqual(windows_checks(fx.IP, [], None, TODAY), ([], []))
        self.assertEqual(windows_checks(fx.IP, [{"id": "TCP-22", "outcome": "observed"}], None, TODAY), ([], []))

    def test_every_control_is_reported_and_none_passes_without_evidence(self):
        _checks, derived, findings = run(base=[fx.observed("computer", [fx.COMPUTER_ROW])])
        self.assertEqual(set(derived), {"WIN-02", "WIN-03", "WIN-04", "WIN-06", "WIN-09", "WIN-11", "WIN-12", "WIN-13", "WIN-15", "WIN-17"})
        for identifier, item in derived.items():
            self.assertEqual(item["outcome"], "not_checked", identifier)
            self.assertTrue(item["reason"], identifier)
        self.assertEqual(findings, [])

    def test_derived_checks_name_their_sources_by_hash_and_hold_no_secret(self):
        checks, derived, _findings = run(extended=[fx.rdp()], knowledge=Pinned(LIFECYCLE))
        rdp_hash = fx.by_id(checks)["WIN-RDP"]["evidence"]["sha256"]
        item = derived["WIN-17"]
        self.assertEqual(item["evidence"]["method"], DERIVED_METHOD)
        self.assertEqual(item["evidence"]["details"]["sources"], [{"checkId": "WIN-RDP", "sha256": rdp_hash}])
        self.assertEqual(item["evidence"]["details"]["control"], "WIN-17")
        text = json.dumps(derived).lower()
        for word in ("password", "secret", "token", "recovery"):
            self.assertNotIn(word, text.replace("passwordpolicy", ""))


class OsSupportTests(unittest.TestCase):
    def test_support_end_in_the_past_is_a_finding_from_the_signed_record(self):
        _checks, derived, findings = run(knowledge=Pinned(LIFECYCLE))
        item = derived["WIN-02"]
        self.assertEqual(item["outcome"], "finding")
        self.assertEqual(item["evidence"]["details"]["endOfSupport"], "2025-10-14")
        self.assertEqual(item["evidence"]["details"]["knowledgeSequence"], 7)
        self.assertEqual([f["checkId"] for f in findings if f["checkId"] == "WIN-02"], ["WIN-02"])

    def test_support_that_has_not_ended_passes_with_days_left(self):
        _checks, derived, findings = run(knowledge=Pinned({**LIFECYCLE, "endOfSupport": "2027-01-12"}))
        self.assertEqual(derived["WIN-02"]["outcome"], "pass")
        self.assertEqual(derived["WIN-02"]["evidence"]["details"]["daysLeft"], 34)
        self.assertEqual([f for f in findings if f["checkId"] == "WIN-02"], [])

    def test_the_last_day_of_support_is_still_supported(self):
        _checks, derived, _ = run(knowledge=Pinned({**LIFECYCLE, "endOfSupport": TODAY.isoformat()}))
        self.assertEqual(derived["WIN-02"]["outcome"], "pass")

    def test_no_package_or_no_record_is_unknown_never_supported(self):
        for knowledge in (None, Pinned(), Pinned({**LIFECYCLE, "windowsBuild": "10.0.22631"}), Pinned(EDR)):
            with self.subTest(knowledge=knowledge):
                _checks, derived, findings = run(knowledge=knowledge)
                self.assertEqual(derived["WIN-02"]["outcome"], "not_checked")
                self.assertEqual([f for f in findings if f["checkId"] == "WIN-02"], [])

    def test_caption_decides_between_editions_of_one_build(self):
        knowledge = Pinned({**LIFECYCLE, "captionContains": "Enterprise", "endOfSupport": "2027-01-12"}, {**LIFECYCLE, "captionContains": "Pro", "endOfSupport": "2025-10-14"})
        self.assertEqual(run(knowledge=knowledge)[1]["WIN-02"]["outcome"], "finding")
        enterprise = fx.base_records(os_row={**fx.OS_ROW, "Caption": "Microsoft Windows 10 Enterprise"})
        self.assertEqual(run(base=enterprise, knowledge=knowledge)[1]["WIN-02"]["outcome"], "pass")
        home = fx.base_records(os_row={**fx.OS_ROW, "Caption": "Microsoft Windows 10 Home"})
        self.assertEqual(run(base=home, knowledge=knowledge)[1]["WIN-02"]["outcome"], "not_checked")

    def test_a_failing_package_lookup_is_an_error_not_a_verdict(self):
        class Broken:
            def windows_lifecycle_for(self, build, caption):
                raise RuntimeError("damaged")

        self.assertEqual(run(knowledge=Broken())[1]["WIN-02"]["outcome"], "error")

    def test_malformed_or_missing_os_identity_gives_no_verdict(self):
        for row in ({**fx.OS_ROW, "Version": "10.0"}, {**fx.OS_ROW, "Version": "10.0.19045.1"}, {**fx.OS_ROW, "Version": "x.y.z"}):
            with self.subTest(row=row):
                _checks, derived, _ = run(base=fx.base_records(os_row=row), knowledge=Pinned(LIFECYCLE))
                self.assertEqual(derived["WIN-02"]["outcome"], "not_checked")
        _checks, derived, _ = run(base=[fx.failed("os", "permission_denied")], knowledge=Pinned(LIFECYCLE))
        self.assertEqual(derived["WIN-02"]["outcome"], "permission_denied")
        duplicate = fx.base_records() + [fx.observed("os", [fx.OS_ROW])]
        _checks, derived, _ = run(base=duplicate, knowledge=Pinned(LIFECYCLE))
        self.assertEqual(derived["WIN-02"]["outcome"], "not_checked")


class MissingUpdateTests(unittest.TestCase):
    def installed(self, *numbers):
        return [{"HotFixID": number, "InstalledOn": "1/1/2026", "Description": "Security Update"} for number in numbers]

    def test_a_revision_below_the_catalogue_is_a_finding_naming_the_updates(self):
        base = fx.base_records(updates=self.installed("KB5031356"), build={**fx.BUILD_ROW, "UBR": 3600})
        _checks, derived, findings = run(base=base, knowledge=Pinned(UPDATES))
        item = derived["WIN-03"]
        self.assertEqual(item["outcome"], "finding")
        self.assertEqual([row["kb"] for row in item["evidence"]["details"]["missing"]], ["KB5032189"])
        self.assertIn("KB5032189", item["reason"])
        self.assertEqual([f["checkId"] for f in findings if f["checkId"] == "WIN-03"], ["WIN-03"])

    def test_a_current_revision_covers_updates_replaced_by_a_cumulative_one(self):
        base = fx.base_records(updates=self.installed("KB1111111"), build={**fx.BUILD_ROW, "UBR": 3803})
        _checks, derived, _ = run(base=base, knowledge=Pinned(UPDATES))
        self.assertEqual(derived["WIN-03"]["outcome"], "pass")
        self.assertEqual(derived["WIN-03"]["evidence"]["details"]["satisfied"], 2)

    def test_listed_kb_numbers_pass_without_a_revision(self):
        base = fx.base_records(updates=self.installed("kb5031356", "KB5032189"), build=None)
        _checks, derived, _ = run(base=base, knowledge=Pinned(UPDATES))
        self.assertEqual(derived["WIN-03"]["outcome"], "pass")

    def test_an_update_neither_listed_nor_settled_by_revision_is_not_declared_missing(self):
        catalogue = {**UPDATES, "updates": [{"kb": "KB5099999", "releasedOn": "2026-11-20", "minimumRevision": None}]}
        _checks, derived, findings = run(base=fx.base_records(updates=self.installed("KB5031356")), knowledge=Pinned(catalogue))
        self.assertEqual(derived["WIN-03"]["outcome"], "observed")
        self.assertEqual([row["kb"] for row in derived["WIN-03"]["evidence"]["details"]["unconfirmed"]], ["KB5099999"])
        self.assertEqual([f for f in findings if f["checkId"] == "WIN-03"], [])

    def test_a_cut_or_invalid_update_list_is_never_a_pass(self):
        catalogue = {**UPDATES, "updates": [{"kb": "KB5099999", "releasedOn": "2026-11-20", "minimumRevision": None}]}
        for base in (fx.base_records(updates=self.installed("KB5099999", "not-a-kb")),
                     [*fx.base_records(updates=[]) [:2], fx.observed("updates", self.installed("KB5099999"), truncated=True), fx.observed("osBuild", [fx.BUILD_ROW])]):
            with self.subTest(base=base):
                _checks, derived, _ = run(base=base, knowledge=Pinned(catalogue))
                self.assertEqual(derived["WIN-03"]["outcome"], "observed")

    def test_a_catalogue_older_than_the_fresh_window_does_not_pass(self):
        _checks, derived, _ = run(knowledge=Pinned(UPDATES), today=date(2026, 12, 1) + timedelta(days=CATALOGUE_FRESH_DAYS))
        self.assertEqual(derived["WIN-03"]["outcome"], "pass")
        _checks, derived, _ = run(knowledge=Pinned(UPDATES), today=date(2027, 1, 20))
        self.assertEqual(derived["WIN-03"]["outcome"], "observed")
        self.assertIn("45", derived["WIN-03"]["reason"])
        _checks, derived, _ = run(knowledge=Pinned(UPDATES), today=date(2026, 11, 1))
        self.assertEqual(derived["WIN-03"]["outcome"], "observed")

    def test_no_catalogue_for_the_build_is_unknown(self):
        for knowledge in (None, Pinned(), Pinned({**UPDATES, "windowsBuild": "10.0.22631"})):
            with self.subTest(knowledge=knowledge):
                self.assertEqual(run(knowledge=knowledge)[1]["WIN-03"]["outcome"], "not_checked")

    def test_a_revision_of_another_build_line_is_not_used(self):
        base = fx.base_records(updates=[], build={**fx.BUILD_ROW, "CurrentBuildNumber": "22631", "UBR": 9999})
        _checks, derived, findings = run(base=base, knowledge=Pinned(UPDATES))
        self.assertIn(derived["WIN-03"]["outcome"], {"observed", "not_checked"})
        self.assertEqual([f for f in findings if f["checkId"] == "WIN-03"], [])

    def test_with_no_update_evidence_at_all_nothing_is_concluded(self):
        base = fx.base_records(build=None)
        base = [row for row in base if row["key"] != "updates"]
        _checks, derived, findings = run(base=base, knowledge=Pinned(UPDATES))
        self.assertEqual(derived["WIN-03"]["outcome"], "not_checked")
        self.assertEqual([f for f in findings if f["checkId"] == "WIN-03"], [])


class SoftwareInventoryTests(unittest.TestCase):
    def test_a_complete_list_is_observed_and_never_judged_without_policy(self):
        extended = [fx.software(fx.software_row("Mozilla Firefox", "118.0.1"), fx.software_row("Old Tool", "1.0", hive="32"))]
        _checks, derived, findings = run(extended=extended)
        item = derived["WIN-04"]
        self.assertEqual(item["outcome"], "observed")
        self.assertEqual(item["evidence"]["details"]["programCount"], 2)
        self.assertEqual(item["evidence"]["details"]["hives"], {"64": 1, "32": 1})
        self.assertFalse(item["evidence"]["details"]["automaticRemoval"])
        self.assertEqual(findings, [])

    def test_a_cut_list_or_invalid_rows_give_no_inventory_verdict(self):
        cases = [fx.software(fx.software_row("A"), truncated=True), fx.software(fx.software_row("A"), errors=3),
                 fx.observed("software", [fx.software_row("A"), {"Hive": "64", "Key": "x", "DisplayName": ""}], readErrors=0, hivesRead=2),
                 fx.software(fx.software_row("A", key="K1"), fx.software_row("A", key="k1"))]
        for record in cases:
            with self.subTest(record=record):
                self.assertEqual(run(extended=[record])[1]["WIN-04"]["outcome"], "not_checked")

    def test_an_empty_or_main_key_less_answer_is_not_an_inventory(self):
        old_only = fx.software(fx.software_row("Old Tool", "1.0", hive="32"))
        cases = {"no row, no hive read": fx.observed("software", [], truncated=False, readErrors=0, hivesRead=0),
                 "no row, hives read": fx.observed("software", [], truncated=False, readErrors=0, hivesRead=2),
                 "rows but no hive count": fx.observed("software", [fx.software_row("A")], truncated=False, readErrors=0),
                 "rows but zero hives read": fx.observed("software", [fx.software_row("A")], truncated=False, readErrors=0, hivesRead=0),
                 "main key gave nothing": old_only}
        for name, record in cases.items():
            with self.subTest(name):
                _checks, derived, findings = run(extended=[record])
                self.assertEqual(derived["WIN-04"]["outcome"], "not_checked")
                self.assertIn("tashkilot ro‘yxatlari bilan solishtirilmadi", derived["WIN-04"]["reason"])
                self.assertEqual(findings, [])

    def test_denied_missing_and_duplicated_answers_keep_their_meaning(self):
        self.assertEqual(run(extended=[fx.failed("software", "permission_denied")])[1]["WIN-04"]["outcome"], "permission_denied")
        self.assertEqual(run(extended=[fx.failed("software", "error")])[1]["WIN-04"]["outcome"], "error")
        self.assertEqual(run(extended=[fx.failed("software", "not_present")])[1]["WIN-04"]["outcome"], "not_checked")
        twice = [fx.software(fx.software_row("A")), fx.software(fx.software_row("B"))]
        self.assertEqual(run(extended=twice)[1]["WIN-04"]["outcome"], "not_checked")
        self.assertEqual(run()[1]["WIN-04"]["outcome"], "not_checked")


def services(*rows):
    """Win32_Service rows from (name, state) or (name, state, start mode) tuples; the start mode defaults to Auto."""
    return [{"Name": row[0], "DisplayName": row[0], "StartMode": row[2] if len(row) > 2 else "Auto", "State": row[1]} for row in rows]


def center(name, state):
    return {"displayName": name, "productState": state, "timestamp": None}


ON, OFF, SNOOZED = 0x061100, 0x060000, 0x062000
DEFENDER_ON = [{"AntivirusEnabled": True, "AMServiceEnabled": True, "RealTimeProtectionEnabled": True, "AntivirusSignatureLastUpdated": None}]
DEFENDER_OFF = [{**DEFENDER_ON[0], "AntivirusEnabled": False}]


class SecurityProductTests(unittest.TestCase):
    def test_a_running_edr_service_from_the_signed_list_passes_only_with_that_evidence(self):
        base = fx.base_records(services=services(("FixtureEdrAgent", "Running")))
        _c, derived, _ = run(base=base, knowledge=Pinned(EDR))
        self.assertEqual(derived["WIN-09"]["outcome"], "pass")
        self.assertEqual(derived["WIN-09"]["evidence"]["details"]["detected"][0]["product"], "Fixture EDR")
        _c, derived, _ = run(base=base, knowledge=None)
        self.assertEqual(derived["WIN-09"]["outcome"], "observed")

    def test_a_stopped_edr_agent_is_a_finding(self):
        base = fx.base_records(services=services(("FixtureEdrAgent", "Stopped")))
        _c, derived, findings = run(base=base, knowledge=Pinned(EDR))
        self.assertEqual(derived["WIN-09"]["outcome"], "finding")
        self.assertEqual([f["checkId"] for f in findings if f["checkId"] == "WIN-09"], ["WIN-09"])

    def test_the_defender_for_endpoint_service_is_recognised_without_a_signed_list(self):
        for state, outcome in (("Running", "pass"), ("Stopped", "finding")):
            with self.subTest(state=state):
                base = fx.base_records(services=services(("Sense", state)))
                item = run(base=base, knowledge=None)[1]["WIN-09"]
                self.assertEqual(item["outcome"], outcome)
                self.assertEqual(item["evidence"]["details"]["detected"][0]["product"], "Microsoft Defender for Endpoint")

    def test_a_sense_service_that_was_never_onboarded_is_not_a_failed_edr(self):
        # Windows ships Sense in manual (trigger start) mode and leaves it stopped until Defender for Endpoint onboarding.
        for start_mode in ("Manual", "manual", " Disabled ", "Disabled"):
            with self.subTest(start_mode=start_mode):
                base = fx.base_records(services=services(("Sense", "Stopped", start_mode), ("Spooler", "Running")))
                _c, derived, findings = run(base=base, knowledge=None)
                item = derived["WIN-09"]
                self.assertEqual(item["outcome"], "observed")
                self.assertEqual([f for f in findings if f["checkId"] == "WIN-09"], [])
                self.assertEqual(item["evidence"]["details"]["detected"], [])
                self.assertIn("ulanmagan bo‘lishi mumkin", item["reason"])
                self.assertIn("isboti emas", item["reason"])
                self.assertIn(SENSE_NOT_ONBOARDED, item["evidence"]["details"]["notes"])

    def test_a_stopped_sense_service_with_the_automatic_start_mode_is_a_finding(self):
        for start_mode in ("Auto", "auto"):
            with self.subTest(start_mode=start_mode):
                base = fx.base_records(services=services(("Sense", "Stopped", start_mode)))
                _c, derived, findings = run(base=base, knowledge=None)
                self.assertEqual(derived["WIN-09"]["outcome"], "finding")
                self.assertEqual([f["checkId"] for f in findings if f["checkId"] == "WIN-09"], ["WIN-09"])

    def test_a_stopped_sense_service_with_an_unreadable_start_mode_is_unknown(self):
        for start_mode in (None, "", 3, "Boot", "System", "Unknown"):
            with self.subTest(start_mode=start_mode):
                base = fx.base_records(services=services(("Sense", "Stopped", start_mode)))
                _c, derived, findings = run(base=base, knowledge=None)
                self.assertEqual(derived["WIN-09"]["outcome"], "observed")
                self.assertEqual([f for f in findings if f["checkId"] == "WIN-09"], [])
                self.assertEqual(derived["WIN-09"]["evidence"]["details"]["detected"][0]["state"], None)

    def test_a_running_sense_service_passes_whatever_its_start_mode(self):
        for start_mode in ("Manual", "Auto", "Disabled", None):
            with self.subTest(start_mode=start_mode):
                base = fx.base_records(services=services(("Sense", "Running", start_mode)))
                item = run(base=base, knowledge=None)[1]["WIN-09"]
                self.assertEqual(item["outcome"], "pass")
                self.assertEqual(item["evidence"]["details"]["detected"][0]["state"], "on")

    def test_a_manual_stopped_sense_service_does_not_hide_another_edr_that_is_stopped_or_running(self):
        manual = ("Sense", "Stopped", "Manual")
        stopped = fx.base_records(services=services(manual, ("FixtureEdrAgent", "Stopped")))
        self.assertEqual(run(base=stopped, knowledge=Pinned(EDR))[1]["WIN-09"]["outcome"], "finding")
        running = fx.base_records(services=services(manual, ("FixtureEdrAgent", "Running")))
        item = run(base=running, knowledge=Pinned(EDR))[1]["WIN-09"]
        self.assertEqual(item["outcome"], "pass")
        self.assertEqual([entry["product"] for entry in item["evidence"]["details"]["detected"]], ["Fixture EDR"])

    def test_security_center_names_from_the_signed_list_count_as_the_product(self):
        extended = [fx.observed("antivirus", [center("Fixture EDR Sensor", ON)])]
        base = fx.base_records(services=services(("Spooler", "Running")))
        self.assertEqual(run(base=base, extended=extended, knowledge=Pinned(EDR))[1]["WIN-09"]["outcome"], "pass")
        extended = [fx.observed("antivirus", [center("Fixture EDR Sensor", OFF)])]
        self.assertEqual(run(base=base, extended=extended, knowledge=Pinned(EDR))[1]["WIN-09"]["outcome"], "finding")

    def test_sources_that_disagree_do_not_pass(self):
        base = fx.base_records(services=services(("FixtureEdrAgent", "Running")))
        extended = [fx.observed("antivirus", [center("Fixture EDR Sensor", OFF)])]
        _c, derived, findings = run(base=base, extended=extended, knowledge=Pinned(EDR))
        self.assertEqual(derived["WIN-09"]["outcome"], "observed")
        self.assertEqual([f for f in findings if f["checkId"] == "WIN-09"], [])

    def test_no_known_edr_is_an_observation_never_a_finding_or_a_pass(self):
        base = fx.base_records(services=services(("Spooler", "Running")))
        for knowledge in (None, Pinned(EDR)):
            _c, derived, findings = run(base=base, knowledge=knowledge)
            self.assertEqual(derived["WIN-09"]["outcome"], "observed")
            self.assertIn("isboti emas", derived["WIN-09"]["reason"])
            self.assertEqual([f for f in findings if f["checkId"] == "WIN-09"], [])
        self.assertIn("imzolangan mahsulot ro‘yxati", run(base=base, knowledge=None)[1]["WIN-09"]["reason"].lower())

    def test_a_package_without_product_records_is_not_a_signed_product_list(self):
        # A package that carries only risky-service records (or lifecycle ones) names no security product: the product list is reported as absent.
        base = fx.base_records(services=services(("Spooler", "Running")))
        service_only = Pinned({"kind": "windows-service", "serviceName": "RemoteRegistry", "classification": "dangerous", "severity": "O‘rta", "rationale": "Sinov.", "source": "Fixture services 1"})
        for knowledge, expected in ((service_only, False), (Pinned(EDR), True)):
            _c, derived, _f = run(base=base, knowledge=knowledge)
            self.assertIs(derived["WIN-09"]["evidence"]["details"]["signedProductList"], expected)
        self.assertIn("imzolangan mahsulot ro‘yxati", run(base=base, knowledge=service_only)[1]["WIN-09"]["reason"].lower())

    def test_without_any_readable_source_nothing_is_concluded(self):
        _c, derived, _ = run(base=[fx.observed("os", [fx.OS_ROW])], knowledge=Pinned(EDR))
        self.assertEqual(derived["WIN-09"]["outcome"], "not_checked")
        base = [fx.observed("os", [fx.OS_ROW]), fx.failed("services", "permission_denied")]
        self.assertEqual(run(base=base, knowledge=Pinned(EDR))[1]["WIN-09"]["outcome"], "permission_denied")

    def test_a_truncated_service_list_shows_a_running_agent_but_never_passes_the_edr_control(self):
        base = [*fx.base_records()[:4], fx.observed("services", services(("FixtureEdrAgent", "Running")), truncated=True)]
        item = run(base=base, knowledge=Pinned(EDR))[1]["WIN-09"]
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("ishlayotgani ko‘rindi", item["reason"])
        self.assertIn("O‘tdi deb belgilanmadi", item["reason"])
        self.assertEqual(item["evidence"]["details"]["detected"][0]["state"], "on")
        complete = [*fx.base_records()[:4], fx.observed("services", services(("FixtureEdrAgent", "Running")))]
        self.assertEqual(run(base=complete, knowledge=Pinned(EDR))[1]["WIN-09"]["outcome"], "pass")
        # A stopped agent is positive evidence even when the list is cut.
        stopped = [*fx.base_records()[:4], fx.observed("services", services(("FixtureEdrAgent", "Stopped")), truncated=True)]
        self.assertEqual(run(base=stopped, knowledge=Pinned(EDR))[1]["WIN-09"]["outcome"], "finding")

    def test_an_edr_name_collision_in_the_signed_list_is_rejected(self):
        with self.assertRaises(ValueError):
            Pinned(EDR, {**EDR, "product": "Other EDR"})

    def test_antivirus_is_present_when_security_center_or_defender_says_it_is_on(self):
        extended = [fx.observed("antivirus", [center("Windows Defender", OFF), center("Fixture Shield", ON)])]
        _c, derived, _ = run(extended=extended, knowledge=Pinned(ANTIVIRUS))
        self.assertEqual(derived["WIN-06"]["outcome"], "pass")
        base = fx.base_records(defender=DEFENDER_ON, services=services(("Spooler", "Running")))
        item = run(base=base)[1]["WIN-06"]
        self.assertEqual((item["outcome"], item["evidence"]["details"]["detected"][0]["product"]), ("pass", "Microsoft Defender Antivirus"))

    def test_an_antivirus_that_is_not_running_is_a_finding_and_none_found_is_only_observed(self):
        base = fx.base_records(defender=DEFENDER_OFF, services=services(("Spooler", "Running")))
        _c, derived, findings = run(base=base)
        self.assertEqual(derived["WIN-06"]["outcome"], "finding")
        self.assertEqual([f["checkId"] for f in findings if f["checkId"] == "WIN-06"], ["WIN-06"])
        base = fx.base_records(services=services(("Spooler", "Running")))
        _c, derived, findings = run(base=base, extended=[fx.observed("antivirus", [])])
        self.assertEqual(derived["WIN-06"]["outcome"], "observed")
        self.assertEqual([f for f in findings if f["checkId"] == "WIN-06"], [])

    def test_a_service_in_a_transitional_state_is_unknown_not_stopped(self):
        for state in ("Start Pending", "Stop Pending", "Paused", "Unknown", "Continue Pending", "", None):
            with self.subTest(state=state):
                base = fx.base_records(services=services(("FixtureEdrAgent", state)))
                _c, derived, findings = run(base=base, knowledge=Pinned(EDR))
                self.assertEqual(derived["WIN-09"]["outcome"], "observed")
                self.assertIn("holati noaniq", derived["WIN-09"]["reason"])
                self.assertEqual([f for f in findings if f["checkId"] == "WIN-09"], [])
        base = fx.base_records(services=services(("Sense", "Start Pending")))
        self.assertEqual(run(base=base)[1]["WIN-09"]["outcome"], "observed")

    def test_a_state_value_that_cannot_be_decoded_is_unknown(self):
        extended = [fx.observed("antivirus", [center("Fixture Shield", 0x065000)])]
        _c, derived, _ = run(extended=extended, knowledge=Pinned(ANTIVIRUS))
        self.assertEqual(derived["WIN-06"]["outcome"], "observed")
        _c, derived, findings = run(extended=[fx.observed("antivirus", [{"displayName": "X", "productState": "on"}])])
        self.assertEqual(derived["WIN-06"]["outcome"], "observed")
        self.assertIn("to‘liq emas", derived["WIN-06"]["reason"])
        self.assertEqual([f for f in findings if f["checkId"] == "WIN-06"], [])


class LocalAdministratorTests(unittest.TestCase):
    def test_members_are_listed_and_not_approved_without_a_policy(self):
        rows = [fx.member("Administrator", "S-1-5-21-1-2-3-500"), fx.member("alice", "S-1-5-21-1-2-3-1001")]
        _c, derived, findings = run(extended=[fx.admins(*rows)])
        item = derived["WIN-11"]
        self.assertEqual(item["outcome"], "observed")
        self.assertEqual(item["evidence"]["details"]["memberCount"], 2)
        self.assertEqual([row["name"] for row in item["evidence"]["details"]["members"]], ["Administrator", "alice"])
        self.assertFalse(item["evidence"]["details"]["policyApplied"])
        self.assertEqual(findings, [])

    def test_broad_or_guest_members_are_a_finding_without_any_policy(self):
        for sid, label in (("S-1-1-0", "Everyone"), ("S-1-5-11", "Authenticated Users"), ("S-1-5-21-1-2-3-513", "Domain Users"), ("S-1-5-21-1-2-3-501", "Guest")):
            with self.subTest(sid=sid):
                rows = [fx.member("Administrator", "S-1-5-21-1-2-3-500"), fx.member(label, sid, domain="")]
                _c, derived, findings = run(extended=[fx.admins(*rows)])
                self.assertEqual(derived["WIN-11"]["outcome"], "finding")
                self.assertIn(label, derived["WIN-11"]["reason"])
                self.assertEqual([f["checkId"] for f in findings if f["checkId"] == "WIN-11"], ["WIN-11"])

    def test_a_cut_or_ambiguous_group_gives_no_verdict(self):
        row = fx.member("alice", "S-1-5-21-1-2-3-1001")
        for record in (fx.admins(row, truncated=True), fx.admins(row, groups=0), fx.admins(row, groups=2),
                       fx.observed("localAdmins", [row, {"Name": "", "Domain": "", "SID": "bad", "Class": "x"}], groups=1)):
            with self.subTest(record=record):
                self.assertEqual(run(extended=[record])[1]["WIN-11"]["outcome"], "not_checked")
        self.assertEqual(run(extended=[fx.failed("localAdmins", "permission_denied")])[1]["WIN-11"]["outcome"], "permission_denied")
        self.assertEqual(run(extended=[fx.admins(row), fx.admins(row)])[1]["WIN-11"]["outcome"], "not_checked")

    def test_a_group_that_answered_with_no_member_is_an_unread_group(self):
        _c, derived, findings = run(extended=[fx.admins(groups=1)])
        self.assertEqual(derived["WIN-11"]["outcome"], "not_checked")
        self.assertIn("bo‘sh", derived["WIN-11"]["reason"])
        self.assertEqual(derived["WIN-11"]["evidence"]["details"]["memberCount"], 0)
        self.assertEqual(findings, [])

    def test_unhashable_or_mistyped_member_fields_are_invalid_rows_not_exceptions(self):
        good = fx.member("alice", "S-1-5-21-1-2-3-1001")
        for bad in ({**good, "Class": ["Win32_UserAccount"]}, {**good, "Class": {"x": 1}}, {**good, "Disabled": 1}, {**good, "Disabled": "no"}):
            with self.subTest(row=bad):
                self.assertEqual(run(extended=[fx.observed("localAdmins", [bad], groups=1)])[1]["WIN-11"]["outcome"], "not_checked")


class InactiveAccountTests(unittest.TestCase):
    def test_account_counts_and_last_logon_are_facts(self):
        extended = [fx.observed("loginProfiles", [fx.profile("PC1\\alice", 120), fx.profile("OTHER\\bob", 400)])]
        _c, derived, findings = run(extended=extended)
        details = derived["WIN-12"]["evidence"]["details"]
        self.assertEqual(derived["WIN-12"]["outcome"], "observed")
        self.assertEqual((details["accountCount"], details["enabledCount"], details["disabledCount"]), (3, 2, 1))
        days = {row["name"]: row["daysSinceLogon"] for row in details["accounts"]}
        self.assertEqual(days["alice"], 120)
        self.assertIsNone(days["Administrator"])
        self.assertIsNone(days["Guest"])
        self.assertTrue(details["lastLogonRead"])
        self.assertEqual(findings, [])

    def test_without_logon_evidence_the_last_logon_stays_unknown(self):
        details = run()[1]["WIN-12"]["evidence"]["details"]
        self.assertFalse(details["lastLogonRead"])
        self.assertTrue(all(row["daysSinceLogon"] is None for row in details["accounts"]))

    def test_a_cut_duplicated_or_untyped_account_list_gives_no_verdict(self):
        duplicate = fx.ACCOUNT_ROWS + [{**fx.ACCOUNT_ROWS[0], "Name": "ADMINISTRATOR"}]
        for accounts in (duplicate, [{"Name": "alice", "Disabled": "no", "SID": "S-1-5-21-1-2-3-1001"}], []):
            with self.subTest(accounts=accounts):
                self.assertEqual(run(base=fx.base_records(accounts=accounts))[1]["WIN-12"]["outcome"], "not_checked")

    def test_future_or_unreadable_logon_times_are_unknown(self):
        extended = [fx.observed("loginProfiles", [{"Name": "PC1\\alice", "LastLogon": "/Date(32503680000000)/", "NumberOfLogons": 1},
                                                  {"Name": "PC1\\Administrator", "LastLogon": "yesterday", "NumberOfLogons": 1}])]
        details = run(extended=extended)[1]["WIN-12"]["evidence"]["details"]
        self.assertEqual(details["lastLogonKnownFor"], 0)


class PasswordPolicyTests(unittest.TestCase):
    def test_live_collection_never_claims_the_local_password_policy(self):
        _c, derived, findings = run(extended=[fx.rdp()])
        self.assertEqual(derived["WIN-13"]["outcome"], "not_checked")
        self.assertIn("secedit", derived["WIN-13"]["reason"])
        self.assertEqual([f for f in findings if f["checkId"] == "WIN-13"], [])


class ShareExposureTests(unittest.TestCase):
    SHARES = [{"Name": "Data", "Type": 0, "Description": ""}, {"Name": "C$", "Type": 2147483648, "Description": ""}, {"Name": "IPC$", "Type": 2147483651, "Description": ""}]

    def run_shares(self, *rows, listed=True, **options):
        base = fx.base_records(shares=self.SHARES if listed else None)
        return run(base=base, extended=[fx.share_acl(*rows, **options)])

    def clean(self):
        return [fx.share("Data", fx.ace(fx.EVERYONE, fx.READ), fx.ace(fx.ADMINS, fx.FULL)), fx.share("C$", fx.ace(fx.ADMINS, fx.FULL))]

    def test_everyone_or_authenticated_users_with_change_or_full_is_a_finding(self):
        for sid, mask, label in ((fx.EVERYONE, fx.FULL, "Everyone"), (fx.EVERYONE, fx.CHANGE, "Everyone"), (fx.AUTHENTICATED, fx.CHANGE, "Authenticated Users"),
                                 (fx.AUTHENTICATED, 0x10000000, "Authenticated Users"), (fx.EVERYONE, 0x2, "Everyone")):
            with self.subTest(sid=sid, mask=hex(mask)):
                rows = [fx.share("Data", fx.ace(sid, mask)), fx.share("C$", fx.ace(fx.ADMINS, fx.FULL))]
                _c, derived, findings = self.run_shares(*rows)
                self.assertEqual(derived["WIN-15"]["outcome"], "finding")
                self.assertEqual(derived["WIN-15"]["evidence"]["details"]["excessive"][0]["trustee"], label)
                self.assertEqual([f["checkId"] for f in findings if f["checkId"] == "WIN-15"], ["WIN-15"])

    def test_a_dacl_the_answer_did_not_carry_is_never_judged(self):
        # An absent DACL (full access for everyone) and an empty one (no access) look the same in a CIM answer that carries no list.
        _c, derived, findings = self.run_shares(fx.share("Data", count=-1), fx.share("C$", fx.ace(fx.ADMINS, fx.FULL)))
        self.assertEqual(derived["WIN-15"]["outcome"], "observed")
        self.assertIn("Data", derived["WIN-15"]["evidence"]["details"]["notEvaluated"])
        self.assertEqual([f for f in findings if f["checkId"] == "WIN-15"], [])
        # A proven excess on another share still stands.
        _c, derived, _ = self.run_shares(fx.share("Data", count=-1), fx.share("C$", fx.ace(fx.EVERYONE, fx.FULL)))
        self.assertEqual(derived["WIN-15"]["outcome"], "finding")

    def test_when_every_entry_was_invalid_the_reason_does_not_say_the_list_was_empty(self):
        bad = {"Share": "Data", "Result": 0, "Aces": [{"Sid": "not-a-sid", "Mask": 1, "Type": 0}], "AceCount": 1}
        _c, derived, _ = run(extended=[fx.observed("shareAcl", [bad])])
        self.assertEqual(derived["WIN-15"]["outcome"], "not_checked")
        self.assertNotIn("bo‘sh qaytdi", derived["WIN-15"]["reason"])
        self.assertIn("yaroqli yozuv olinmadi", derived["WIN-15"]["reason"])

    def test_read_only_access_for_everyone_passes_when_every_share_was_judged(self):
        _c, derived, findings = self.run_shares(*self.clean())
        self.assertEqual(derived["WIN-15"]["outcome"], "pass")
        self.assertEqual(derived["WIN-15"]["evidence"]["details"]["shareCount"], 2)
        self.assertEqual([f for f in findings if f["checkId"] == "WIN-15"], [])

    def test_incomplete_evidence_never_passes(self):
        cases = {
            "unreadable share": (self.clean()[:1] + [fx.share("C$", result=5, count=0)], {}),
            "denying entry": ([fx.share("Data", fx.ace(fx.EVERYONE, fx.FULL), fx.ace(fx.EVERYONE, 0x2, kind=1)), self.clean()[1]], {}),
            "read error": (self.clean(), {"errors": 1}),
            "truncated": (self.clean(), {"truncated": True}),
            "share without descriptor": (self.clean()[1:], {}),
            "count mismatch": ([fx.share("Data", fx.ace(fx.EVERYONE, fx.READ), count=3), self.clean()[1]], {}),
        }
        for name, (rows, options) in cases.items():
            with self.subTest(name):
                _c, derived, _ = self.run_shares(*rows, **options)
                self.assertEqual(derived["WIN-15"]["outcome"], "observed")
        self.assertEqual(self.run_shares(*self.clean(), listed=False)[1]["WIN-15"]["outcome"], "observed")

    def test_an_entry_of_an_unknown_type_is_never_read_as_harmless(self):
        for kind in (2, 3, 4, 5, 6, 9, 15, 255):
            for sid in (fx.EVERYONE, fx.AUTHENTICATED, fx.ADMINS):
                with self.subTest(kind=kind, sid=sid):
                    rows = [fx.share("Data", fx.ace(sid, fx.FULL, kind=kind), fx.ace(fx.ADMINS, fx.FULL)), self.clean()[1]]
                    _c, derived, findings = self.run_shares(*rows)
                    self.assertEqual(derived["WIN-15"]["outcome"], "observed")
                    self.assertIn("Data", derived["WIN-15"]["evidence"]["details"]["notEvaluated"])
                    self.assertEqual([f for f in findings if f["checkId"] == "WIN-15"], [])

    def test_a_proven_excess_stands_next_to_an_entry_of_an_unknown_type(self):
        rows = [fx.share("Data", fx.ace(fx.EVERYONE, fx.FULL), fx.ace(fx.ADMINS, fx.FULL, kind=9)), self.clean()[1]]
        self.assertEqual(self.run_shares(*rows)[1]["WIN-15"]["outcome"], "finding")

    def test_every_write_bit_of_the_share_mask_is_excess_for_everyone(self):
        for bit in (0x2, 0x4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000):
            with self.subTest(bit=hex(bit)):
                rows = [fx.share("Data", fx.ace(fx.EVERYONE, fx.READ | bit)), self.clean()[1]]
                self.assertEqual(self.run_shares(*rows)[1]["WIN-15"]["outcome"], "finding")

    def test_empty_denied_or_duplicated_lists_give_no_verdict(self):
        self.assertEqual(self.run_shares()[1]["WIN-15"]["outcome"], "not_checked")
        _c, derived, _ = run(extended=[fx.failed("shareAcl", "permission_denied")])
        self.assertEqual(derived["WIN-15"]["outcome"], "permission_denied")
        _c, derived, _ = run(extended=[fx.share_acl(*self.clean()), fx.share_acl(*self.clean())])
        self.assertEqual(derived["WIN-15"]["outcome"], "not_checked")

    def test_a_finding_still_stands_when_the_rest_of_the_list_is_unreadable(self):
        rows = [fx.share("Data", fx.ace(fx.EVERYONE, fx.FULL)), fx.share("C$", result=5, count=0)]
        self.assertEqual(self.run_shares(*rows, errors=2)[1]["WIN-15"]["outcome"], "finding")


class RdpTests(unittest.TestCase):
    def run_rdp(self, **options):
        return run(extended=[fx.rdp(**options)])

    def test_disabled_rdp_passes_and_enabled_secure_rdp_passes(self):
        self.assertEqual(self.run_rdp(deny=1)[1]["WIN-17"]["outcome"], "pass")
        _c, derived, findings = self.run_rdp()
        self.assertEqual(derived["WIN-17"]["outcome"], "pass")
        self.assertEqual(derived["WIN-17"]["evidence"]["details"]["port"], 3389)
        self.assertEqual([f for f in findings if f["checkId"] == "WIN-17"], [])

    def test_weak_settings_are_findings(self):
        for options, severity in (({"nla": 0}, "Yuqori"), ({"layer": 0}, "O‘rta"), ({"level": 2}, "O‘rta"), ({"level": 1, "layer": 2, "nla": 1}, "O‘rta")):
            with self.subTest(options=options):
                _c, derived, findings = self.run_rdp(**options)
                self.assertEqual(derived["WIN-17"]["outcome"], "finding")
                self.assertEqual([f["severity"] for f in findings if f["checkId"] == "WIN-17"], [severity])

    def test_the_group_policy_value_overrides_the_local_value(self):
        _c, derived, _ = self.run_rdp(nla=1, policy=(("UserAuthentication", 0),))
        self.assertEqual(derived["WIN-17"]["outcome"], "finding")
        _c, derived, _ = self.run_rdp(nla=0, policy=(("UserAuthentication", 1),))
        self.assertEqual(derived["WIN-17"]["outcome"], "pass")
        self.assertEqual(derived["WIN-17"]["evidence"]["details"]["values"]["UserAuthentication"], {"value": 1, "source": "Policy"})
        _c, derived, _ = self.run_rdp(deny=0, policy=(("fDenyTSConnections", 1),))
        self.assertEqual(derived["WIN-17"]["outcome"], "pass")

    def test_negotiated_security_layer_or_unset_values_are_not_a_pass(self):
        for options in ({"layer": 1}, {"layer": None}, {"nla": None}, {"level": None}):
            with self.subTest(options=options):
                self.assertEqual(self.run_rdp(**options)[1]["WIN-17"]["outcome"], "observed")

    def test_unknown_enabled_state_or_denied_or_cut_read_gives_no_pass(self):
        self.assertEqual(self.run_rdp(deny=None)[1]["WIN-17"]["outcome"], "not_checked")
        record = fx.rdp()
        record["data"][1] = {"Source": "Local", "Name": "UserAuthentication", "Result": 5, "Value": None}
        self.assertEqual(run(extended=[record])[1]["WIN-17"]["outcome"], "permission_denied")
        self.assertEqual(run(extended=[fx.observed("rdp", fx.rdp()["data"], truncated=True)])[1]["WIN-17"]["outcome"], "not_checked")
        self.assertEqual(run(extended=[fx.rdp(), fx.rdp()])[1]["WIN-17"]["outcome"], "not_checked")
        self.assertEqual(run(extended=[fx.failed("rdp", "not_present")])[1]["WIN-17"]["outcome"], "not_checked")
        bogus = fx.observed("rdp", [{"Source": "Local", "Name": "fDenyTSConnections", "Result": 0, "Value": "1"}, {"Source": "X", "Name": "Y", "Result": 0, "Value": 1}])
        self.assertEqual(run(extended=[bogus])[1]["WIN-17"]["outcome"], "not_checked")

    def test_an_unexpected_value_is_not_read_as_a_known_state(self):
        self.assertEqual(self.run_rdp(deny=7)[1]["WIN-17"]["outcome"], "not_checked")

    def test_a_value_outside_the_domain_of_its_setting_is_never_a_pass(self):
        out_of_domain = {"deny": (2, 3, 255, 4294967295), "nla": (2, 3, 5, 4294967295), "layer": (3, 4, 255, 4294967295), "level": (0, 5, 99, 4294967295)}
        for option, values in out_of_domain.items():
            for value in values:
                with self.subTest(option=option, value=value):
                    _c, derived, findings = self.run_rdp(**{option: value})
                    self.assertEqual(derived["WIN-17"]["outcome"], "not_checked")
                    self.assertIn("xulosa chiqarilmadi", derived["WIN-17"]["reason"])
                    self.assertEqual([f for f in findings if f["checkId"] == "WIN-17"], [])

    def test_a_valid_but_out_of_domain_group_policy_value_overrides_a_good_local_value(self):
        for name, value in (("fDenyTSConnections", 2), ("UserAuthentication", 2), ("SecurityLayer", 3), ("MinEncryptionLevel", 0)):
            with self.subTest(name=name, value=value):
                _c, derived, _ = self.run_rdp(deny=0 if name != "fDenyTSConnections" else 1, policy=((name, value),))
                self.assertEqual(derived["WIN-17"]["outcome"], "not_checked")

    def test_an_unreadable_setting_is_never_replaced_by_another_source(self):
        # Result 1 and 6 are registry read errors (neither "read", "not set" nor "denied").
        for result in (1, 6, 1722, -1):
            for source, name, options in (("Policy", "fDenyTSConnections", {"deny": 1}), ("Local", "fDenyTSConnections", {"deny": 1}),
                                          ("Policy", "UserAuthentication", {}), ("Local", "UserAuthentication", {}),
                                          ("Policy", "SecurityLayer", {}), ("Local", "SecurityLayer", {}),
                                          ("Policy", "MinEncryptionLevel", {}), ("Local", "MinEncryptionLevel", {})):
                with self.subTest(result=result, source=source, name=name):
                    _c, derived, findings = self.run_rdp(failures=((source, name, result),), **options)
                    self.assertEqual(derived["WIN-17"]["outcome"], "not_checked")
                    self.assertIn(name, derived["WIN-17"]["reason"])
                    self.assertIn(name, derived["WIN-17"]["evidence"]["details"]["unknown"])
                    self.assertEqual([f for f in findings if f["checkId"] == "WIN-17"], [])

    def test_an_unreadable_group_policy_value_hides_a_readable_local_one(self):
        # The policy value would override the local one, so its absence from the evidence cannot be treated as "no policy".
        _c, derived, _ = self.run_rdp(deny=1, nla=1, failures=(("Policy", "fDenyTSConnections", 6),))
        self.assertEqual(derived["WIN-17"]["outcome"], "not_checked")
        _c, derived, _ = self.run_rdp(failures=(("Policy", "UserAuthentication", 6),))
        self.assertEqual(derived["WIN-17"]["outcome"], "not_checked")

    def test_a_setting_that_is_not_set_is_not_an_error_and_a_known_weakness_still_counts(self):
        self.assertEqual(self.run_rdp(failures=(("Policy", "UserAuthentication", 2),))[1]["WIN-17"]["outcome"], "pass")
        # A weak, readable setting is proven; an unreadable neighbour cannot hide it.
        _c, derived, findings = self.run_rdp(nla=0, failures=(("Local", "SecurityLayer", 6),))
        self.assertEqual(derived["WIN-17"]["outcome"], "finding")
        self.assertEqual([f["checkId"] for f in findings if f["checkId"] == "WIN-17"], ["WIN-17"])

    def test_a_disabled_rdp_does_not_depend_on_the_settings_that_only_apply_when_it_is_enabled(self):
        _c, derived, _ = self.run_rdp(deny=1, failures=(("Policy", "UserAuthentication", 6),))
        self.assertEqual(derived["WIN-17"]["outcome"], "pass")
        self.assertIn("UserAuthentication", derived["WIN-17"]["evidence"]["details"]["unknown"])

    def test_the_port_is_only_a_detail_and_only_when_it_is_a_valid_port(self):
        _c, derived, _ = self.run_rdp(failures=(("Local", "PortNumber", 6),))
        self.assertEqual(derived["WIN-17"]["outcome"], "pass")
        self.assertIsNone(derived["WIN-17"]["evidence"]["details"]["port"])
        _c, derived, _ = self.run_rdp(port=70000)
        self.assertIsNone(derived["WIN-17"]["evidence"]["details"]["port"])

    def test_non_integer_registry_values_are_invalid_rows(self):
        for value in (True, 1.0, "1", [1]):
            with self.subTest(value=value):
                record = fx.rdp()
                record["data"][1] = {"Source": "Local", "Name": "UserAuthentication", "Result": 0, "Value": value}
                self.assertEqual(run(extended=[record])[1]["WIN-17"]["outcome"], "not_checked")

    def test_unhashable_or_mistyped_rows_are_invalid_rows_not_exceptions(self):
        for bad in ({"Source": ["Local"], "Name": "fDenyTSConnections", "Result": 0, "Value": 1}, {"Source": "Local", "Name": {"a": 1}, "Result": 0, "Value": 1},
                    {"Source": "Local", "Name": "fDenyTSConnections", "Result": [0], "Value": 1}):
            with self.subTest(row=bad):
                record = fx.rdp()
                record["data"][0] = bad
                self.assertEqual(run(extended=[record])[1]["WIN-17"]["outcome"], "not_checked")


class DamagedEvidenceTests(unittest.TestCase):
    def test_a_stored_check_of_the_wrong_shape_gives_no_verdict_instead_of_an_exception(self):
        checks = fx.device_checks(extended=[fx.rdp(), fx.admins(fx.member("alice", "S-1-5-21-1-2-3-1001"))])
        for item in checks:
            if item["id"] in {"WIN-RDP", "WIN-LOCALADMINS"}:
                item["evidence"]["details"]["records"] = [{"Source": "Local", "Name": "fDenyTSConnections", "Result": "x"}] if item["id"] == "WIN-RDP" else [None]
        results, _findings = windows_checks(fx.IP, checks, None, TODAY)
        derived = fx.by_id(results)
        self.assertIn(derived["WIN-17"]["outcome"], {"not_checked", "observed"})
        self.assertEqual(derived["WIN-11"]["outcome"], "not_checked")

    def test_stored_registry_rows_without_source_name_or_result_give_no_verdict(self):
        for rows in ([{}], [{"Source": "Local", "Name": "fDenyTSConnections", "Value": 1}], [{"Source": "Other", "Name": "fDenyTSConnections", "Result": 0, "Value": 1}],
                     [{"Source": "Local", "Name": "fDenyTSConnections", "Result": True, "Value": 1}]):
            with self.subTest(rows=rows):
                checks = fx.device_checks(extended=[fx.rdp(deny=1)])
                for item in checks:
                    if item["id"] == "WIN-RDP":
                        item["evidence"]["details"]["records"] = rows
                results, _findings = windows_checks(fx.IP, checks, None, TODAY)
                self.assertEqual(fx.by_id(results)["WIN-17"]["outcome"], "not_checked")

    def test_a_source_that_was_not_observed_is_not_used(self):
        checks = fx.device_checks(extended=[fx.rdp(deny=1)])
        for item in checks:
            if item["id"] == "WIN-RDP":
                item["outcome"] = item["status"] = "error"
        results, _ = windows_checks(fx.IP, checks, None, TODAY)
        self.assertEqual(fx.by_id(results)["WIN-17"]["outcome"], "error")


class SecurityProductFactTests(unittest.TestCase):
    """Installed, active, updated and in scope are separate facts of every detected product; a fact nobody evidenced is None, never True."""

    OUTDATED = 0x061110
    EDR_BASE = fx.base_records(services=services(("FixtureEdrAgent", "Running")))

    def detected(self, identifier, **options):
        item = run(**options)[1][identifier]
        return item, {entry["product"]: entry for entry in item["evidence"]["details"]["detected"]}

    def test_a_service_only_edr_is_installed_and_active_but_not_known_to_be_updated_or_in_scope(self):
        item, found = self.detected("WIN-09", base=self.EDR_BASE, knowledge=Pinned(EDR))
        entry = found["Fixture EDR"]
        self.assertEqual((entry["installed"], entry["active"], entry["updated"], entry["inScope"]), (True, True, None, None))
        self.assertIn("null", item["evidence"]["details"]["factsNote"])
        # The administrator reads the same separate facts in plain words, "noma’lum" where nothing was evidenced.
        self.assertIn("Fixture EDR (faol: ha, imzolar yangi: noma’lum, real-time himoya: noma’lum)", item["reason"])

    def test_the_facts_in_the_reason_follow_the_evidence_for_defender(self):
        item, _found = self.detected("WIN-06", base=fx.base_records(defender=DEFENDER_ON, services=services(("Spooler", "Running"))))
        self.assertIn("Microsoft Defender Antivirus (faol: ha, imzolar yangi: noma’lum, real-time himoya: ha)", item["reason"])
        realtime_off = [{**DEFENDER_ON[0], "RealTimeProtectionEnabled": False}]
        item, _found = self.detected("WIN-06", base=fx.base_records(defender=realtime_off, services=services(("Spooler", "Running"))))
        self.assertIn("real-time himoya: yo‘q", item["reason"])
        self.assertEqual(item["outcome"], "pass")

    def test_a_stopped_product_is_installed_but_not_active(self):
        _item, found = self.detected("WIN-09", base=fx.base_records(services=services(("FixtureEdrAgent", "Stopped"))), knowledge=Pinned(EDR))
        entry = found["Fixture EDR"]
        self.assertEqual((entry["installed"], entry["active"], entry["updated"], entry["inScope"]), (True, False, None, None))

    def test_defender_adds_the_real_time_protection_as_its_own_scope_fact(self):
        _item, found = self.detected("WIN-06", base=fx.base_records(defender=DEFENDER_ON, services=services(("Spooler", "Running"))))
        entry = found["Microsoft Defender Antivirus"]
        self.assertEqual((entry["installed"], entry["active"], entry["updated"], entry["inScope"]), (True, True, None, True))
        realtime_off = [{**DEFENDER_ON[0], "RealTimeProtectionEnabled": False}]
        item, found = self.detected("WIN-06", base=fx.base_records(defender=realtime_off, services=services(("Spooler", "Running"))))
        entry = found["Microsoft Defender Antivirus"]
        self.assertEqual((entry["active"], entry["inScope"], item["outcome"]), (True, False, "pass"))  # the verdict rule of WIN-06 is unchanged
        unreadable = [{**DEFENDER_ON[0], "RealTimeProtectionEnabled": None}]
        _item, found = self.detected("WIN-06", base=fx.base_records(defender=unreadable, services=services(("Spooler", "Running"))))
        self.assertIsNone(found["Microsoft Defender Antivirus"]["inScope"])

    def test_the_security_center_signature_claim_is_the_only_updated_evidence(self):
        current = [fx.observed("antivirus", [center("Windows Defender", ON)])]
        _item, found = self.detected("WIN-06", base=fx.base_records(defender=DEFENDER_ON, services=services(("Spooler", "Running"))), extended=current)
        entry = found["Microsoft Defender Antivirus"]
        self.assertEqual((entry["active"], entry["updated"], entry["inScope"]), (True, True, True))
        outdated = [fx.observed("antivirus", [center("Windows Defender", self.OUTDATED)])]
        item, found = self.detected("WIN-06", base=fx.base_records(defender=DEFENDER_ON, services=services(("Spooler", "Running"))), extended=outdated)
        entry = found["Microsoft Defender Antivirus"]
        self.assertEqual((entry["active"], entry["updated"]), (True, False))
        self.assertEqual(item["outcome"], "pass")  # a stale signature is a separate fact, not a changed WIN-06 verdict
        unreadable = [fx.observed("antivirus", [center("Windows Defender", 0x061180)])]
        _item, found = self.detected("WIN-06", base=fx.base_records(defender=DEFENDER_ON, services=services(("Spooler", "Running"))), extended=unreadable)
        self.assertIsNone(found["Microsoft Defender Antivirus"]["updated"])

    def test_a_product_reported_by_a_single_source_with_an_unreadable_state_has_no_active_fact(self):
        _item, found = self.detected("WIN-06", extended=[fx.observed("antivirus", [center("Fixture Shield", 0x074180)])], knowledge=Pinned(ANTIVIRUS))
        entry = found["Fixture Shield"]
        self.assertEqual((entry["installed"], entry["active"], entry["updated"], entry["inScope"]), (True, None, None, None))

    def test_disagreeing_sources_leave_the_facts_unknown(self):
        base = fx.base_records(defender=DEFENDER_ON, services=services(("Spooler", "Running")))
        off = [fx.observed("antivirus", [center("Windows Defender", OFF)])]
        item, found = self.detected("WIN-06", base=base, extended=off)
        entry = found["Microsoft Defender Antivirus"]
        self.assertEqual((entry["state"], entry["active"], item["outcome"]), ("conflict", None, "observed"))


if __name__ == "__main__":
    unittest.main()
