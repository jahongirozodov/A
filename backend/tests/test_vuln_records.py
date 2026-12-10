"""VUL-11, VUL-12, VUL-13: the five-level confidence scale, its deterministic rules, and the merge of evidence sources into one record."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import unittest

from arkon.inventory_identity import inventory_id
from arkon.vuln_confidence import LABELS, LEVELS, assess
from arkon.vuln_records import apply_workflow, build_records, summarize

IP = "192.0.2.10"


def sha(label):
    return hashlib.sha256(label.encode()).hexdigest()


def proof(label, details=None, source="network", method="tcp_probe"):
    value = {"method": method, "source": source, "target": IP, "observedAt": "2026-12-09T08:00:00.000Z", "details": details or {}}
    value["sha256"] = sha(label)
    return value


def finding(code="WEB-01", port=80, severity="O‘rta", confidence="confirmed", label=None, details=None, **extra):
    value = {"id": f"f-{code}-{port}", "checkId": code, "title": f"{code} topilma", "severity": severity, "confidence": confidence, "lifecycle": "open",
             "port": port, "ip": IP, "deviceId": "dev-1", "evidence": proof(label or f"{code}-{port}", details), "source": "network", "demo": False}
    value.update(extra)
    return value


def candidate(cve="CVE-2026-1000", kind="windows-software", label=None, basis="cpe_range", **extra):
    value = {"id": f"c-{cve}-{kind}", "advisoryId": cve, "deviceId": "dev-1", "ip": IP, "cve": [cve], "observedProduct": "Example Server", "observedVersion": "2.3.1",
             "evidenceKind": kind, "matchBasis": basis, "matchStatus": "candidate", "confidence": "tentative", "source": "offline_knowledge", "demo": False,
             "evidence": proof(label or f"{cve}-{kind}", {"inventoryEvidenceSha256": sha("inventory-" + kind)}, source="offline_knowledge", method="offline_inventory_match")}
    value.update(extra)
    return value


def vendor(cve="CVE-2026-1000", **extra):
    changes = {"basis": "debian_package_version", "fixedVersion": "2.3.2-1", "installedSourceVersion": "2.3.1-1", "vendorAdvisory": "DSA-9999-1"}
    changes.update(extra)
    return candidate(cve, kind="linux-package", label=f"{cve}-vendor", **changes)


def nuclei(cve="CVE-2026-1000", v2=True, **extra):
    details = {"templateId": "example-check", "templateSha256": sha("template"), "reviewer": "Aliyev B.", "exploited": False, "verificationLevel": "V2" if v2 else None,
               "matchedAt": f"http://{IP}:8080/"}
    if v2:
        details["safeConfirmation"] = {"permissionId": "v2p-abc", "documentRef": "Buyruq № 12", "grantedBy": "Karimov A.", "confirmedBy": "admin"}
    value = candidate(cve, kind="nuclei-template", label=f"{cve}-nuclei", basis="nuclei_template", severity="high", source="nuclei", templateId="example-check")
    value["evidence"] = proof(f"{cve}-nuclei", details, source="nuclei", method="nuclei_template_match")
    value.update(extra)
    return value


def nuclei_at(port, cve="CVE-2026-1000"):
    """The reviewed-template match of one CVE on one web port of the device (a separate evidence item per port)."""
    item = nuclei(cve)
    item["id"] = f"c-nuclei-{port}"
    item["evidence"] = proof(f"nuclei-{port}", {**item["evidence"]["details"], "matchedAt": f"http://{IP}:{port}/"}, source="nuclei", method="nuclei_template_match")
    return item


def snapshot(findings=(), advisories=(), checks=(), mac=None, **extra):
    device = {"id": "dev-1", "ip": IP, "mac": mac, "name": "Server", "type": "server", "findings": list(findings), "advisories": list(advisories),
              "checks": list(checks), "inventory": {"vendor": "Example"}}
    value = {"auditId": "audit-1", "source": "live", "demo": False, "devices": [device], "findings": list(findings), "advisories": []}
    value.update(extra)
    return value


def only(records):
    assert len(records) == 1, records
    return records[0]


class ConfidenceRuleTests(unittest.TestCase):
    def level(self, **kwargs):
        record = only(build_records(snapshot(**kwargs)))
        return record["confidence"]["level"], record["confidence"]["rule"]

    def test_scale_is_exactly_the_five_levels_of_the_requirement(self):
        self.assertEqual(LEVELS, ("confirmed", "likely", "tentative", "unverifiable", "false_positive"))
        self.assertEqual([LABELS[level] for level in LEVELS], ["Tasdiqlangan", "Yuqori ehtimolli", "Taxminiy", "Tekshirib bo‘lmadi", "Soxta topilma"])

    def test_configuration_read_with_hashed_evidence_is_confirmed(self):
        self.assertEqual(self.level(findings=[finding()]), ("confirmed", "R-CONFIG-READ"))

    def test_offline_configuration_evidence_is_confirmed_and_says_where_it_came_from(self):
        value = snapshot(findings=[finding()], provenance={"format": "arkon-device-evidence-v1"}, source="import")
        record = only(build_records(value))
        self.assertEqual(record["confidence"]["level"], "confirmed")
        self.assertEqual(record["origin"], "offline_config")
        self.assertIn("operator bergan konfiguratsiya", record["confidence"]["reason"])

    def test_finding_marked_tentative_by_its_check_stays_tentative(self):
        self.assertEqual(self.level(findings=[finding(confidence="suspected")]), ("tentative", "R-CHECK-TENTATIVE"))

    def test_unknown_or_missing_confidence_value_is_unverifiable(self):
        self.assertEqual(self.level(findings=[finding(confidence="whatever")]), ("unverifiable", "R-UNKNOWN"))
        self.assertEqual(self.level(findings=[finding(confidence=None)]), ("unverifiable", "R-UNKNOWN"))

    def test_a_stored_confidence_that_is_not_text_is_unknown_and_never_raises(self):
        for odd in (["confirmed"], {"level": "confirmed"}, 5, True, ("tentative",)):
            with self.subTest(value=odd):
                self.assertEqual(self.level(findings=[finding(confidence=odd)]), ("unverifiable", "R-UNKNOWN"))

    def test_findings_built_from_what_the_device_announced_about_itself_are_never_confirmed(self):
        for code in ("NET-02", "NET-14", "CAM-04", "CAM-21", "net-02"):
            with self.subTest(check=code):
                record = only(build_records(snapshot(findings=[finding(code=code, port=0)])))
                self.assertEqual((record["confidence"]["level"], record["confidence"]["rule"]), ("likely", "R-SELF-REPORTED"))
                self.assertEqual(record["sources"][0]["kind"], "self_reported")
        self.assertEqual(self.level(findings=[finding(code="NET-02", port=0, confidence="suspected")]), ("tentative", "R-CHECK-TENTATIVE"), "a weaker verdict is not raised")
        self.assertEqual(self.level(findings=[finding(code="NET-02", port=0, evidence=None)]), ("unverifiable", "R-NO-EVIDENCE"))
        self.assertEqual(self.level(findings=[finding(code="WIN-LAPS", port=0)]), ("confirmed", "R-CONFIG-READ"), "a configuration read stays confirmed")

    def test_null_lists_in_a_snapshot_are_empty_lists(self):
        for value in ({"devices": None}, {"devices": [None, 5, "x"]}, {"findings": None, "advisories": None}, {"devices": [{"id": "d", "ip": IP, "findings": None, "advisories": None, "checks": None}]},
                      {"devices": [{"id": "d", "ip": IP, "findings": [None, 3]}], "advisories": [None, "x"]}):
            with self.subTest(value=value):
                self.assertEqual(build_records(value), [])

    def test_missing_invalid_or_non_record_evidence_is_never_confirmed(self):
        for bad in (None, "matn", {"method": "x"}, {"sha256": "abc"}, {"sha256": "G" * 64}, {"sha256": sha("x").upper()}):
            with self.subTest(evidence=bad):
                self.assertEqual(self.level(findings=[finding(evidence=bad)]), ("unverifiable", "R-NO-EVIDENCE"))

    def test_truncated_evidence_is_unverifiable(self):
        for flag in ("truncated", "evidenceTruncated", "outputTruncated"):
            with self.subTest(flag=flag):
                self.assertEqual(self.level(findings=[finding(details={flag: True})]), ("unverifiable", "R-TRUNCATED"))

    def test_sample_data_is_never_rated(self):
        self.assertEqual(self.level(findings=[finding(demo=True)]), ("unverifiable", "R-DEMO"))
        value = snapshot(findings=[finding()], demo=True)
        self.assertEqual(only(build_records(value))["confidence"]["rule"], "R-DEMO")

    def test_imported_claim_is_tentative_and_not_the_same_origin_as_live_evidence(self):
        claim = {"id": "import-f-1", "deviceId": "dev-1", "ip": IP, "title": "Critical issue", "severity": "critical", "status": "suspected", "source": "import",
                 "verified": False, "evidence": "Import manbasi tomonidan taqdim etilgan"}
        record = only(build_records(snapshot(findings=[claim], source="import")))
        self.assertEqual((record["confidence"]["level"], record["confidence"]["rule"], record["origin"]), ("tentative", "R-IMPORT", "import"))
        self.assertEqual(record["severity"], "Kritik")

    def test_odd_shaped_evidence_hash_is_invalid_evidence_and_never_crashes_the_merge(self):
        for odd in ([sha("a"), sha("b")], {"sha256": sha("a")}, 7, 3.5, True, None, "", [], {}):
            with self.subTest(sha256=odd):
                claim = {"id": "import-f-1", "deviceId": "dev-1", "ip": IP, "title": "Critical issue", "severity": "critical", "source": "import",
                         "verified": False, "evidence": {"method": "x", "sha256": odd}}
                twin = {**claim, "id": "import-f-2"}
                record = only(build_records(snapshot(findings=[claim, twin], source="import")))
                self.assertEqual((len(record["sources"]), record["duplicateEvidence"]), (2, 0), "two different findings are two sources, not one folded duplicate")
                self.assertGreaterEqual(LEVELS.index(record["confidence"]["level"]), LEVELS.index("tentative"), "never above tentative")
                self.assertTrue(all(src["evidenceSha256"] is None for src in record["sources"]), "an invalid hash is never shown as evidence")
                live = finding(evidence={"method": "tcp_probe", "source": "network", "sha256": odd})
                record = only(build_records(snapshot(findings=[live])))
                self.assertEqual((record["confidence"]["level"], record["confidence"]["rule"]), ("unverifiable", "R-NO-EVIDENCE"))
                self.assertIsNone(record["sources"][0]["evidenceSha256"])

    def test_odd_shaped_ids_in_an_imported_candidate_do_not_crash_the_merge(self):
        for odd in ([1, 2], {"a": 1}, 7, None):
            with self.subTest(advisoryId=odd):
                item = candidate(advisoryId=odd, evidence={"sha256": odd})
                records = build_records(snapshot(advisories=[item], source="import"))
                for record in records:
                    self.assertGreaterEqual(LEVELS.index(record["confidence"]["level"]), LEVELS.index("tentative"), "never above tentative")

    def test_version_only_match_is_tentative_never_higher(self):
        self.assertEqual(self.level(advisories=[candidate()]), ("tentative", "R-VERSION-ONLY"))

    def test_two_version_sources_do_not_confirm_each_other(self):
        record = only(build_records(snapshot(advisories=[candidate(kind="windows-software"), candidate(kind="web-banner")])))
        self.assertEqual(record["confidence"]["level"], "tentative")
        self.assertEqual(len(record["sources"]), 2)

    def test_self_reported_version_says_it_can_be_spoofed(self):
        record = only(build_records(snapshot(advisories=[candidate(kind="web-banner")])))
        self.assertIn("soxtalashtirilishi", record["confidence"]["reason"])

    def test_vendor_fix_threshold_with_exact_build_is_likely(self):
        value = self.level(advisories=[vendor()])
        self.assertEqual(value, ("likely", "R-VENDOR-FIX"))

    def test_vendor_basis_without_exact_installed_build_stays_tentative(self):
        self.assertEqual(self.level(advisories=[vendor(installedSourceVersion=None)]), ("tentative", "R-VERSION-ONLY"))
        self.assertEqual(self.level(advisories=[vendor(fixedVersion=None)]), ("tentative", "R-VERSION-ONLY"))

    def test_vendor_basis_without_hashed_inventory_evidence_is_not_likely(self):
        item = vendor()
        item["evidence"]["details"].pop("inventoryEvidenceSha256")
        self.assertEqual(self.level(advisories=[item]), ("tentative", "R-VERSION-ONLY"))

    def test_range_basis_with_fix_fields_is_still_version_only(self):
        self.assertEqual(self.level(advisories=[candidate(basis="cpe_range", fixedVersion="2.3.2", installedSourceVersion="2.3.1")]), ("tentative", "R-VERSION-ONLY"))

    def test_undecided_or_ambiguous_match_is_unverifiable(self):
        self.assertEqual(self.level(advisories=[candidate(basis="cpe_range_undecided")]), ("unverifiable", "R-UNDECIDED"))
        self.assertEqual(self.level(advisories=[candidate(ambiguity={"reason": "x", "text": "Bir nechta CPE"})]), ("unverifiable", "R-UNDECIDED"))

    def test_candidate_without_valid_evidence_is_unverifiable(self):
        item = candidate()
        item["evidence"]["sha256"] = "bad"
        self.assertEqual(self.level(advisories=[item]), ("unverifiable", "R-NO-EVIDENCE"))

    def test_template_match_under_v2_permission_is_confirmed(self):
        record = only(build_records(snapshot(advisories=[nuclei()])))
        self.assertEqual((record["confidence"]["level"], record["confidence"]["rule"]), ("confirmed", "R-V2-SAFE-CHECK"))
        self.assertIn("Buyruq № 12", record["confidence"]["reason"])

    def test_template_match_without_v2_record_is_only_tentative(self):
        self.assertEqual(self.level(advisories=[nuclei(v2=False)]), ("tentative", "R-TEMPLATE"))

    def test_v2_confirmation_needs_reviewed_hashed_non_exploited_template(self):
        for field, value in (("templateSha256", "zz"), ("reviewer", ""), ("exploited", True), ("exploited", None)):
            with self.subTest(field=field, value=value):
                item = nuclei()
                item["evidence"]["details"][field] = value
                self.assertEqual(self.level(advisories=[item])[0], "tentative")

    def test_vendor_fix_table_contradicting_a_version_match_makes_it_unverifiable(self):
        check = {"id": "KNOWLEDGE-MATCH", "outcome": "observed", "evidence": proof("km", {"fixThresholds": [
            {"id": "CVE-2026-1000", "provider": "debian", "observedProduct": "Example Server", "fixedVersion": "2.3.0-1", "installedSourceVersion": "2.3.1-1"}]})}
        record = only(build_records(snapshot(advisories=[candidate()], checks=[check])))
        self.assertEqual((record["confidence"]["level"], record["confidence"]["rule"]), ("unverifiable", "R-CONFLICT"))
        self.assertEqual(record["contradictions"][0]["kind"], "vendor_fix_threshold_reached")

    def test_every_level_has_a_rule_code_and_a_plain_reason(self):
        for item in (finding(), finding(confidence="suspected"), finding(evidence=None)):
            result = only(build_records(snapshot(findings=[item])))["confidence"]
            self.assertTrue(result["rule"].startswith("R-"))
            self.assertGreater(len(result["reason"]), 20)
            self.assertEqual(result["label"], LABELS[result["level"]])

    def test_confidence_is_deterministic(self):
        value = snapshot(findings=[finding()], advisories=[candidate(), vendor("CVE-2026-2000")])
        self.assertEqual(build_records(value), build_records(deepcopy(value)))


class FalsePositiveTests(unittest.TestCase):
    def records(self):
        return build_records(snapshot(findings=[finding()]))

    def test_operator_mark_needs_a_reason_and_keeps_the_derived_level(self):
        record = only(self.records())
        mark = {"reason": "Bu xizmat sinov stendida", "by": "admin", "at": "2026-12-09T09:00:00Z"}
        marked = assess(record["sources"], operator=mark)
        self.assertEqual((marked["level"], marked["rule"], marked["operatorMarked"]), ("false_positive", "R-OPERATOR", True))
        self.assertEqual(marked["automatic"]["level"], "confirmed")
        self.assertIn("Bu xizmat sinov stendida", marked["reason"])
        self.assertIn("admin", marked["reason"])
        self.assertIn("2026-12-09", marked["reason"])
        self.assertEqual(assess(record["sources"], operator={"reason": "", "by": "admin"})["level"], "confirmed")
        self.assertEqual(assess(record["sources"], operator={"by": "admin"})["level"], "confirmed")

    def test_marking_never_removes_evidence_sources(self):
        record = only(self.records())
        workflow = {record["workflowId"]: {"status": "false_positive", "falsePositive": {"reason": "Sinov stendi", "by": "admin", "at": "2026-12-09T09:00:00Z"}}}
        marked = only(apply_workflow([record], workflow))
        self.assertEqual(marked["confidence"]["level"], "false_positive")
        self.assertEqual(marked["sources"], record["sources"])
        self.assertEqual(marked["findingIds"], record["findingIds"])
        self.assertEqual(marked["confidence"]["automatic"]["level"], "confirmed")

    def test_status_without_a_structured_mark_does_not_become_false_positive(self):
        record = only(self.records())
        workflow = {record["workflowId"]: {"status": "false_positive"}}
        self.assertEqual(only(apply_workflow([record], workflow))["confidence"]["level"], "confirmed")
        workflow = {record["workflowId"]: {"status": "open", "falsePositive": {"reason": "eski", "by": "admin"}}}
        self.assertEqual(only(apply_workflow([record], workflow))["confidence"]["level"], "confirmed")


class MergeTests(unittest.TestCase):
    def test_same_cve_from_three_sources_is_one_record_listing_every_source(self):
        items = [candidate(kind="windows-software"), candidate(kind="web-banner"), nuclei()]
        record = only(build_records(snapshot(advisories=items)))
        self.assertEqual(record["issue"], "cve:CVE-2026-1000")
        self.assertEqual(len(record["sources"]), 3)
        self.assertEqual({src["itemId"] for src in record["sources"]}, {item["id"] for item in items})
        self.assertEqual(record["mergedCount"], 3)
        self.assertIn("birlashtirildi", record["merge"])
        for src in record["sources"]:
            self.assertTrue(src["evidenceSha256"])
            self.assertTrue(src["label"])

    def test_merge_keeps_the_highest_severity_and_each_sources_own(self):
        low = finding(code="WIN-CVE", port=0, severity="Past", details={"cve": "CVE-2026-1000"})
        item = candidate(severity="critical")
        record = only(build_records(snapshot(findings=[low], advisories=[item])))
        self.assertEqual(record["severity"], "Kritik")
        by_source = {entry["itemId"]: entry["severity"] for entry in record["severityBySource"]}
        self.assertEqual(by_source, {low["id"]: "Past", item["id"]: "Kritik"})

    def test_merge_never_lowers_severity_regardless_of_order(self):
        high, low = candidate(kind="web-banner", severity="high"), candidate(kind="windows-software", severity="low")
        for order in ([high, low], [low, high]):
            self.assertEqual(only(build_records(snapshot(advisories=order)))["severity"], "Yuqori")

    def test_evidence_union_loses_nothing(self):
        items = [candidate(kind="windows-software"), vendor(), nuclei()]
        record = only(build_records(snapshot(advisories=items)))
        self.assertEqual({src["evidenceSha256"] for src in record["sources"]}, {item["evidence"]["sha256"] for item in items})

    def test_strongest_source_sets_confidence_and_weaker_ones_stay_listed(self):
        record = only(build_records(snapshot(advisories=[candidate(kind="web-banner"), vendor()])))
        self.assertEqual(record["confidence"]["level"], "likely")
        self.assertEqual({src["level"] for src in record["sources"]}, {"tentative", "likely"})

    def test_finding_and_candidate_for_one_cve_merge_into_a_finding_record(self):
        found = finding(code="WIN-PATCH", port=0, details={"cve": "CVE-2026-1000"})
        record = only(build_records(snapshot(findings=[found], advisories=[candidate()])))
        self.assertEqual(record["kind"], "finding")
        self.assertEqual((record["findingIds"], record["candidateIds"]), ([found["id"]], ["c-CVE-2026-1000-windows-software"]))
        self.assertEqual(record["workflowId"], found["id"])

    def test_exact_duplicate_evidence_is_counted_once_and_does_not_raise_confidence(self):
        first = candidate()
        twin = deepcopy(first)
        twin["id"] = first["id"] + "-copy"
        record = only(build_records(snapshot(advisories=[first, twin])))
        self.assertEqual(len(record["sources"]), 1)
        self.assertEqual((record["duplicateEvidence"], record["mergedCount"]), (1, 2))
        self.assertEqual(record["confidence"]["level"], "tentative")
        self.assertIn("takroriy", record["merge"])

    def test_same_evidence_hash_with_a_different_severity_is_not_a_duplicate_and_never_hides_the_higher_one(self):
        low = candidate(kind="windows-software", label="shared-proof", severity="low")
        high = candidate(kind="web-banner", label="shared-proof", severity="critical")
        for order in ([low, high], [high, low]):
            with self.subTest(first=order[0]["severity"]):
                record = only(build_records(snapshot(advisories=deepcopy(order))))
                self.assertEqual(record["severity"], "Kritik")
                self.assertEqual((len(record["sources"]), record["duplicateEvidence"]), (2, 0))
                self.assertEqual({entry["severity"] for entry in record["severityBySource"]}, {"Past", "Kritik"})

    def test_same_cve_on_two_web_ports_of_one_device_is_one_record_that_names_both_ports(self):
        """The CVE key carries no port (so inventory, banner and template evidence of one CVE meet in one record); the ports are listed instead."""
        record = only(build_records(snapshot(advisories=[nuclei_at(80), nuclei_at(8080)])))
        self.assertEqual((record["issue"], record["instance"]), ("cve:CVE-2026-1000", ""))
        self.assertEqual(record["webService"], {"ports": [80, 8080], "portUnknown": False})
        self.assertEqual(sorted(src["webPort"] for src in record["sources"]), [80, 8080])
        self.assertIn("80, 8080", record["merge"])
        self.assertEqual(record["mergedCount"], 2)

    def test_a_source_without_a_web_port_has_no_web_port(self):
        record = only(build_records(snapshot(advisories=[candidate(kind="windows-software")])))
        self.assertEqual([src["webPort"] for src in record["sources"]], [None])
        self.assertIsNone(record["webService"])

    def test_different_devices_are_never_merged(self):
        second = {"id": "dev-2", "ip": "192.0.2.11", "mac": None, "name": "B", "findings": [], "checks": [], "advisories": [candidate()]}
        second["advisories"][0].update(id="c-other", deviceId="dev-2", ip="192.0.2.11")
        value = snapshot(advisories=[candidate()])
        value["devices"].append(second)
        records = build_records(value)
        self.assertEqual(len(records), 2)
        self.assertEqual(len({record["assetId"] for record in records}), 2)

    def test_same_address_with_a_different_observed_mac_is_a_different_device(self):
        one = only(build_records(snapshot(advisories=[candidate()], mac="00:11:22:33:44:56")))
        two = only(build_records(snapshot(advisories=[candidate()], mac="00:11:22:33:44:66")))
        self.assertNotEqual(one["assetId"], two["assetId"])
        self.assertNotEqual(one["id"], two["id"])
        self.assertEqual(one["assetId"], inventory_id(IP, "00:11:22:33:44:56"))

    def test_different_cves_on_one_device_are_separate_records(self):
        records = build_records(snapshot(advisories=[candidate("CVE-2026-1000"), candidate("CVE-2026-2000")]))
        self.assertEqual(sorted(record["issue"] for record in records), ["cve:CVE-2026-1000", "cve:CVE-2026-2000"])

    def test_same_check_on_two_ports_stays_two_records(self):
        records = build_records(snapshot(findings=[finding(port=80), finding(port=8080)]))
        self.assertEqual(len(records), 2)
        self.assertEqual({record["instance"] for record in records}, {"80", "8080"})

    def test_record_id_and_fingerprint_are_stable_when_only_the_observation_time_changes(self):
        early, late = finding(), finding()
        late["evidence"] = {**late["evidence"], "observedAt": "2027-01-01T00:00:00.000Z", "sha256": sha("other-run")}
        one, two = only(build_records(snapshot(findings=[early]))), only(build_records(snapshot(findings=[late])))
        self.assertEqual((one["id"], one["evidenceFingerprint"]), (two["id"], two["evidenceFingerprint"]))
        self.assertNotEqual(one["sources"][0]["evidenceSha256"], two["sources"][0]["evidenceSha256"])

    def test_fingerprint_changes_when_the_evidence_content_changes(self):
        one = only(build_records(snapshot(advisories=[candidate()])))
        two = only(build_records(snapshot(advisories=[candidate(observedVersion="2.3.2")])))
        self.assertEqual(one["id"], two["id"])
        self.assertNotEqual(one["evidenceFingerprint"], two["evidenceFingerprint"])

    def test_building_records_does_not_change_the_snapshot(self):
        value = snapshot(findings=[finding()], advisories=[candidate(), nuclei()])
        before = json.dumps(value, sort_keys=True)
        build_records(value)
        self.assertEqual(json.dumps(value, sort_keys=True), before)

    def test_records_are_ordered_most_severe_first_and_deterministically(self):
        value = snapshot(findings=[finding(code="A-1", severity="Past"), finding(code="B-1", severity="Kritik"), finding(code="C-1", severity="O‘rta")])
        self.assertEqual([record["severity"] for record in build_records(value)], ["Kritik", "O‘rta", "Past"])

    def test_candidate_only_record_does_not_claim_a_severity_it_does_not_have(self):
        self.assertIsNone(only(build_records(snapshot(advisories=[candidate()])))["severity"])

    def test_records_are_not_findings_and_summary_says_so(self):
        records = build_records(snapshot(findings=[finding()], advisories=[candidate("CVE-2026-9", kind="web-banner")]))
        summary = summarize(records)
        self.assertEqual((summary["total"], summary["withFindings"], summary["candidateOnly"]), (2, 1, 1))
        self.assertEqual(sum(summary["byConfidence"].values()), 2)
        self.assertIn("Topilmalar soni o‘zgarmaydi", summary["note"])

    def test_imported_cve_in_the_title_joins_the_same_issue(self):
        claim = {"id": "import-f-1", "deviceId": "dev-1", "ip": IP, "title": "Server affected by cve-2026-1000", "severity": "high", "source": "import", "verified": False}
        record = only(build_records(snapshot(findings=[claim], advisories=[candidate(kind="linux-package")], source="import")))
        self.assertEqual(record["issue"], "cve:CVE-2026-1000")
        self.assertEqual(len(record["sources"]), 2)
        self.assertEqual({src["kind"] for src in record["sources"]}, {"import_claim", "version"})

    def test_web_findings_and_nuclei_matches_are_tagged_for_the_web_view(self):
        value = snapshot(findings=[finding(code="WEB-03", port=8080)], advisories=[nuclei()])
        tags = {record["issue"]: record["webService"] for record in build_records(value)}
        self.assertEqual(tags["check:WEB-03"], {"ports": [8080], "portUnknown": False})
        self.assertEqual(tags["cve:CVE-2026-1000"], {"ports": [8080], "portUnknown": False})
        self.assertIsNone(only(build_records(snapshot(findings=[finding(code="WIN-01", port=0)])))["webService"])


if __name__ == "__main__":
    unittest.main()
