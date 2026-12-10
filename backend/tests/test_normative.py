"""REP-05, 13, 14, 15: normative documents, the many-to-many mapping of checks to clauses, versions and the four compliance states."""
from __future__ import annotations

import unittest

from backend.arkon import normative
from backend.arkon.analysis import compliance_for, enrich, validate_compliance
from backend.tests.settings_fixtures import SettingsApiCase

DOCUMENTS = [{"id": "ISO", "name": "ISO/IEC 27001", "number": "27001", "date": "2022-10-25", "version": "2022", "scope": "Axborot xavfsizligi boshqaruvi"},
             {"id": "ICHKI", "name": "Ichki siyosat", "number": "IB-7", "date": "2024-02-01", "version": "3", "scope": "Barcha serverlar"}]


def check(ident, outcome, **extra):
    return {"id": ident, "outcome": outcome, "status": outcome, **extra}


def device(ident, *checks, name=None):
    return {"id": ident, "ip": f"192.0.2.{len(ident)}", "name": name or ident, "checks": list(checks)}


def audit(*devices, planned=None, **extra):
    return {"auditId": "a-1", "source": "network", "devices": list(devices), "coverage": {"planned": planned if planned is not None else len(devices)}, **extra}


def clause(ident, checks, **extra):
    return {"id": ident, "title": "Talab " + ident, "checkIds": list(checks), **extra}


def state_of(run, *requirements, documents=None):
    result = compliance_for(run, {"documents": documents or [], "requirements": list(requirements)})
    return {item["id"]: item["status"] for item in result["requirements"]}, result


class FourStateTests(unittest.TestCase):
    def test_every_state_is_reachable_and_labelled(self):
        run = audit(device("d1", check("A", "pass"), check("B", "finding"), check("C", "permission_denied"), check("N", "not_applicable")))
        states, result = state_of(run, clause("R-mos", ["A"]), clause("R-zid", ["B"]), clause("R-no", ["C"]), clause("R-na", ["N"]), clause("R-off", ["A"], applicable=False))
        self.assertEqual(states, {"R-mos": "compliant", "R-zid": "finding", "R-no": "not_checked", "R-na": "not_applicable", "R-off": "not_applicable"})
        labels = {item["id"]: item["stateLabel"] for item in result["requirements"]}
        self.assertEqual(labels, {"R-mos": "Mos", "R-zid": "Zid", "R-no": "Tekshirilmagan", "R-na": "Tatbiq etilmaydi", "R-off": "Tatbiq etilmaydi"})
        self.assertEqual(set(normative.STATES), {"compliant", "finding", "not_checked", "not_applicable"})

    def test_unknown_is_never_counted_as_compliant(self):
        unknown = ("observed", "tentative", "not_checked", "permission_denied", "error", "unreachable", "no_access", "")
        for outcome in unknown:
            with self.subTest(outcome=outcome):
                states, result = state_of(audit(device("d", check("A", outcome))), clause("R", ["A"]))
                self.assertEqual(states["R"], "not_checked")
                self.assertIsNone(result["percentage"])
                self.assertEqual(result["summary"]["byState"]["compliant"], 0)

    def test_a_clause_without_mapped_checks_or_without_results_is_not_checked(self):
        states, _ = state_of(audit(device("d", check("A", "pass"))), clause("R-empty", []), clause("R-missing", ["ZZZ"]), clause("R-both", ["A", "ZZZ"]))
        self.assertEqual(states, {"R-empty": "not_checked", "R-missing": "not_checked", "R-both": "not_checked"})

    def test_one_host_failing_or_unreached_decides_the_clause(self):
        passed, missing = device("d1", check("A", "pass")), device("d2")
        self.assertEqual(state_of(audit(passed, missing), clause("R", ["A"]))[0]["R"], "not_checked")
        self.assertEqual(state_of(audit(passed, device("d2", check("A", "finding"))), clause("R", ["A"]))[0]["R"], "finding")
        self.assertEqual(state_of(audit(passed, planned=2), clause("R", ["A"]))[0]["R"], "not_checked")  # a planned host nobody observed
        self.assertEqual(state_of(audit(passed), clause("R", ["A"]))[0]["R"], "compliant")

    def test_a_finding_wins_over_missing_results(self):
        run = audit(device("d1", check("A", "finding")), device("d2"))
        self.assertEqual(state_of(run, clause("R", ["A"]))[0]["R"], "finding")

    def test_truncated_or_duplicated_pass_is_not_a_pass(self):
        truncated = check("A", "pass", evidence={"details": {"truncated": True}})
        duplicate = check("A", "pass", duplicate=True)
        for bad in (truncated, duplicate, check("A", "pass", evidence={"details": {"outputTruncated": True}})):
            self.assertEqual(state_of(audit(device("d", bad)), clause("R", ["A"]))[0]["R"], "not_checked")
        clean = check("A", "pass", evidence={"details": {"truncated": False}, "sha256": "a" * 64})
        self.assertEqual(state_of(audit(device("d", clean)), clause("R", ["A"]))[0]["R"], "compliant")

    def test_an_imported_claim_is_never_compliance_but_offline_configuration_evidence_is_judged(self):
        claim = audit(device("d", check("A", "pass")), source="import")
        self.assertEqual(state_of(claim, clause("R", ["A"]))[0]["R"], "not_checked")
        configuration = audit(device("d", check("A", "pass")), source="import", provenance={"format": "arkon-device-evidence-v1"})
        self.assertEqual(state_of(configuration, clause("R", ["A"]))[0]["R"], "compliant")

    def test_selected_devices_limit_the_targets(self):
        run = audit(device("d1", check("A", "pass")), device("d2", check("A", "finding")))
        self.assertEqual(state_of(run, clause("R", ["A"], deviceIds=["d1"]))[0]["R"], "compliant")
        self.assertEqual(state_of(run, clause("R", ["A"], deviceIds=["d1", "ghost"]))[0]["R"], "not_checked")

    def test_every_reason_is_plain_uzbek_and_names_what_is_missing(self):
        run = audit(device("srv-1", check("A", "pass")), device("srv-2"))
        _, result = state_of(run, clause("R", ["A"]))
        reason = result["requirements"][0]["reason"]
        self.assertIn("noma’lum", reason)
        self.assertIn("A (srv-2)", reason)


class MarkersAndMalformedSnapshotTests(unittest.TestCase):
    """Unknown, odd or malformed stored evidence is never a pass and never an error."""

    def state(self, run):
        return state_of(run, clause("R", ["A"]))[0]["R"]

    def test_only_a_stored_false_marks_the_evidence_as_whole(self):
        for key in ("truncated", "evidenceTruncated", "outputTruncated"):
            for marker in (True, "true", "True", "yes", 1, 0, "", "false", None, [], {}, [True]):
                with self.subTest(key=key, marker=repr(marker)):
                    self.assertEqual(self.state(audit(device("d", check("A", "pass", evidence={"details": {key: marker}})))), "not_checked")
            self.assertEqual(self.state(audit(device("d", check("A", "pass", evidence={"details": {key: False}})))), "compliant")
        self.assertEqual(self.state(audit(device("d", check("A", "pass")))), "compliant", "no marker at all is not a marker")

    def test_a_top_level_truncated_or_duplicate_marker_of_any_odd_type_is_not_a_pass(self):
        for key in ("truncated", "duplicate"):
            for marker in (True, "true", 1, None, "yes"):
                with self.subTest(key=key, marker=repr(marker)):
                    self.assertEqual(self.state(audit(device("d", check("A", "pass", **{key: marker})))), "not_checked")
            self.assertEqual(self.state(audit(device("d", check("A", "pass", **{key: False})))), "compliant")

    def test_a_marker_never_turns_a_finding_into_a_pass_or_hides_it(self):
        self.assertEqual(self.state(audit(device("d", check("A", "finding", truncated="true")))), "finding")

    def test_an_unusable_planned_count_is_unknown_not_everything_observed(self):
        for bad in (None, "4", True, False, -1, 2.5, [], {}):
            with self.subTest(planned=repr(bad)):
                run = audit(device("d", check("A", "pass")))
                run["coverage"] = {"planned": bad}
                state, result = state_of(run, clause("R", ["A"]))
                self.assertEqual(state["R"], "not_checked")
                self.assertIn("rejalangan qurilmalar soni saqlanmagan yoki yaroqsiz", result["requirements"][0]["reason"])
                self.assertFalse(result["requirements"][0]["coverageComplete"])
                self.assertEqual(result["summary"]["compliant"], 0)

    def test_a_coverage_that_is_not_a_record_is_unknown_and_a_missing_one_keeps_the_plain_rule(self):
        for bad in (None, "all", 4, [], True):
            with self.subTest(coverage=repr(bad)):
                run = audit(device("d", check("A", "pass")))
                run["coverage"] = bad
                self.assertEqual(self.state(run), "not_checked")
        absent = audit(device("d", check("A", "pass")))
        del absent["coverage"]
        self.assertEqual(self.state(absent), "compliant", "an older snapshot without any coverage record is judged on the targets it lists")

    def test_a_selected_device_clause_does_not_depend_on_the_planned_count(self):
        run = audit(device("d1", check("A", "pass")), device("d2", check("A", "finding")))
        run["coverage"] = {"planned": None}
        self.assertEqual(state_of(run, clause("R", ["A"], deviceIds=["d1"]))[0]["R"], "compliant")

    def test_malformed_checks_devices_and_lists_give_unknown_and_no_error(self):
        for bad_checks in (None, "A", 5, {"A": 1}, [None, 3, "x", []]):
            with self.subTest(checks=repr(bad_checks)):
                run = audit(device("d"))
                run["devices"][0]["checks"] = bad_checks
                state, result = state_of(run, clause("R", ["A"]))
                self.assertEqual(state["R"], "not_checked")
                self.assertEqual(result["summary"]["compliant"], 0)
        for bad_devices in (None, "d", 3, {"id": "d"}, [None, "x"]):
            with self.subTest(devices=repr(bad_devices)):
                run = audit(device("d", check("A", "pass")))
                run["devices"] = bad_devices
                self.assertEqual(self.state(run), "not_checked")
        for bad_ids in (None, "A", 7, {"A": 1}):
            with self.subTest(checkIds=repr(bad_ids)):
                requirement = {"id": "R", "title": "Talab R", "checkIds": bad_ids}
                self.assertEqual(state_of(audit(device("d", check("A", "pass"))), requirement)[0]["R"], "not_checked")
        for bad_selection in ("d", 3, {"d": 1}, [None], [3, "d"], ["d", ["d"]]):
            with self.subTest(deviceIds=repr(bad_selection)):
                requirement = {"id": "R", "title": "Talab R", "checkIds": ["A"], "deviceIds": bad_selection}
                states, result = state_of(audit(device("d", check("A", "pass"))), requirement)
                self.assertEqual(states["R"], "not_checked", "an unreadable device selection is unknown: it is neither guessed as all devices nor trusted in part")
                self.assertIn("o‘qib bo‘lmaydigan", result["requirements"][0]["reason"])
                self.assertFalse(result["requirements"][0]["coverageComplete"])
        for bad_ids in (["A", 5], ["A", None], ["A", ["A"]]):
            with self.subTest(checkIds=repr(bad_ids)):
                requirement = {"id": "R", "title": "Talab R", "checkIds": bad_ids}
                self.assertEqual(state_of(audit(device("d", check("A", "pass"))), requirement)[0]["R"], "not_checked", "a partly unreadable mapping is not judged on the readable part")


class DuplicatedAndOddStoredDataTests(unittest.TestCase):
    """Duplicated evidence is never two passes, and malformed stored data is unknown (not_checked), never a pass and never an error."""

    def state(self, run, **extra):
        return state_of(run, clause("R", ["A"], **extra))[0]["R"]

    def test_two_identical_pass_records_of_one_check_on_one_device_are_not_a_pass(self):
        same = check("A", "pass", port=443, evidence={"sha256": "a" * 64})
        self.assertEqual(self.state(audit(device("d", dict(same), dict(same)))), "not_checked")
        _, result = state_of(audit(device("d", dict(same), dict(same))), clause("R", ["A"]))
        self.assertEqual(result["requirements"][0]["counts"], {"passed": 0, "failed": 0, "unknown": 2, "notApplicable": 0})
        self.assertEqual(result["summary"]["compliant"], 0)

    def test_the_same_evidence_hash_under_the_same_check_is_a_duplicate_even_when_the_record_text_differs(self):
        one = check("A", "pass", port=443, title="TLS", evidence={"sha256": "b" * 64})
        two = check("A", "pass", port=443, title="TLS (qayta)", evidence={"sha256": "b" * 64})
        self.assertEqual(self.state(audit(device("d", one, two))), "not_checked")

    def test_distinct_records_of_one_check_on_different_ports_stay_distinct_passes(self):
        https = check("A", "pass", port=443, evidence={"sha256": "c" * 64})
        alt = check("A", "pass", port=8443, evidence={"sha256": "d" * 64})
        self.assertEqual(self.state(audit(device("d", https, alt))), "compliant")

    def test_the_same_record_on_two_different_devices_is_not_a_duplicate(self):
        same = check("A", "pass", evidence={"sha256": "e" * 64})
        self.assertEqual(self.state(audit(device("d1", dict(same)), device("d2", dict(same)))), "compliant")

    def test_a_duplicate_never_hides_a_finding(self):
        bad = check("A", "finding", port=22)
        self.assertEqual(self.state(audit(device("d", dict(bad), dict(bad)))), "finding")

    def test_an_unhashable_identifier_is_unknown_not_an_error(self):
        for odd in ([], ["A"], {"A": 1}):
            with self.subTest(odd=repr(odd)):
                run = audit(device("d", {"id": odd, "outcome": "pass", "status": "pass"}, check("A", "pass")))
                self.assertEqual(self.state(run), "compliant", "the odd record is not the mapped check and is ignored")
                run = audit(device("d", {"id": odd, "outcome": "pass", "status": "pass"}))
                self.assertEqual(self.state(run), "not_checked")
                run = audit({"id": odd, "checks": [check("A", "pass")]})
                self.assertEqual(self.state(run, deviceIds=["d"]), "not_checked")
                self.assertEqual(self.state(run), "compliant")

    def test_an_unhashable_document_id_or_requirement_field_is_not_an_error(self):
        spec = {"documents": [{"id": ["x"], "name": "Noto‘g‘ri"}, {"id": "ISO", "name": "ISO"}],
                "requirements": [{"id": "R1", "title": "Talab", "checkIds": ["A"], "documentId": ["ISO"]}, {"id": "R2", "title": "Talab 2", "checkIds": ["A"], "documentId": "ISO"}]}
        result = normative.evaluate(audit(device("d", check("A", "pass"))), spec)
        self.assertEqual({item["id"]: item["status"] for item in result["requirements"]}, {"R1": "compliant", "R2": "compliant"})
        self.assertEqual([row["id"] for row in result["summary"]["documents"]], ["ISO", ""])

    def test_an_unknown_clause_type_is_unknown_not_automatic(self):
        run = audit(device("d", check("A", "pass")))
        for automation in ("robot", "", None, 5, ["auto"], {"auto": 1}, "AUTO"):
            with self.subTest(automation=repr(automation)):
                requirement = {"id": "R", "title": "Talab R", "checkIds": ["A"], "automation": automation}
                states, result = state_of(run, requirement)
                self.assertEqual(states["R"], "not_checked")
                self.assertIn("tanilmadi", result["requirements"][0]["reason"])
        self.assertEqual(state_of(run, {"id": "R", "title": "Talab R", "checkIds": ["A"], "automation": "auto"})[0]["R"], "compliant")
        self.assertEqual(state_of(run, {"id": "R", "title": "Talab R", "checkIds": ["A"]})[0]["R"], "compliant", "no automation key is the plain automatic clause")
        states, _ = state_of(run, {"id": "R", "title": "Talab R", "checkIds": ["A"], "automation": "robot", "applicable": False})
        self.assertEqual(states["R"], "not_applicable", "the organisation's own decision that a clause does not apply still counts")

    def test_a_stored_manual_assessment_that_is_not_readable_is_not_an_assessment(self):
        run = audit(device("d"))
        for manual in ("compliant", ["compliant"], 7, True, {"state": "compliant"}, {"state": "compliant", "note": ""}, {"state": "compliant", "note": 5},
                       {"state": "pass", "note": "x"}, {"state": ["compliant"], "note": "x"}, {"note": "x"}):
            with self.subTest(manual=repr(manual)):
                states, result = state_of(run, {"id": "R", "title": "Qo‘lda", "automation": "manual", "manual": manual})
                self.assertEqual(states["R"], "not_checked")
                self.assertEqual(result["summary"]["compliant"], 0)
        states, result = state_of(run, {"id": "R", "title": "Qo‘lda", "automation": "manual", "manual": {"state": "compliant", "note": "Ko‘rildi", "by": ["x"], "at": 5}})
        self.assertEqual(states["R"], "compliant")
        self.assertIn("Ko‘rildi", result["requirements"][0]["reason"])

    def test_a_snapshot_or_catalogue_that_is_not_a_record_gives_unknown_and_no_error(self):
        spec = {"requirements": [clause("R", ["A"])]}
        for odd in (None, "audit", 5, [], [{"devices": []}]):
            with self.subTest(snapshot=repr(odd)):
                result = normative.evaluate(odd, spec)
                self.assertEqual([item["status"] for item in result["requirements"]], ["not_checked"])
                self.assertEqual(result["summary"]["compliant"], 0)
        for odd in (None, "x", 5, [], {"requirements": "x", "documents": 5}):
            with self.subTest(specification=repr(odd)):
                self.assertEqual(normative.evaluate(audit(device("d", check("A", "pass"))), odd)["requirements"], [])

    def test_a_clause_whose_data_cannot_be_judged_at_all_becomes_unknown(self):
        from unittest.mock import patch
        with patch.object(normative, "_automatic", side_effect=TypeError("unhashable type")):
            result = normative.evaluate(audit(device("d", check("A", "pass"))), {"documents": [{"id": "ISO", "name": "ISO"}], "requirements": [{**clause("R", ["A"]), "documentId": "ISO"}]})
        item = result["requirements"][0]
        self.assertEqual((item["status"], item["stateLabel"], item["coverageComplete"], item["documentName"]), ("not_checked", "Tekshirilmagan", False, "ISO"))
        self.assertEqual(result["summary"]["compliant"], 0)
        self.assertIn("o‘qib bo‘lmaydigan", item["reason"])


class CoverageAndComplianceAreSeparateTests(unittest.TestCase):
    def test_the_two_numbers_are_separate_and_unknown_lowers_only_coverage(self):
        run = audit(device("d", check("A", "pass"), check("B", "pass"), check("C", "finding"), check("D", "observed")))
        _, result = state_of(run, clause("R1", ["A"]), clause("R2", ["B"]), clause("R3", ["C"]), clause("R4", ["D"]), clause("R5", ["A"], applicable=False))
        summary = result["summary"]
        self.assertEqual((summary["total"], summary["applicable"], summary["known"], summary["unknown"]), (5, 4, 3, 1))
        self.assertEqual(summary["coveragePercent"], 75.0)  # 3 of 4 applicable clauses have a known result
        self.assertEqual(summary["compliancePercent"], 66.7)  # 2 of those 3 are compliant
        self.assertEqual(result["percentage"], 66.7)
        self.assertEqual(summary["byState"], {"compliant": 2, "finding": 1, "not_checked": 1, "not_applicable": 1})

    def test_no_known_result_gives_no_percentage_instead_of_a_number(self):
        _, result = state_of(audit(device("d", check("A", "observed"))), clause("R", ["A"]))
        self.assertIsNone(result["summary"]["compliancePercent"])
        self.assertEqual(result["summary"]["coveragePercent"], 0.0)
        _, empty = state_of(audit(), )
        self.assertIsNone(empty["summary"]["coveragePercent"])
        self.assertIsNone(empty["summary"]["compliancePercent"])

    def test_automatic_manual_and_not_applicable_are_counted_apart(self):
        spec = validate_compliance({"requirements": [clause("A1", ["A"]), {"id": "M1", "title": "Qo‘lda", "automation": "manual", "manual": {"state": "compliant", "note": "Ko‘rib chiqildi"}},
                                                      {"id": "M2", "title": "Qo‘lda baholanmagan", "automation": "manual"}, clause("X", [], applicable=False)]})
        result = compliance_for(audit(device("d", check("A", "pass"))), spec)
        summary = result["summary"]
        self.assertEqual(summary["automatic"]["byState"]["compliant"], 1)
        self.assertEqual((summary["manual"]["byState"]["compliant"], summary["manual"]["byState"]["not_checked"]), (1, 1))
        self.assertEqual(summary["byState"]["not_applicable"], 1)
        statuses = {item["id"]: (item["status"], item["origin"]) for item in result["requirements"]}
        self.assertEqual(statuses["M2"], ("not_checked", "manual"))
        self.assertIn("hali kiritilmagan", next(item for item in result["requirements"] if item["id"] == "M2")["reason"])

    def test_per_document_numbers(self):
        spec = validate_compliance({"documents": DOCUMENTS, "requirements": [
            clause("I-1", ["A"], documentId="ISO", clause="A.8.1"), clause("I-2", ["B"], documentId="ISO", clause="A.8.2"), clause("C-1", ["A"], documentId="ICHKI", clause="4"),
            clause("L-1", ["A"])]})
        result = compliance_for(audit(device("d", check("A", "pass"), check("B", "observed"))), spec)
        rows = {item["id"]: item for item in result["summary"]["documents"]}
        self.assertEqual((rows["ISO"]["compliant"], rows["ISO"]["unknown"], rows["ISO"]["coveragePercent"], rows["ISO"]["compliancePercent"]), (1, 1, 50.0, 100.0))
        self.assertEqual(rows["ICHKI"]["compliancePercent"], 100.0)
        self.assertEqual(rows[""]["name"], "Hujjatga bog‘lanmagan bandlar")
        self.assertEqual(rows["ISO"]["number"], "27001")


class ManyToManyMappingTests(unittest.TestCase):
    def test_one_check_serves_clauses_of_several_documents_and_one_clause_several_checks(self):
        spec = validate_compliance({"documents": DOCUMENTS, "requirements": [
            clause("ISO-1", ["PWD", "MFA"], documentId="ISO", clause="A.5.17"), clause("ICH-1", ["PWD"], documentId="ICHKI", clause="2.1"), clause("ICH-2", ["PWD", "LOG"], documentId="ICHKI", clause="2.2")]})
        run = audit(device("d", check("PWD", "finding"), check("MFA", "pass"), check("LOG", "pass")))
        states = {item["id"]: item["status"] for item in compliance_for(run, spec)["requirements"]}
        self.assertEqual(states, {"ISO-1": "finding", "ICH-1": "finding", "ICH-2": "finding"})
        fixed = audit(device("d", check("PWD", "pass"), check("MFA", "pass"), check("LOG", "observed")))
        states = {item["id"]: item["status"] for item in compliance_for(fixed, spec)["requirements"]}
        self.assertEqual(states, {"ISO-1": "compliant", "ICH-1": "compliant", "ICH-2": "not_checked"})

    def test_mapping_pairs_are_counted_and_diffed(self):
        before = validate_compliance({"requirements": [clause("R1", ["A", "B"])]})
        after = validate_compliance({"requirements": [clause("R1", ["B", "C"]), clause("R2", ["A"])]})
        self.assertEqual(normative.counts(after), {"documents": 0, "requirements": 2, "mappings": 3})
        texts = [item["text"] for item in normative.diff_specifications(before, after)]
        self.assertIn("Bog‘lanish qo‘shildi: R1 ← C", texts)
        self.assertIn("Bog‘lanish olib tashlandi: R1 ← A", texts)
        self.assertIn("Band qo‘shildi: R2", texts)


class ValidationTests(unittest.TestCase):
    def test_a_document_has_name_number_date_version_and_scope(self):
        value = validate_compliance({"documents": [{"id": "D1", "name": "  O‘z DSt 1234  ", "number": "1234", "date": "2020-02-29", "version": "2", "scope": "Davlat tashkilotlari"}]})
        document = value["documents"][0]
        self.assertEqual((document["name"], document["number"], document["date"], document["version"], document["scope"]), ("O‘z DSt 1234", "1234", "2020-02-29", "2", "Davlat tashkilotlari"))

    def test_a_legacy_document_with_a_title_still_works(self):
        self.assertEqual(validate_compliance({"documents": [{"id": "X", "title": "Eski nom"}]})["documents"][0]["name"], "Eski nom")

    def test_bad_documents_and_references_are_refused(self):
        bad = ({"documents": [{"id": "", "name": "x"}]}, {"documents": [{"id": "D", "name": ""}]}, {"documents": [{"id": "D", "name": "x", "date": "2023-13-40"}]},
               {"documents": [{"id": "D", "name": "x", "date": "17.05.2023"}]}, {"documents": [{"id": "D", "name": "x"}, {"id": "D", "name": "y"}]},
               {"documents": [{"id": "D", "name": "x" * 301}]}, {"documents": [{"id": "D", "name": "x", "scope": "y" * 2001}]}, {"documents": [{"id": "D", "name": "x\x00"}]},
               {"documents": ["x"]}, {"documents": [{"id": "D", "name": "x", "extra": {"a": 1}}]},
               {"documents": [], "requirements": [{"id": "R", "title": "t", "documentId": "YO‘Q"}]})
        for value in bad:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate_compliance(value)

    def test_bad_requirements_are_refused(self):
        bad = ({"id": "R", "title": "t", "checkIds": ["A", "A"]}, {"id": "R", "title": "t", "automation": "robot"}, {"id": "R", "title": "t", "applicable": "no"},
               {"id": "R", "title": "t", "automation": "manual", "checkIds": ["A"]}, {"id": "R", "title": "t", "manual": {"state": "compliant", "note": "x"}},
               {"id": "R", "title": "t", "automation": "manual", "manual": {"state": "compliant", "note": ""}},
               {"id": "R", "title": "t", "automation": "manual", "manual": {"state": "observed", "note": "x"}}, {"id": "R", "title": "t", "clause": "c" * 61})
        for value in bad:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate_compliance({"requirements": [value]})
        with self.assertRaises(ValueError):
            validate_compliance({"requirements": [{"id": "R", "title": "a"}, {"id": "R", "title": "b"}]})

    def test_manual_authorship_is_stamped_by_the_server_not_the_client(self):
        previous = {"requirements": [], "version": 1}
        forged = validate_compliance({"requirements": [{"id": "M", "title": "t", "automation": "manual", "manual": {"state": "compliant", "note": "n", "by": "boshqa", "at": "2001-01-01"}}]})
        stamped = normative.stamp_manual(previous, forged, "auditor1", "2026-12-10T10:00:00Z")
        self.assertEqual(stamped["requirements"][0]["manual"]["by"], "auditor1")
        self.assertEqual(stamped["requirements"][0]["manual"]["at"], "2026-12-10T10:00:00Z")
        again = validate_compliance({"requirements": [{"id": "M", "title": "t", "automation": "manual", "manual": {"state": "compliant", "note": "n", "by": "soxta", "at": "1999-01-01"}}]})
        kept = normative.stamp_manual(stamped, again, "admin", "2027-01-01T00:00:00Z")
        self.assertEqual((kept["requirements"][0]["manual"]["by"], kept["requirements"][0]["manual"]["at"]), ("auditor1", "2026-12-10T10:00:00Z"))
        changed = validate_compliance({"requirements": [{"id": "M", "title": "t", "automation": "manual", "manual": {"state": "finding", "note": "n"}}]})
        renewed = normative.stamp_manual(stamped, changed, "admin", "2027-01-01T00:00:00Z")
        self.assertEqual(renewed["requirements"][0]["manual"]["by"], "admin")


class EnrichStoresTheCatalogueUsedTests(unittest.TestCase):
    def test_an_audit_remembers_which_catalogue_version_judged_it(self):
        spec = {**validate_compliance({"documents": DOCUMENTS, "requirements": [clause("R", ["A"], documentId="ISO")]}), "version": 4}
        result = enrich(audit(device("d", check("A", "pass"))), {"compliance": spec})
        self.assertEqual(result["complianceUsed"]["version"], 4)
        self.assertEqual(result["complianceUsed"]["sha256"], normative.spec_sha256(spec))
        self.assertEqual(result["compliance"]["requirements"][0]["status"], "compliant")
        self.assertEqual(result["compliance"]["requirements"][0]["documentName"], "ISO/IEC 27001")


class CatalogueApiTests(SettingsApiCase):
    def save(self, requirements, documents=None, reason=None):
        body = {"documents": documents or [], "requirements": requirements}
        if reason:
            body["changeReason"] = reason
        return self.put("/api/compliance", body)

    def test_every_save_is_the_next_immutable_version_with_its_changes(self):
        first = self.save([clause("R1", ["A"])], DOCUMENTS, reason="Birinchi tahrir")
        self.assertEqual(first.status_code, 200, first.text)
        second = self.save([clause("R1", ["A", "B"]), clause("R2", ["C"])], DOCUMENTS, reason="Ikkinchi tahrir")
        self.assertEqual(second.json()["version"], first.json()["version"] + 1)
        versions = self.get("/api/compliance/versions").json()["items"]
        self.assertEqual([item["version"] for item in versions[:2]], [second.json()["version"], first.json()["version"]])
        self.assertTrue(versions[0]["current"])
        self.assertEqual(versions[0]["by"], "admin")
        record = self.get(f"/api/compliance/versions/{second.json()['version']}").json()
        texts = [item["text"] for item in record["changes"]]
        self.assertIn("Bog‘lanish qo‘shildi: R1 ← B", texts)
        self.assertIn("Band qo‘shildi: R2", texts)
        self.assertEqual(record["reason"], "Ikkinchi tahrir")
        old = self.get(f"/api/compliance/versions/{first.json()['version']}").json()
        self.assertEqual([item["checkIds"] for item in old["specification"]["requirements"]], [["A"]])  # the old version stays as it was
        events = [event for event in self.store.list_events() if event["action"] == "normative.version.created"]
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["details"]["sha256"], record["sha256"])
        self.assertTrue(self.store.verify_log()["valid"])

    def test_the_first_save_keeps_the_default_catalogue_as_its_own_version(self):
        self.save([clause("R1", ["A"])])
        versions = self.get("/api/compliance/versions").json()["items"]
        self.assertEqual([item["kind"] for item in versions], ["saved", "default"])
        self.assertIsNone(versions[1]["by"])  # nobody is named for a version nobody saved
        self.assertEqual(self.get("/api/compliance/versions/999").status_code, 404)

    def test_only_an_administrator_saves_and_everyone_reads(self):
        self.save([clause("R1", ["A"])])
        self.login_as("auditor1", "auditor")
        self.assertEqual(self.save([clause("R9", ["A"])]).status_code, 403)
        self.assertEqual(self.get("/api/compliance").status_code, 200)
        self.assertEqual(self.get("/api/compliance/versions").status_code, 200)

    def test_manual_assessment_author_comes_from_the_session(self):
        manual = {"id": "M1", "title": "Qo‘lda", "automation": "manual", "manual": {"state": "compliant", "note": "Tekshirildi", "by": "soxta", "at": "1999-01-01"}}
        saved = self.save([manual]).json()["requirements"][0]["manual"]
        self.assertEqual(saved["by"], "admin")
        self.assertNotEqual(saved["at"], "1999-01-01")

    def test_a_bad_catalogue_is_refused_and_nothing_is_stored(self):
        before = self.get("/api/compliance/versions").json()["items"]
        self.assertEqual(self.save([clause("R1", ["A"], documentId="YO‘Q")]).status_code, 400)
        self.assertEqual(self.get("/api/compliance/versions").json()["items"], before)

    def test_an_audit_can_be_recomputed_against_another_version_without_changing_it(self):
        run = self.import_run()
        stored = self.store.get_run(run["auditId"])
        digest = stored["snapshotIntegrity"]["sha256"]
        version = self.save([clause("R1", ["A"])]).json()["version"]
        view = self.get(f"/api/audits/{run['auditId']}/compliance?version={version}").json()
        self.assertTrue(view["recomputed"])
        self.assertEqual(view["requirements"][0]["status"], "not_checked")
        self.assertEqual(view["version"], version)
        as_judged = self.get(f"/api/audits/{run['auditId']}/compliance").json()
        self.assertFalse(as_judged["recomputed"])
        self.assertEqual(self.store.get_run(run["auditId"])["snapshotIntegrity"]["sha256"], digest)
        self.assertEqual(self.get(f"/api/audits/{run['auditId']}/compliance?version=999").status_code, 404)

    def test_the_report_uses_the_chosen_catalogue_version_and_refuses_a_bad_one_in_uzbek(self):
        run = self.import_run()
        base = f"/api/audits/{run['auditId']}/report?format=html&type=compliance"
        version = self.save([clause("R-versiya", ["A"])]).json()["version"]
        ok = self.get(f"{base}&complianceVersion={version}")
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertIn("R-versiya", ok.text)
        for bad in ("abc", "0", "-1", "1.5", "%20", "1e3", "99999999", "٣"):
            with self.subTest(complianceVersion=bad):
                response = self.get(f"{base}&complianceVersion={bad}")
                self.assertEqual(response.status_code, 400, response.text)
                self.assertEqual(response.json()["code"], "invalid_input")
                self.assertIn("Normativ katalog", response.json()["detail"])
        missing = self.get(f"{base}&complianceVersion=999")
        self.assertEqual(missing.status_code, 400)
        self.assertIn("bunday versiyasi yo‘q", missing.json()["detail"])


if __name__ == "__main__":
    unittest.main()
