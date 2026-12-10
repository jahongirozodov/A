"""REP-06: new, fixed, persisting, reappeared; only comparable audits; absence is never proof of a fix."""
from __future__ import annotations

from copy import deepcopy
import unittest

from backend.arkon.audit_comparison import CATEGORIES, compare, previous_comparable, refusal
from backend.tests.test_vuln_history import run_of, web_check, web_finding
from backend.tests.test_vuln_records import candidate, finding, snapshot


def rows(result, category=None):
    return [row for row in result["rows"] if category is None or row["category"] == category]


def vulnerable(ident, started, label="b"):
    return run_of(ident, started, [web_check("finding", label)], [web_finding(label)])


def clean(ident, started, label="p"):
    return run_of(ident, started, [web_check("pass", label)])


class CategoryTests(unittest.TestCase):
    def test_persisting_new_fixed_and_reappeared_are_told_apart(self):
        a1, a2, a3 = vulnerable("a1", "2026-01-01", "x1"), clean("a2", "2026-02-01", "p2"), vulnerable("a3", "2026-03-01", "x3")
        pool = [a1, a2, a3]
        fixed = compare(a1, a2, pool)
        self.assertEqual([row["category"] for row in fixed["rows"]], ["fixed"])
        self.assertIn("yopilgan", fixed["rows"][0]["reason"])
        reappeared = compare(a2, a3, pool)
        self.assertEqual([row["category"] for row in reappeared["rows"]], ["reappeared"])
        self.assertIn("a1", reappeared["rows"][0]["reason"])
        self.assertEqual(reappeared["rows"][0]["seenBefore"][0]["auditId"], "a1")
        persisting = compare(a1, a3, pool)
        self.assertEqual([row["category"] for row in persisting["rows"]], ["persisting"])
        brand_new = compare(clean("b1", "2026-01-01"), vulnerable("b2", "2026-02-01"), [])
        self.assertEqual([row["category"] for row in brand_new["rows"]], ["new"])
        self.assertEqual(brand_new["counts"], {"new": 1, "fixed": 0, "persisting": 0, "reappeared": 0, "not_observed": 0})

    def test_absence_without_proof_is_not_a_fix(self):
        older, newer = vulnerable("a1", "2026-01-01"), run_of("a2", "2026-02-01")
        result = compare(older, newer, [older, newer])
        self.assertEqual([row["category"] for row in result["rows"]], ["not_observed"])
        self.assertEqual(result["counts"]["fixed"], 0)
        self.assertIn("qayta bajarilmadi", result["rows"][0]["reason"])
        self.assertEqual(result["rows"][0]["categoryLabel"], "Kuzatilmadi (tuzatilgani isbotlanmagan)")

    def test_a_pass_that_is_not_valid_evidence_is_not_a_fix(self):
        older = vulnerable("a1", "2026-01-01")
        for bad in ({"sha256": "short"}, {"method": "x", "details": {"truncated": True}, "sha256": "a" * 64}):
            newer = run_of("a2", "2026-02-01", [{**web_check("pass", "p"), "evidence": bad}])
            self.assertEqual([row["category"] for row in compare(older, newer, [older, newer])["rows"]], ["not_observed"])

    def test_a_device_the_newer_audit_did_not_reach_is_not_a_fix(self):
        older = vulnerable("a1", "2026-01-01")
        newer = run_of("a2", "2026-02-01")
        newer["devices"] = []
        result = compare(older, newer, [older, newer])
        self.assertEqual([row["category"] for row in result["rows"]], ["not_observed"])
        self.assertIn("kuzatilmagan", result["rows"][0]["reason"])
        self.assertTrue(any("kuzatilmagan" in note for note in result["differences"]))

    def test_a_partial_newer_audit_cannot_prove_anything(self):
        older, newer = vulnerable("a1", "2026-01-01"), run_of("a2", "2026-02-01", status="stopped")
        newer["partial"] = True
        result = compare(older, newer, [older, newer])
        self.assertEqual([row["category"] for row in result["rows"]], ["not_observed"])
        self.assertIn("qisman", result["rows"][0]["reason"])
        self.assertTrue(any("qisman" in note for note in result["differences"]))

    def test_a_retest_that_closed_the_finding_is_proof_of_a_fix(self):
        older = vulnerable("a1", "2026-01-01")
        record_id = None
        from backend.arkon.vuln_records import build_records
        record_id = next(iter(build_records(older)))["workflowId"]
        older["findingWorkflow"] = {record_id: {"findingId": record_id, "auditId": "a1", "status": "resolved", "history": [], "retests": [
            {"id": "rt-1", "at": "2026-01-15T10:00:00Z", "by": "auditor1", "outcome": "closed", "reason": "Qayta tekshirildi", "sources": [{"checks": [{"id": "WEB-05", "evidenceSha256": "c" * 64}]}]}]}}
        newer = run_of("a2", "2026-02-01")
        result = compare(older, newer, [older, newer])
        self.assertEqual([row["category"] for row in result["rows"]], ["fixed"], result["rows"])

    def test_candidates_are_counted_apart_from_findings(self):
        older = run_of("a1", "2026-01-01", advisories=[candidate("CVE-2026-1000")])
        newer = run_of("a2", "2026-02-01", findings=[web_finding()], checks=[web_check("finding")], advisories=[candidate("CVE-2026-1000")])
        result = compare(older, newer, [older, newer])
        self.assertEqual((result["counts"]["persisting"], result["candidateCounts"]["persisting"]), (0, 1))
        self.assertEqual((result["counts"]["new"], result["candidateCounts"]["new"]), (1, 0))
        self.assertTrue(next(row for row in result["rows"] if row["category"] == "persisting")["candidateOnly"])

    def test_a_severity_change_of_a_persisting_record_is_shown(self):
        older = run_of("a1", "2026-01-01", [web_check("finding")], [finding(code="WEB-HEADERS", port=80, severity="Past", label="x")])
        newer = run_of("a2", "2026-02-01", [web_check("finding")], [finding(code="WEB-HEADERS", port=80, severity="Yuqori", label="y")])
        row = rows(compare(older, newer, [older, newer]), "persisting")[0]
        self.assertEqual((row["previousSeverity"], row["currentSeverity"], row["severityChange"]), ("Past", "Yuqori", "oshdi"))

    def test_every_category_is_named_in_plain_uzbek(self):
        self.assertEqual(CATEGORIES, ("new", "fixed", "persisting", "reappeared", "not_observed"))
        from backend.arkon.audit_comparison import LABELS
        self.assertEqual([LABELS[name] for name in CATEGORIES[:4]], ["Yangi", "Tuzatilgan", "Saqlanib qolgan", "Qayta paydo bo‘lgan"])


class ComparabilityTests(unittest.TestCase):
    def test_sample_data_neighbour_captures_and_mixed_origins_are_refused(self):
        live = vulnerable("a1", "2026-01-01")
        demo = {**run_of("d1", "2026-02-01"), "demo": True}
        imported = {**run_of("i1", "2026-02-01"), "source": "import"}
        neighbour = run_of("neighbor-abc", "2026-02-01")
        for other in (demo, imported, neighbour):
            with self.subTest(other=other["auditId"]):
                self.assertIsNotNone(refusal(live, other))
                with self.assertRaises(ValueError):
                    compare(live, other, [live, other])
        self.assertIn("kelib chiqishdagi", refusal(live, imported))

    def test_an_audit_is_not_compared_with_itself_or_with_a_later_one(self):
        a1, a2 = vulnerable("a1", "2026-01-01"), vulnerable("a2", "2026-02-01")
        self.assertIsNotNone(refusal(a1, a1))
        self.assertIn("oldin boshlangan", refusal(a2, a1))

    def test_differences_are_stated_when_scope_or_algorithm_differ(self):
        a1, a2 = vulnerable("a1", "2026-01-01"), vulnerable("a2", "2026-02-01")
        a1.update(scope="192.0.2.0/24", risk={"counts": {"Yuqori": 1}, "highest": "Yuqori", "algorithm": {"id": "arkon-matrix-1.0"}})
        a2.update(scope="198.51.100.0/24", risk={"counts": {"Yuqori": 2}, "highest": "Yuqori", "algorithm": {"id": "arkon-matrix-2.0"}})
        result = compare(a1, a2, [a1, a2])
        text = " ".join(result["differences"])
        self.assertFalse(result["sameScope"])
        self.assertIn("Qamrov (scope) farq qiladi", text)
        self.assertIn("algoritmi farq qiladi", text)
        self.assertFalse(result["trend"]["comparable"])
        self.assertIsNone(result["trend"]["delta"])

    def test_same_scope_and_algorithm_give_a_trend_from_stored_numbers(self):
        a1, a2 = vulnerable("a1", "2026-01-01"), vulnerable("a2", "2026-02-01")
        for run, high in ((a1, 3), (a2, 1)):
            run.update(scope="192.0.2.0/24", risk={"counts": {"Yuqori": high}, "highest": "Yuqori", "algorithm": {"id": "arkon-matrix-2.0"}})
        result = compare(a1, a2, [a1, a2])
        self.assertTrue(result["sameScope"])
        self.assertTrue(result["trend"]["comparable"])
        self.assertEqual(result["trend"]["delta"]["Yuqori"], -2)

    def test_previous_comparable_needs_same_origin_scope_and_a_finished_audit(self):
        newer = vulnerable("a3", "2026-03-01")
        newer["scope"] = "192.0.2.0/24"
        same = {**clean("a1", "2026-01-01"), "scope": "192.0.2.0/24"}
        other_scope = {**clean("a2", "2026-02-01"), "scope": "198.51.100.0/24"}
        unfinished = {**clean("a2b", "2026-02-15"), "scope": "192.0.2.0/24", "complete": False, "resultStatus": "stopped"}
        imported = {**clean("a2c", "2026-02-20"), "scope": "192.0.2.0/24", "source": "import"}
        self.assertEqual(previous_comparable(newer, [same, other_scope, unfinished, imported, newer])["auditId"], "a1")
        self.assertIsNone(previous_comparable(newer, [other_scope, unfinished, imported]))
        self.assertIsNone(previous_comparable({**newer, "demo": True}, [same]))


if __name__ == "__main__":
    unittest.main()
