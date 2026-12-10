"""REP-07: the remediation plan: owner, priority, due date (operator's or the SET-14 suggestion), status; nothing is invented."""
from __future__ import annotations

import unittest

from arkon.remediation_plan import COLUMNS, build_plan, table_rows
from arkon.risk_inputs import build_inputs
from arkon.risk_reassess import current_view
from arkon.risk_register import build_register
from arkon.vuln_records import apply_workflow
from backend.tests.risk_fixtures import CVE, NOW, candidate, enriched, finding, scores, snapshot, when

EMPTY = build_inputs([], [])


def audit(workflow=None, findings=None, candidates=None, **kwargs):
    findings = findings if findings is not None else [finding("f-open", "Yuqori", checkId="WIN-A", recommendation="Parol siyosatini qattiqlashtiring."),
                                                        finding("f-prog", "O‘rta", checkId="WIN-B"), finding("f-done", "Yuqori", checkId="WIN-D")]
    run = enriched(snapshot(findings, candidates or [], **kwargs), {}, EMPTY)
    workflow = workflow or {}
    run["findingWorkflow"] = workflow
    run["vulnerabilities"] = apply_workflow(run["vulnerabilities"], workflow)
    return run


def plan_of(run):
    view = current_view(run, {}, EMPTY, now=NOW)
    return build_plan(run, build_register(run, view, [], now=NOW), now=NOW)


def row_of(plan, title):
    return next(row for row in plan["rows"] if row["title"] == title)


class PlanFieldTests(unittest.TestCase):
    def test_each_row_has_owner_priority_due_date_and_status(self):
        workflow = {"f-prog": {"status": "remediation", "owner": "Aziz", "dueDate": when(5), "history": []}}
        plan = plan_of(audit(workflow))
        row = row_of(plan, "Sinov topilmasi f-prog")
        self.assertEqual((row["owner"], row["ownerMissing"], row["dueDate"], row["dueSource"], row["status"]), ("Aziz", False, when(5), "operator", "in_progress"))
        self.assertIn(row["priority"], {"P0", "P1", "P2", "P3"})
        self.assertIn(row["level"], {"Past", "O‘rta", "Yuqori", "Kritik"})
        self.assertEqual(row["overdue"], False)
        self.assertEqual(len(table_rows(plan)[0]), len(COLUMNS))

    def test_missing_owner_is_shown_as_missing_and_counted(self):
        plan = plan_of(audit())
        row = row_of(plan, "Sinov topilmasi f-open")
        self.assertEqual((row["owner"], row["ownerMissing"]), (None, True))
        self.assertGreaterEqual(plan["summary"]["ownerMissing"], 1)
        self.assertEqual({r[7] for r in table_rows(plan) if r[5] == "Sinov topilmasi f-open"}, {"Tayinlanmagan"})

    def test_policy_due_date_is_a_labelled_suggestion_not_an_operator_commitment(self):
        plan = plan_of(audit())
        row = row_of(plan, "Sinov topilmasi f-open")
        self.assertEqual(row["dueSource"], "policy")
        self.assertIn("tavsiya", row["dueSourceLabel"])
        self.assertIsNotNone(row["dueDate"])
        self.assertEqual(plan["summary"]["operatorDue"], 0)
        self.assertGreaterEqual(plan["summary"]["suggestedDue"], 1)

    def test_overdue_comes_only_from_a_real_due_date(self):
        workflow = {"f-open": {"status": "remediation", "owner": "Aziz", "dueDate": when(-3), "history": []}}
        plan = plan_of(audit(workflow))
        self.assertTrue(row_of(plan, "Sinov topilmasi f-open")["overdue"])
        self.assertGreaterEqual(plan["summary"]["overdue"], 1)

    def test_recommendation_is_used_and_missing_one_is_said_so(self):
        plan = plan_of(audit())
        self.assertEqual(row_of(plan, "Sinov topilmasi f-open")["steps"], "Parol siyosatini qattiqlashtiring.")
        self.assertIn("Tavsiya kiritilmagan", row_of(plan, "Sinov topilmasi f-prog")["steps"])

    def test_resolved_record_keeps_its_status_and_is_not_open(self):
        workflow = {"f-done": {"status": "resolved", "owner": "Aziz", "history": []}}
        plan = plan_of(audit(workflow))
        row = row_of(plan, "Sinov topilmasi f-done")
        self.assertEqual(row["status"], "resolved")
        self.assertIsNot(row["overdue"], True)
        self.assertLess(plan["summary"]["open"], plan["summary"]["total"])

    def test_candidate_is_a_verification_task_never_a_confirmed_fix(self):
        run = audit(findings=[], candidates=[candidate(scores())])
        plan = plan_of(run)
        rows = [row for row in plan["rows"] if row["kind"] == "candidate"]
        self.assertTrue(rows)
        self.assertEqual(plan["summary"]["candidates"], len(rows))
        self.assertEqual(plan["summary"]["findings"], 0)
        self.assertIn("tasdiqlanmagan", rows[0]["steps"])
        self.assertEqual({r[6] for r in table_rows(plan)}, {"Nomzod (tasdiqlanmagan)"})

    def test_plan_is_ordered_by_level_and_stores_nothing(self):
        run = audit(findings=[finding("f-low", "Past", checkId="WIN-L"), finding("f-crit", "Kritik", checkId="WIN-C")])
        before = repr(run)
        plan = plan_of(run)
        self.assertEqual(plan["rows"][0]["title"], "Sinov topilmasi f-crit")
        self.assertEqual(repr(run), before)
        self.assertIn("operator", plan["note"])


if __name__ == "__main__":
    unittest.main()
