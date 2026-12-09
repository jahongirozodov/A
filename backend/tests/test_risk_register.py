"""RISK-14 (risk register) and RISK-15 (risk history): views over stored audits, workflow and mitigation records."""
from copy import deepcopy
import unittest

from arkon.risk_inputs import build_inputs
from arkon.risk_reassess import current_view
from arkon.risk_register import COLUMNS, STATUS_LABELS, build_register, build_risk_history, mitigations_by_record, register_rows
from arkon.vuln_records import apply_workflow
from backend.tests.risk_fixtures import CVE, NOW, OTHER_CVE, asset_of, candidate, criticality, device, enriched, finding, inputs, mitigation, scores, snapshot, when

EMPTY = build_inputs([], [])
SERVER = asset_of()


def history_of(record_state, *, actor="admin", **extra):
    return {"history": [{"at": when(-1), "actor": actor, "changes": {"status": record_state}}], "status": record_state, **extra}


def audit(workflow=None, operator=EMPTY, **kwargs):
    """A stored audit with five findings (and a candidate) plus the workflow overlay the API adds when it is read."""
    findings = [finding("f-open", "Yuqori", checkId="WIN-A"), finding("f-prog", "O‘rta", checkId="WIN-B"), finding("f-acc", "Kritik", checkId="WIN-C"),
                finding("f-done", "Yuqori", checkId="WIN-D"), finding("f-mit", "Yuqori", checkId="WIN-E", cve=CVE)]
    candidates = [candidate(scores(kev=True)), candidate(scores(OTHER_CVE, kev=False, epss=0.3), ident="cand-2", cve=OTHER_CVE)]
    run = enriched(snapshot(findings, candidates, **kwargs), {}, operator)
    workflow = workflow or {}
    run["findingWorkflow"] = workflow
    run["vulnerabilities"] = apply_workflow(run["vulnerabilities"], workflow)
    return run


def register(run, mitigations=(), operator=None, now=NOW):
    view = current_view(run, {}, operator or EMPTY, now=now)
    return build_register(run, view, list(mitigations), now=now), view


def by_title(result):
    return {item["title"]: item for item in result["items"]}


class RegisterTests(unittest.TestCase):
    def test_each_record_has_owner_due_date_status_and_a_current_risk(self):
        workflow = {"f-prog": {"status": "remediation", "owner": "Aziz", "dueDate": when(5), "history": []}}
        result, _view = register(audit(workflow))
        item = by_title(result)["Sinov topilmasi f-prog"]
        self.assertEqual((item["status"], item["workflowStatus"], item["owner"], item["ownerMissing"]), ("in_progress", "remediation", "Aziz", False))
        self.assertEqual((item["dueDate"], item["overdue"]), (when(5), False))
        self.assertIn(item["risk"]["level"], {"Past", "O‘rta", "Yuqori", "Kritik"})
        self.assertEqual(item["riskBasis"], "current")
        self.assertTrue(item["factors"])
        self.assertEqual(result["summary"]["total"], len(result["items"]))

    def test_a_missing_owner_or_due_date_is_shown_as_missing_and_never_invented(self):
        result, _view = register(audit())
        item = by_title(result)["Sinov topilmasi f-open"]
        self.assertEqual((item["owner"], item["ownerMissing"], item["dueDate"], item["overdue"]), (None, True, None, False))
        self.assertIsNotNone(item["recommendedDays"], "the policy period is a recommendation, not a due date")
        rows = {row[2]: row for row in register_rows(result)}
        row = rows["Sinov topilmasi f-open"]
        self.assertEqual((row[9], row[10]), ("tayinlanmagan", "belgilanmagan"))
        self.assertEqual(len(row), len(COLUMNS))

    def test_a_late_open_item_is_overdue_and_a_late_closed_or_unparseable_one_is_not_counted(self):
        workflow = {"f-open": {"status": "discovered", "dueDate": when(-3), "history": []},
                    "f-done": {"status": "resolved", "dueDate": when(-3), "evidence": "retest", "history": []},
                    "f-prog": {"status": "remediation", "dueDate": "ertaga", "history": []}}
        result, _view = register(audit(workflow))
        items = by_title(result)
        self.assertIs(items["Sinov topilmasi f-open"]["overdue"], True)
        self.assertIs(items["Sinov topilmasi f-done"]["overdue"], False)
        self.assertIsNone(items["Sinov topilmasi f-prog"]["overdue"])
        self.assertEqual(result["summary"]["overdue"], 1)
        row = {r[2]: r for r in register_rows(result)}["Sinov topilmasi f-prog"]
        self.assertEqual(row[11], "Sana noto‘g‘ri")

    def test_accepted_resolved_false_positive_and_expired_acceptance_are_told_apart(self):
        workflow = {"f-acc": {"status": "risk_accepted", "note": "Biznes qarori", "riskExpiresAt": when(30), **history_of("risk_accepted", actor="boss")},
                    "f-done": {"status": "resolved", "evidence": "Qayta tekshiruv", "history": []},
                    "f-prog": {"status": "false_positive", "falsePositive": {"reason": "Noto‘g‘ri aniqlash sababi", "by": "a", "at": when(-1)}, "history": []},
                    "f-open": {"status": "risk_accepted", "note": "Muddat o‘tgan", "riskExpiresAt": when(-1), **history_of("risk_accepted")}}
        result, _view = register(audit(workflow))
        items = by_title(result)
        self.assertEqual(items["Sinov topilmasi f-acc"]["status"], "accepted")
        self.assertEqual(items["Sinov topilmasi f-acc"]["accepted"]["by"], "boss")
        self.assertEqual(items["Sinov topilmasi f-done"]["status"], "resolved")
        self.assertEqual(items["Sinov topilmasi f-prog"]["status"], "false_positive")
        expired = items["Sinov topilmasi f-open"]
        self.assertEqual(expired["status"], "accepted_expired")
        self.assertTrue(expired["accepted"]["expired"])
        self.assertEqual(result["summary"]["byStatus"]["accepted"], 1)
        self.assertEqual(sum(result["summary"]["byStatus"].values()), result["summary"]["total"])
        self.assertGreaterEqual(sum(result["summary"]["openByLevel"].values()), 2, "an expired acceptance counts as open again")

    def test_a_mitigated_item_shows_the_level_it_has_and_the_level_without_the_mitigation(self):
        run = audit()
        record = next(item for item in run["vulnerabilities"] if item["title"] == "Sinov topilmasi f-mit")
        stored = [mitigation(record["id"], expires=10)]
        result, _view = register(run, stored, inputs(mitigations=stored))
        item = by_title(result)["Sinov topilmasi f-mit"]
        self.assertEqual(item["status"], "mitigated")
        self.assertTrue(item["risk"]["mitigated"])
        self.assertNotEqual(item["risk"]["level"], item["risk"]["unmitigatedLevel"])
        self.assertEqual(item["mitigations"][0]["state"], "active")
        row = {r[2]: r for r in register_rows(result)}["Sinov topilmasi f-mit"]
        self.assertEqual(row[5], item["risk"]["unmitigatedLevel"])
        self.assertIn("dalil:", row[13])
        self.assertEqual(result["summary"]["mitigated"], 1)
        self.assertEqual((item["statusLabel"], item["levelLowered"], result["summary"]["mitigatedLowered"]), ("Himoya chorasi bilan pasaytirilgan", True, 1))
        # a mitigated item is still an unresolved risk: it stays in the open counts, at the level it has now
        unmitigated, _view = register(run)
        self.assertEqual(sum(result["summary"]["openByLevel"].values()), sum(unmitigated["summary"]["openByLevel"].values()))
        self.assertEqual(result["summary"]["openByLevel"][item["risk"]["level"]] - unmitigated["summary"]["openByLevel"][item["risk"]["level"]], 1)
        self.assertEqual(result["summary"]["openByLevel"][item["risk"]["unmitigatedLevel"]] - unmitigated["summary"]["openByLevel"][item["risk"]["unmitigatedLevel"]], -1)
        self.assertEqual(result["items"][[row["recordId"] for row in result["items"]].index(item["recordId"])]["status"], "mitigated")

    def test_a_mitigation_that_did_not_change_the_level_is_not_called_a_reduction(self):
        low = enriched(snapshot([finding("f-low", "Past", checkId="WIN-L")], []), {}, EMPTY)
        low["findingWorkflow"] = {}
        low["vulnerabilities"] = apply_workflow(low["vulnerabilities"], {})
        record = next(item for item in low["vulnerabilities"] if item["title"] == "Sinov topilmasi f-low")
        stored = [mitigation(record["id"], expires=10)]
        result, _view = register(low, stored, inputs(mitigations=stored))
        item = by_title(result)["Sinov topilmasi f-low"]
        self.assertEqual(item["status"], "mitigated")
        self.assertEqual(item["risk"]["level"], item["risk"]["unmitigatedLevel"], "already the lowest level: the mitigation could not lower it")
        self.assertFalse(item["levelLowered"])
        self.assertEqual(item["statusLabel"], "Himoya chorasi amalda, daraja o‘zgarmagan")
        self.assertEqual((result["summary"]["mitigated"], result["summary"]["mitigatedLowered"]), (1, 0))
        self.assertEqual(result["summary"]["openByLevel"][item["risk"]["level"]], 1, "still counted as an unresolved risk")
        self.assertEqual(STATUS_LABELS["mitigated"], "Himoya chorasi amalda")

    def test_an_expired_or_revoked_mitigation_leaves_the_item_open_at_its_full_level(self):
        run = audit()
        record = next(item for item in run["vulnerabilities"] if item["title"] == "Sinov topilmasi f-mit")
        for stored in ([mitigation(record["id"], created=-30, expires=-1)], [mitigation(record["id"], revoked=-0.5)]):
            result, _view = register(run, stored, inputs(mitigations=stored))
            item = by_title(result)["Sinov topilmasi f-mit"]
            self.assertEqual(item["status"], "open")
            self.assertFalse(item["risk"]["mitigated"])
            self.assertEqual(item["risk"]["level"], item["risk"]["unmitigatedLevel"])
            self.assertIn(item["mitigations"][0]["state"], {"expired", "revoked"})

    def test_candidates_are_listed_as_candidates_and_counted_apart_from_findings(self):
        result, _view = register(audit())
        candidates = [item for item in result["items"] if item["candidateOnly"]]
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["kind"], "candidate")
        self.assertEqual((result["summary"]["findings"], result["summary"]["candidates"]), (5, 1))
        rows = [row for row in register_rows(result) if row[3] == "Nomzod (tasdiqlanmagan)"]
        self.assertEqual(len(rows), 1)

    def test_the_register_names_the_audit_its_origin_and_when_it_was_judged(self):
        result, view = register(audit())
        self.assertEqual((result["audit"]["auditId"], result["audit"]["origin"]), ("audit-1", "live"))
        self.assertEqual(result["asOf"], "2026-06-01T12:00:00Z")
        self.assertEqual(result["algorithm"], view["algorithm"])
        self.assertIn("tuzatilganini isbotlamaydi", result["note"])
        imported = audit()
        imported["source"] = "import"
        self.assertEqual(register(imported)[0]["audit"]["origin"], "import")

    def test_the_stored_assessment_is_used_when_no_current_view_is_given(self):
        run = audit()
        result = build_register(run, None, [], now=NOW)
        self.assertTrue(result["items"])
        self.assertTrue(all(item["riskBasis"] == "stored" for item in result["items"] if item["risk"]))

    def test_sorting_puts_open_and_critical_first_and_closed_last(self):
        workflow = {"f-done": {"status": "resolved", "evidence": "x", "history": []}}
        result, _view = register(audit(workflow))
        statuses = [item["status"] for item in result["items"]]
        self.assertEqual(statuses[-1], "resolved")
        open_levels = [item["risk"]["level"] for item in result["items"] if item["status"] in {"open", "in_progress"}]
        order = ["Past", "O‘rta", "Yuqori", "Kritik"]
        self.assertEqual(open_levels, sorted(open_levels, key=order.index, reverse=True))

    def test_every_status_has_an_uzbek_label_and_the_mitigation_map_lists_only_known_records(self):
        self.assertEqual(set(STATUS_LABELS), {"open", "in_progress", "mitigated", "accepted", "accepted_expired", "resolved", "false_positive"})
        run = audit()
        record_id = run["vulnerabilities"][0]["id"]
        found = mitigations_by_record(run, [mitigation(record_id), mitigation("vuln-boshqa", ident="mit-2"), "buzilgan"], when(0))
        self.assertEqual(list(found), [record_id])


def live(ident, started, risk_counts, **extra):
    findings = [finding(f"{ident}-{n}", "Yuqori", checkId=f"WIN-{n}") for n in range(sum(risk_counts.values()) or 1)]
    run = enriched(snapshot(findings if sum(risk_counts.values()) else [], auditId=ident, startedAt=started, finishedAt=started, **extra), {}, EMPTY)
    return run


class HistoryTests(unittest.TestCase):
    def test_each_origin_is_its_own_series_and_demo_and_neighbour_captures_are_left_out(self):
        runs = [live("a1", when(-30), {"x": 1}), live("a2", when(-20), {"x": 2}), {**live("imp", when(-25), {"x": 1}), "source": "import"},
                {**live("demo", when(-10), {"x": 1}), "demo": True, "source": "demo"}, {**live("neighbor-1", when(-5), {"x": 1}), "source": "neighbor_cache"}]
        result = build_risk_history(runs)
        self.assertEqual([point["auditId"] for point in result["series"]["live"]], ["a1", "a2"])
        self.assertEqual([point["auditId"] for point in result["series"]["import"]], ["imp"])
        self.assertEqual(result["series"]["offline_config"], [])
        self.assertEqual((result["audits"], result["excluded"]["demo"]), (3, 1))
        self.assertNotIn("demo", str(result["series"]))

    def test_a_point_carries_the_stored_counts_algorithm_and_partial_flag_and_nothing_is_recomputed(self):
        run = live("a1", when(-30), {"x": 2})
        run["risk"]["counts"] = {"Past": 0, "O‘rta": 0, "Yuqori": 7, "Kritik": 0}  # what the audit stored is what the history shows
        run["partial"], run["complete"] = True, False
        point = build_risk_history([run])["series"]["live"][0]
        self.assertEqual(point["counts"]["Yuqori"], 7)
        self.assertEqual((point["algorithm"], point["partial"]), (run["risk"]["algorithm"]["id"], True))

    def test_a_device_the_audit_did_not_list_has_no_point_for_it_not_a_zero(self):
        first = live("a1", when(-30), {"x": 1})
        second = enriched(snapshot([], devices=[device("host-2", "192.0.2.9")], auditId="a2", startedAt=when(-20), finishedAt=when(-20)), {}, EMPTY)
        result = build_risk_history([first, second])
        tracks = {item["ip"]: item for item in result["devices"]}
        self.assertEqual([point["auditId"] for point in tracks["192.0.2.4"]["origins"]["live"]], ["a1"])
        self.assertEqual([point["auditId"] for point in tracks["192.0.2.9"]["origins"]["live"]], ["a2"])
        self.assertEqual(tracks["192.0.2.9"]["origins"]["live"][0]["findings"], 0)

    def test_a_device_that_was_only_partly_checked_is_flagged_so_zero_findings_is_not_read_as_safe(self):
        limited = enriched(snapshot([], devices=[device(status="limited", responsive=False)], auditId="a1", startedAt=when(-3), finishedAt=when(-3)), {}, EMPTY)
        point = build_risk_history([limited])["devices"][0]["origins"]["live"][0]
        self.assertTrue(point["partial"])
        self.assertIn("xavfsizlikni anglatmaydi", point["note"])

    def test_one_device_can_be_asked_for_and_the_counts_follow_its_own_findings(self):
        run = live("a1", when(-30), {"x": 2})
        other = device("host-2", "192.0.2.9")
        run = enriched(snapshot([finding("f1", "Kritik", checkId="C-1"), finding("f2", "Past", device_id="host-2", ip="192.0.2.9", checkId="C-2")],
                                devices=[device(), other], auditId="a1", startedAt=when(-30), finishedAt=when(-30)), {}, EMPTY)
        result = build_risk_history([run], asset_id=asset_of(other))
        self.assertEqual([item["ip"] for item in result["devices"]], ["192.0.2.9"])
        self.assertEqual(result["series"], build_risk_history([run])["series"], "an asset query narrows the devices only: the audit list stays whole, so a client can show a gap")
        self.assertEqual([point["auditId"] for point in result["series"]["live"]], ["a1"])
        point = result["devices"][0]["origins"]["live"][0]
        self.assertEqual(sum(point["counts"].values()), 1)

    def test_stored_reassessment_versions_are_markers_beside_the_audit_point_not_part_of_it(self):
        run = live("a1", when(-30), {"x": 1})
        versions = {"a1": [{"version": 1, "at": when(-1), "reason": "Muhimlik belgilandi", "by": "admin", "algorithm": {"id": "arkon-matrix-2.0"},
                            "summary": {"counts": {"Past": 0, "O‘rta": 0, "Yuqori": 0, "Kritik": 1}, "highest": "Kritik"}}]}
        point = build_risk_history([run], versions)["series"]["live"][0]
        self.assertEqual(point["reassessments"][0]["highest"], "Kritik")
        self.assertNotEqual(point["counts"], point["reassessments"][0]["counts"])

    def test_a_snapshot_from_before_risk_existed_gives_a_point_without_invented_numbers(self):
        old = {"auditId": "old-1", "source": "network", "complete": True, "resultStatus": "complete", "startedAt": when(-90), "finishedAt": when(-90),
               "devices": [device()], "findings": [finding()], "coverage": {}}
        result = build_risk_history([old])
        point = result["series"]["live"][0]
        self.assertIsNone(point["counts"])
        self.assertIsNone(point["highest"])
        self.assertEqual(result["devices"][0]["origins"]["live"][0]["findings"], 0, "no stored level means no counted finding")

    def test_the_history_does_not_change_its_inputs_and_is_limited_to_the_newest_points(self):
        runs = [live(f"a{n}", when(-100 + n), {"x": 1}) for n in range(5)]
        before = deepcopy(runs)
        result = build_risk_history(runs, limit=3)
        self.assertEqual(runs, before)
        self.assertEqual([point["auditId"] for point in result["series"]["live"]], ["a2", "a3", "a4"])
        self.assertIn("hech narsa qayta hisoblanmaydi", result["note"])


if __name__ == "__main__":
    unittest.main()
