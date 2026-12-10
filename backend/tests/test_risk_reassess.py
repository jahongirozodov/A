"""RISK-03, RISK-16: the current view of a stored audit and its numbered re-assessment versions."""
from copy import deepcopy
import json
import unittest

from arkon.risk_inputs import build_inputs
from arkon.risk_model import ALGORITHM, fingerprint
from arkon.risk_reassess import _moved, build_version, current_view, device_rows, is_terminal, version_summary
from backend.tests.risk_fixtures import CVE, NOW, asset_of, candidate, criticality, device, enriched, finding, inputs, mitigation, scores, snapshot, when

SERVER = asset_of()
EMPTY = build_inputs([], [])
REASON = "Muhimlik belgilangandan keyin qayta baholash"


def stored(*, pinned=None, severity="Yuqori", **kwargs):
    """An audit saved the way the application saves it: enriched, with no operator records."""
    snap = snapshot([finding(severity=severity, cve=CVE)], [candidate(pinned or scores(kev=False, epss=0.05))], **kwargs)
    return enriched(snap, {}, EMPTY)


def hashed(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


class CurrentViewTests(unittest.TestCase):
    def test_with_the_same_records_the_view_equals_what_the_audit_stored(self):
        run = stored()
        view = current_view(run, {}, EMPTY, now=NOW)
        self.assertEqual(view["differsFromStored"], 0)
        self.assertEqual(view["findings"]["f-1"]["level"], run["findings"][0]["contextRisk"]["level"])
        self.assertEqual(view["algorithm"], {"id": ALGORITHM, "fingerprint": fingerprint()})
        self.assertEqual(run["risk"]["algorithm"], view["algorithm"])

    def test_an_audit_stored_under_the_older_algorithm_is_not_called_different_when_nothing_moved(self):
        """A legacy contextRisk has no ``mitigated`` key: its absence is not a change, a real move of the level is."""
        run = stored(severity="Past")
        legacy = {"version": "arkon-matrix-1.0", "level": None, "impact": None, "likelihood": None, "provisional": True, "reasons": [], "priority": None}
        current = current_view(run, {}, EMPTY, now=NOW)
        for item in run["findings"]:
            risk = current["findings"][item["id"]]
            item["contextRisk"] = {**legacy, "level": risk["level"], "impact": risk["impact"], "likelihood": risk["likelihood"], "priority": risk["priority"]}
        run["risk"]["version"] = "arkon-matrix-1.0"
        run["risk"].pop("algorithm", None)
        self.assertTrue(all("mitigated" not in item["contextRisk"] for item in run["findings"]))
        self.assertEqual(current_view(run, {}, EMPTY, now=NOW)["differsFromStored"], 0)
        # a stored level that really differs from today's is counted, and only that finding
        run["findings"][0]["contextRisk"]["level"] = "Kritik" if current["findings"]["f-1"]["level"] != "Kritik" else "Past"
        self.assertEqual(current_view(run, {}, EMPTY, now=NOW)["differsFromStored"], 1)
        # put the stored level back: no difference again; a mitigation that applies now is a difference even though the legacy record never carried the flag
        run["findings"][0]["contextRisk"]["level"] = current["findings"]["f-1"]["level"]
        self.assertEqual(current_view(run, {}, EMPTY, now=NOW)["differsFromStored"], 0)
        self.assertTrue(_moved({"level": "Yuqori"}, {"level": "Yuqori", "mitigated": True}))
        self.assertFalse(_moved({"level": "Yuqori", "mitigated": False}, {"level": "Yuqori", "mitigated": None}))
        self.assertFalse(_moved({"level": "Yuqori"}, {"level": "Yuqori", "impact": 3, "likelihood": 2}), "only what the audit stored is compared")
        self.assertTrue(_moved({"level": "Yuqori", "impact": 3}, {"level": "Yuqori", "impact": 4}))

    def test_a_criticality_recorded_after_the_audit_changes_the_view_and_never_the_snapshot(self):
        run = stored(severity="Past")
        before = hashed(run)
        view = current_view(run, {}, inputs(devices={SERVER: criticality(4)}), now=NOW)
        self.assertEqual(hashed(run), before, "the stored audit is untouched")
        self.assertGreater(view["differsFromStored"], 0)
        self.assertEqual(view["findings"]["f-1"]["impact"], 4)
        self.assertNotEqual(view["findings"]["f-1"]["level"], run["findings"][0]["contextRisk"]["level"])
        self.assertEqual(run["findings"][0]["contextRisk"]["impact"], 1)

    def test_the_view_lists_every_device_with_its_criticality_state_and_a_proposal_only_when_unset(self):
        run = stored()
        run["devices"][0]["inventory"] = {"computer": [{"DomainRole": 4}]}
        row = device_rows(run, {}, EMPTY)[0]
        self.assertEqual((row["criticality"]["name"], row["criticality"]["level"], row["criticality"]["source"]), ("belgilanmagan", None, None))
        self.assertEqual(row["suggestion"]["level"], 4)
        self.assertEqual(row["assetId"], SERVER)
        set_row = device_rows(run, {}, inputs(devices={SERVER: criticality(2)}, exposure={SERVER: {"internetFacing": True, "by": "admin", "at": when(-1), "reason": "NAT"}}))[0]
        self.assertEqual((set_row["criticality"]["name"], set_row["criticality"]["source"]), ("O‘rta", "device"))
        self.assertIsNone(set_row["suggestion"])
        self.assertEqual(set_row["internetFacing"]["value"], True)

    def test_a_running_audit_is_not_terminal_and_cannot_be_reassessed(self):
        run = {**stored(), "complete": False, "resultStatus": "running"}
        self.assertFalse(is_terminal(run))
        with self.assertRaises(ValueError):
            build_version(run, [], {}, inputs(devices={SERVER: criticality(4)}), REASON, now=NOW)


class VersionTests(unittest.TestCase):
    def test_a_version_needs_a_reason(self):
        for reason in (None, "", "qisqa", "x" * 501, "a\x00" * 10, 5):
            with self.assertRaises(ValueError, msg=repr(reason)):
                build_version(stored(), [], {}, inputs(devices={SERVER: criticality(4)}), reason, now=NOW)

    def test_nothing_changed_since_the_audit_means_no_new_version(self):
        with self.assertRaises(ValueError) as caught:
            build_version(stored(), [], {}, EMPTY, REASON, now=NOW)
        self.assertIn("asos o‘zgarmagan", str(caught.exception))

    def test_the_first_version_lists_what_changed_against_the_original_with_algorithm_policy_and_reason(self):
        run = stored(pinned=scores(kev=True))
        version = build_version(run, [], {}, inputs(devices={SERVER: criticality(4)}), REASON, now=NOW)
        self.assertEqual(version["reason"], REASON)
        self.assertEqual(version["algorithm"]["id"], ALGORITHM)
        self.assertEqual(version["policyVersion"], 1)
        self.assertEqual(version["against"]["kind"], "original")
        self.assertFalse(version["scoresRefreshed"])
        change = next(item for item in version["changes"] if item["kind"] == "finding")
        self.assertEqual((change["id"], change["change"]), ("f-1", "changed"))
        self.assertIn("criticality", change["factors"])
        self.assertEqual(change["from"]["impact"], 3)
        self.assertEqual(change["to"]["impact"], 4)
        self.assertEqual(version["inputs"]["criticalityDevices"], 1)
        self.assertEqual(version["summary"]["counts"]["Kritik"], 1)
        self.assertEqual(sorted(version_summary({**version, "findings": 1})), sorted(version_summary(version)))
        self.assertNotIn("findings", version_summary(version))

    def test_the_same_records_again_are_refused_and_a_new_mitigation_makes_the_next_version(self):
        run = stored(pinned=scores(kev=True))
        raised = inputs(devices={SERVER: criticality(3)})
        first = {**build_version(run, [], {}, raised, REASON, now=NOW), "version": 1}
        with self.assertRaises(ValueError):
            build_version(run, [first], {}, raised, REASON, now=NOW)
        record_id = run["vulnerabilities"][0]["id"]
        second = build_version(run, [first], {}, {**raised, "mitigations": [mitigation(record_id)]}, "Himoya chorasi qayd etilgandan keyin", now=NOW)
        self.assertEqual(second["against"], {"kind": "version", "version": 1})
        self.assertTrue(second["findings"]["f-1"]["mitigated"])
        self.assertEqual(second["findings"]["f-1"]["unmitigatedLevel"], first["findings"]["f-1"]["level"])
        self.assertEqual(second["inputs"]["activeMitigations"], 1)
        self.assertIn("mitigation", next(item for item in second["changes"] if item["kind"] == "finding")["factors"])

    def test_an_expired_mitigation_is_a_change_of_basis_and_the_level_returns(self):
        run = stored(pinned=scores(kev=True))
        record_id = run["vulnerabilities"][0]["id"]
        operator = inputs(mitigations=[mitigation(record_id, expires=5)])
        first = {**build_version(run, [], {}, operator, REASON, now=NOW), "version": 1}
        self.assertTrue(first["findings"]["f-1"]["mitigated"])
        with self.assertRaises(ValueError):
            build_version(run, [first], {}, operator, REASON, now=NOW)  # nothing changed yet
        later = build_version(run, [first], {}, operator, "Muddat o‘tgandan keyin qayta baholash", now=when(6))  # an ISO text is accepted
        self.assertFalse(later["findings"]["f-1"]["mitigated"])
        self.assertEqual(later["findings"]["f-1"]["level"], later["findings"]["f-1"]["unmitigatedLevel"])
        self.assertEqual(later["inputs"]["activeMitigations"], 0)
        self.assertEqual(later["changes"][0]["change"], "changed")

    def test_a_newer_score_package_is_a_change_and_the_version_says_which_package_it_used(self):
        run = stored(pinned=scores(kev=False, epss=0.05))
        status = {"installed": True, "sequence": 9, "sha256": "b" * 64}
        with self.assertRaises(ValueError):
            build_version(run, [], {}, EMPTY, REASON, now=NOW)
        version = build_version(run, [], {}, EMPTY, REASON, now=NOW, scores_lookup=lambda cve: scores(cve, kev=True), catalogue_status=status)
        self.assertTrue(version["scoresRefreshed"])
        self.assertEqual(version["scoresFrom"], {"sequence": 9, "sha256": "b" * 64})
        self.assertEqual(version["basis"]["knowledgeSequence"], 9)
        self.assertEqual(version["findings"]["f-1"]["likelihood"], 4)
        self.assertGreater(version["changeCount"], 0)

    def test_the_original_snapshot_and_earlier_versions_are_never_modified(self):
        run = stored()
        before = hashed(run)
        first = {**build_version(run, [], {}, inputs(devices={SERVER: criticality(4)}), REASON, now=NOW), "version": 1}
        copy_of_first = deepcopy(first)
        build_version(run, [first], {}, inputs(devices={SERVER: criticality(2)}), "Muhimlik pasaytirildi, qayta baholash", now=NOW)
        self.assertEqual(hashed(run), before)
        self.assertEqual(first, copy_of_first)

    def test_a_policy_change_is_noticed_even_with_the_same_policy_version(self):
        run = stored()
        policy = {"policy": {"version": 1, "remediationDays": {"Kritik": 1, "Yuqori": 2, "O‘rta": 3, "Past": 4}, "assetCriticality": {}}}
        version = build_version(run, [], policy, EMPTY, "Tuzatish muddatlari o‘zgargandan keyin", now=NOW)
        self.assertEqual(version["findings"]["f-1"]["recommendedDays"], {"Kritik": 1, "Yuqori": 2, "O‘rta": 3, "Past": 4}[version["findings"]["f-1"]["level"]])

    def test_an_audit_from_before_the_stored_basis_can_still_be_reassessed_once(self):
        run = stored()
        run["risk"].pop("basis")
        for item in run["findings"]:
            item.pop("contextRisk")
        version = build_version(run, [], {}, EMPTY, "Eski auditni birinchi marta qayta baholash", now=NOW)
        self.assertEqual({item["change"] for item in version["changes"] if item["kind"] == "finding"}, {"assessed"})


if __name__ == "__main__":
    unittest.main()
