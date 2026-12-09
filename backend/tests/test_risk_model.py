"""RISK-01, 03, 04, 05, 06: the documented deterministic risk formula, factor by factor.

Every case is a plain function call on hand-made data: determinism, the factors with their weights, KEV and EPSS reaching findings through the
vulnerability record, criticality that is never guessed, exposure from the operator or evidence only, and mitigations that count only while valid.
"""
from copy import deepcopy
import unittest

from arkon.analysis import DEFAULT_POLICY, RISK_VERSION, risk_for as analysis_risk_for
from arkon.risk_assess import assess_snapshot
from arkon.risk_model import ALGORITHM, LEVELS, MATRIX, MODEL, assess, fingerprint
from backend.tests.risk_fixtures import (CVE, NOW, asset_of, candidate, criticality, device, finding, inputs, mitigation, scores, snapshot, when)

AT = when(0)
SERVER = asset_of()


def run(severity="Yuqori", *, pinned=None, **kwargs):
    kwargs.setdefault("device", device())
    return assess(finding(severity=severity), kwargs.pop("device"), DEFAULT_POLICY, kwargs.pop("inputs", None), scores=pinned, **kwargs)


def factor(result, ident):
    return next(item for item in result["factors"] if item["id"] == ident)


class FormulaTests(unittest.TestCase):
    def test_the_algorithm_has_one_id_and_the_documented_model_is_pinned(self):
        self.assertEqual(ALGORITHM, "arkon-matrix-2.0")
        self.assertEqual(RISK_VERSION, ALGORITHM)
        # A changed weight, matrix or rule without a new algorithm id fails here: change the id and this digest together.
        self.assertEqual(fingerprint(), "1249d07dc90dc42c74590ac35b66c1326aa8bab13d69ec53b824a2e49a9018a7")

    def test_every_factor_of_a_result_is_documented_with_axis_mode_and_weight(self):
        documented = {item["id"]: item for item in MODEL["factors"]}
        result = run(pinned=scores(), inputs=inputs(exposure={SERVER: {"internetFacing": True}}, mitigations=[mitigation("vuln-x")], at=AT), record_id="vuln-x")
        self.assertTrue({item["id"] for item in result["factors"]} <= set(documented))
        for item in result["factors"]:
            self.assertIn(item["axis"], {"impact", "likelihood"})
            self.assertEqual((item["axis"], item["mode"]), (documented[item["id"]]["axis"], documented[item["id"]]["mode"]))
            self.assertIn("weight", item)
            self.assertTrue(item["text"])
            self.assertIn(item["state"], {"used", "unknown", "listed", "not_listed", "stale", "assumed", "internet", "reachable", "internal_declared", "active", "none",
                                          "expired", "revoked", "invalid", "not_started", "absent", "scored"})

    def test_the_same_inputs_always_give_the_same_result(self):
        values = [run(pinned=scores(), inputs=inputs(devices={SERVER: criticality(3)}, at=AT)) for _ in range(3)]
        self.assertEqual(values[0], values[1])
        self.assertEqual(values[1], values[2])
        self.assertEqual(values[0], deepcopy(values[0]))

    def test_no_clock_is_read_except_the_instant_the_caller_gives(self):
        old = inputs(mitigations=[mitigation("vuln-x", expires=10)], at=when(0))
        late = {**old, "at": when(20)}
        self.assertTrue(run(inputs=old, record_id="vuln-x")["mitigated"])
        self.assertFalse(run(inputs=late, record_id="vuln-x")["mitigated"])

    def test_the_matrix_decides_the_level_and_the_priority_follows_the_level(self):
        for likelihood, scored in ((0, scores(kev=False, epss=0.001)), (1, None), (2, scores(kev=False, epss=0.2)), (3, scores(kev=True))):
            for impact, severity in enumerate(("Past", "O‘rta", "Yuqori", "Kritik")):
                result = run(severity, pinned=scored)
                self.assertEqual(result["level"], MATRIX[likelihood][impact], (likelihood, severity))
                self.assertEqual(result["priority"], "P" + str(3 - LEVELS.index(result["level"])))
                self.assertEqual((result["likelihood"], result["impact"]), (likelihood + 1, impact + 1))

    def test_the_old_function_name_still_gives_the_new_result(self):
        self.assertIs(analysis_risk_for, assess)

    def test_cvss_is_carried_apart_and_never_changes_the_level(self):
        low = assess({**finding(), "cvss": 1.0}, device(), DEFAULT_POLICY, None)
        high = assess({**finding(), "cvss": 10.0}, device(), DEFAULT_POLICY, None)
        self.assertEqual((low["cvss"], high["cvss"]), (1.0, 10.0))
        self.assertEqual((low["level"], low["likelihood"], low["impact"]), (high["level"], high["likelihood"], high["impact"]))
        self.assertNotIn("cvss", {item["id"] for item in low["factors"]})


class ImpactTests(unittest.TestCase):
    def test_criticality_is_unset_by_default_and_nothing_is_guessed_from_the_device(self):
        for category in ("server", "workstation", "network", "camera", "printer", "other"):
            result = run(device=device(category=category, type="Domen kontrolleri"))
            item = factor(result, "criticality")
            self.assertEqual((item["state"], item["weight"]), ("unknown", 0), category)
            self.assertIn("belgilanmagan", item["text"])
            self.assertIsNone(result["criticality"]["level"])
            self.assertTrue(result["provisional"])

    def test_a_set_criticality_raises_the_impact_and_makes_the_result_final_when_likelihood_is_known(self):
        base = run("Past", pinned=scores(kev=False, epss=0.2))
        raised = run("Past", pinned=scores(kev=False, epss=0.2), inputs=inputs(devices={SERVER: criticality(4)}, at=AT))
        self.assertEqual((base["impact"], raised["impact"]), (1, 4))
        self.assertGreater(LEVELS.index(raised["level"]), LEVELS.index(base["level"]))
        self.assertFalse(raised["provisional"])
        self.assertTrue(base["provisional"])
        item = factor(raised, "criticality")
        self.assertEqual((item["state"], item["weight"], item["source"]), ("used", 4, "device"))

    def test_criticality_never_lowers_the_technical_severity(self):
        for severity, floor in (("Kritik", 4), ("Yuqori", 3), ("O‘rta", 2)):
            result = run(severity, inputs=inputs(devices={SERVER: criticality(1)}, at=AT))
            self.assertEqual(result["impact"], floor, severity)

    def test_device_beats_group_and_group_beats_policy_and_each_names_its_source(self):
        policy = {**DEFAULT_POLICY, "assetCriticality": {"host-1": 2}}
        for operator, expected in ((inputs(devices={SERVER: criticality(4)}, groups={"server": criticality(1)}, at=AT), ("device", 4)),
                                   (inputs(groups={"server": criticality(3)}, at=AT), ("group", 3)), (None, ("policy", 2))):
            result = assess(finding("f", "Past"), device(), policy, operator)
            item = factor(result, "criticality")
            self.assertEqual((item["source"], item["value"]), expected)

    def test_criticality_of_another_group_or_device_does_not_apply(self):
        result = run(inputs=inputs(devices={"asset-other": criticality(4)}, groups={"camera": criticality(4)}, at=AT))
        self.assertEqual(factor(result, "criticality")["state"], "unknown")

    def test_a_damaged_criticality_record_is_unknown_not_zero_or_critical(self):
        for bad in (0, 9, True, "kritik!", None, 2.5, [4]):
            result = run(inputs={"criticality": {"devices": {SERVER: {"level": bad}}, "groups": {}}, "at": AT})
            self.assertEqual(factor(result, "criticality")["state"], "unknown", bad)


class LikelihoodTests(unittest.TestCase):
    def test_kev_gives_the_highest_likelihood_and_epss_bands_follow_the_documented_cut_offs(self):
        self.assertEqual(run(pinned=scores(kev=True, epss=0.001))["likelihood"], 4)
        for value, expected in ((0.5, 4), (0.2, 3), (0.1, 3), (0.05, 2), (0.01, 2), (0.002, 1)):
            result = run(pinned=scores(kev=False, epss=value), inputs=inputs(devices={SERVER: criticality(2)}, at=AT))
            self.assertEqual(result["likelihood"], expected, value)
            self.assertEqual(factor(result, "epss")["state"], "used")
            self.assertFalse(result["provisional"], "likelihood and criticality are both known")
            self.assertTrue(run(pinned=scores(kev=False, epss=value))["provisional"], "an unset criticality keeps the result provisional")

    def test_no_data_means_the_stated_default_and_a_provisional_result_never_a_low_one(self):
        result = run(pinned=None)
        self.assertEqual((result["likelihood"], result["provisional"]), (2, True))
        self.assertEqual(factor(result, "default")["state"], "assumed")
        for severity in LEVELS:
            unknown = run(severity, pinned=None)
            known_low = run(severity, pinned=scores(kev=False, epss=0.001))
            self.assertGreaterEqual(LEVELS.index(unknown["level"]), LEVELS.index(known_low["level"]), severity)

    def test_a_dataset_the_package_did_not_carry_is_unknown_and_lowers_nothing(self):
        for pinned in (scores(kev=None, epss=None), scores(kev=None, epss=0.6), scores(kev=True, epss=None)):
            result = run(pinned=pinned)
            self.assertGreaterEqual(result["likelihood"], 2)
        self.assertEqual(factor(run(pinned=scores(kev=None, epss=None)), "kev")["state"], "unknown")

    def test_a_cve_the_loaded_kev_list_does_not_name_adds_nothing_and_says_so(self):
        result = run(pinned=scores(kev=False, epss=False))
        self.assertEqual(factor(result, "kev")["state"], "not_listed")
        self.assertIn("ekspluatatsiya yo‘qligini bildirmaydi", factor(result, "kev")["text"])
        self.assertEqual(result["likelihood"], 2)

    def test_epss_older_than_thirty_days_is_ignored_with_the_reason_written(self):
        stale = run(pinned=scores(kev=False, epss=0.9, epss_age=45))
        item = factor(stale, "epss")
        self.assertEqual(item["state"], "stale")
        self.assertEqual(item["weight"], 0)
        self.assertEqual(stale["likelihood"], 2, "the stale value did not raise the likelihood")
        self.assertTrue(stale["provisional"])
        self.assertTrue(any("EPSS hisobga olinmadi" in text for text in stale["reasons"]))
        fresh = run(pinned=scores(kev=False, epss=0.9, epss_age=2))
        self.assertEqual(fresh["likelihood"], 4)

    def test_invalid_epss_values_are_not_scores(self):
        for bad in (-0.1, 1.5, "0.9", True, float("nan")):
            pinned = scores(kev=False, epss=0.5)
            pinned["epss"] = {**pinned["epss"], "score": bad}
            result = run(pinned=pinned)
            self.assertEqual(factor(result, "epss")["weight"], 0, bad)
            self.assertEqual(result["likelihood"], 2, bad)


class ExposureTests(unittest.TestCase):
    def test_unknown_exposure_changes_nothing_and_says_it_is_unknown(self):
        result = run(pinned=scores(kev=False, epss=0.2))
        item = factor(result, "exposure")
        self.assertEqual((item["state"], item["weight"]), ("unknown", 0))
        self.assertEqual(result["likelihood"], 3)

    def test_only_the_operators_internet_facing_flag_raises_the_likelihood_and_it_is_capped(self):
        flagged = inputs(exposure={SERVER: {"internetFacing": True, "by": "admin", "at": when(-1)}}, at=AT)
        raised = run(pinned=scores(kev=False, epss=0.2), inputs=flagged)
        self.assertEqual(raised["likelihood"], 4)
        self.assertEqual((factor(raised, "exposure")["state"], factor(raised, "exposure")["weight"]), ("internet", 1))
        capped = run(pinned=scores(kev=True), inputs=flagged)
        self.assertEqual(capped["likelihood"], 4)

    def test_an_internal_declaration_is_not_evidence_and_never_lowers_the_risk(self):
        internal = inputs(exposure={SERVER: {"internetFacing": False}}, at=AT)
        for pinned in (None, scores(kev=True)):
            self.assertEqual(run(pinned=pinned, inputs=internal)["level"], run(pinned=pinned)["level"])
        self.assertEqual(factor(run(inputs=internal), "exposure")["state"], "internal_declared")

    def test_a_service_the_audit_reached_is_recorded_as_reachable_but_is_not_internet_exposure(self):
        proof = {"method": "tcp_connect", "sha256": "a" * 64, "details": {"state": "open"}}
        host = device(services=[{"port": 445, "evidence": proof}])
        subject = {**finding(), "port": 445}
        result = assess(subject, host, DEFAULT_POLICY, None)
        item = factor(result, "exposure")
        self.assertEqual((item["state"], item["weight"], item["evidenceSha256"]), ("reachable", 0, "a" * 64))
        self.assertEqual(result["likelihood"], assess(finding(), device(), DEFAULT_POLICY, None)["likelihood"])
        # unhashed or closed observations are not evidence
        for bad in ({**proof, "sha256": "zz"}, {**proof, "details": {"state": "closed"}}, {**proof, "method": "banner"}):
            self.assertEqual(factor(assess(subject, device(services=[{"port": 445, "evidence": bad}]), DEFAULT_POLICY, None), "exposure")["state"], "unknown")

    def test_a_policy_zone_is_shown_but_does_not_change_the_result(self):
        policy = {**DEFAULT_POLICY, "segmentation": {"zones": [{"name": "DMZ", "cidrs": ["192.0.2.0/24"]}]}}
        result = assess(finding(), device(), policy, None)
        self.assertIn("DMZ", factor(result, "exposure")["text"])
        self.assertEqual(result["level"], assess(finding(), device(), DEFAULT_POLICY, None)["level"])
        broken = {**DEFAULT_POLICY, "segmentation": {"zones": [{"name": "X", "cidrs": ["not-a-network"]}, "x", None]}}
        self.assertEqual(assess(finding(), device(), broken, None)["level"], result["level"])


class MitigationTests(unittest.TestCase):
    def rate(self, *records, at=AT, severity="Kritik", pinned=None, **extra):
        return run(severity, pinned=pinned or scores(kev=True), inputs=inputs(mitigations=list(records), at=at, **extra), record_id="vuln-x")

    def test_a_valid_mitigation_lowers_the_likelihood_one_step_and_keeps_the_unmitigated_level_beside_it(self):
        base = self.rate()
        lowered = self.rate(mitigation("vuln-x"))
        self.assertEqual((base["likelihood"], lowered["likelihood"]), (4, 3))
        self.assertEqual(lowered["level"], MATRIX[2][3])
        self.assertEqual(lowered["unmitigatedLevel"], base["level"])
        self.assertTrue(lowered["mitigated"])
        item = factor(lowered, "mitigation")
        self.assertEqual((item["state"], item["weight"]), ("active", -1))
        self.assertIn("https://wiki.invalid/change/42", item["text"])
        self.assertIn("admin", item["text"])

    def test_an_expired_revoked_unstarted_or_incomplete_mitigation_counts_for_nothing(self):
        base = self.rate()
        cases = {"expired": mitigation("vuln-x", created=-30, expires=-1), "revoked": mitigation("vuln-x", revoked=-0.5),
                 "not_started": mitigation("vuln-x", created=2, expires=30), "invalid": mitigation("vuln-x", evidence=""),
                 "invalid-author": mitigation("vuln-x", by=" "), "invalid-text": mitigation("vuln-x", description="")}
        for name, record in cases.items():
            result = self.rate(record)
            self.assertEqual(result["level"], base["level"], name)
            self.assertFalse(result["mitigated"], name)
            self.assertEqual(factor(result, "mitigation")["weight"], 0, name)
            self.assertIn("xavf pasaytirilmadi", factor(result, "mitigation")["text"], name)
        for bad in ({"expiresAt": "kechqurun"}, {"expiresAt": None}, {"createdAt": "x"}):
            result = self.rate({**mitigation("vuln-x"), **bad})
            self.assertFalse(result["mitigated"], bad)

    def test_the_instant_the_mitigation_runs_out_it_stops_counting(self):
        record = mitigation("vuln-x", expires=5)
        self.assertTrue(self.rate(record, at=when(4.99))["mitigated"])
        self.assertFalse(self.rate(record, at=when(5))["mitigated"])

    def test_a_mitigation_belongs_to_its_record_only(self):
        self.assertFalse(self.rate(mitigation("vuln-other"))["mitigated"])
        self.assertFalse(run(inputs=inputs(mitigations=[mitigation("vuln-x")], at=AT), record_id=None)["mitigated"])

    def test_the_likelihood_never_goes_below_the_lowest_step(self):
        result = self.rate(mitigation("vuln-x"), pinned=scores(kev=False, epss=0.001))
        self.assertEqual(result["likelihood"], 1)

    def test_a_valid_mitigation_wins_over_nothing_but_exposure_is_applied_first(self):
        result = self.rate(mitigation("vuln-x"), pinned=scores(kev=False, epss=0.2), exposure={SERVER: {"internetFacing": True}})
        self.assertEqual(result["likelihood"], 3)  # 3 (EPSS) + 1 (exposure) - 1 (mitigation)
        self.assertEqual(result["unmitigatedLevel"], MATRIX[3][3])

    def test_one_valid_mitigation_is_enough_when_an_old_one_has_expired(self):
        result = self.rate(mitigation("vuln-x", ident="mit-old", created=-60, expires=-30), mitigation("vuln-x", ident="mit-new"))
        self.assertTrue(result["mitigated"])
        self.assertEqual(factor(result, "mitigation")["ids"], ["mit-new"])


class RecordFlowTests(unittest.TestCase):
    """KEV and EPSS reach a finding through its vulnerability record, not only a candidate."""

    def assessed(self, pinned, severity="Yuqori", operator=None):
        snap = snapshot([finding(severity=severity, cve=CVE)], [candidate(pinned)])
        return assess_snapshot(snap, DEFAULT_POLICY, operator), snap

    def test_a_finding_with_the_same_cve_as_a_listed_candidate_takes_its_kev(self):
        result, _snap = self.assessed(scores(kev=True))
        risk = result["findings"]["f-1"]
        self.assertEqual(risk["likelihood"], 4)
        self.assertEqual(factor(risk, "kev")["state"], "listed")
        self.assertEqual(risk["level"], MATRIX[3][2])
        plain = assess_snapshot(snapshot([finding(severity="Yuqori", cve=CVE)], []), DEFAULT_POLICY, None)["findings"]["f-1"]
        self.assertLess(plain["likelihood"], risk["likelihood"])

    def test_the_candidate_stays_a_candidate_and_the_finding_counts_do_not_change(self):
        result, snap = self.assessed(scores(kev=True))
        self.assertEqual(result["summary"]["counts"], {**{level: 0 for level in LEVELS}, "Kritik": 1})
        self.assertEqual(result["summary"]["candidates"]["confirmed"], 0)
        self.assertEqual(snap["advisories"][0]["matchStatus"], "candidate")
        self.assertEqual(len(result["candidates"]), 1)

    def test_a_finding_without_a_cve_gets_no_borrowed_data(self):
        snap = snapshot([finding(severity="Yuqori")], [candidate(scores(kev=True))])
        risk = assess_snapshot(snap, DEFAULT_POLICY, None)["findings"]["f-1"]
        self.assertEqual(factor(risk, "kev")["state"], "unknown")
        self.assertTrue(risk["provisional"])

    def test_a_stale_epss_of_the_record_is_ignored_for_the_finding_and_says_why(self):
        result, _snap = self.assessed(scores(kev=False, epss=0.9, epss_age=60))
        risk = result["findings"]["f-1"]
        self.assertEqual(factor(risk, "epss")["state"], "stale")
        self.assertEqual(risk["likelihood"], 2)
        self.assertTrue(any("EPSS hisobga olinmadi" in text for text in risk["reasons"]))

    def test_one_mitigation_of_the_record_lowers_the_finding_and_the_candidate_together(self):
        base, snap = self.assessed(scores(kev=True))
        record = base["records"][0]
        operator = inputs(mitigations=[mitigation(record["id"])], at=AT)
        result = assess_snapshot(snap, DEFAULT_POLICY, operator)
        self.assertTrue(result["findings"]["f-1"]["mitigated"])
        self.assertTrue(result["candidates"]["cand-1"]["mitigated"])
        self.assertEqual(result["findings"]["f-1"]["unmitigatedLevel"], base["findings"]["f-1"]["level"])
        self.assertEqual(result["summary"]["mitigated"], 1)

    def test_the_snapshot_given_to_the_assessment_is_not_changed(self):
        snap = snapshot([finding(cve=CVE)], [candidate(scores(kev=True))])
        before = deepcopy(snap)
        assess_snapshot(snap, DEFAULT_POLICY, inputs(devices={SERVER: criticality(4)}, at=AT))
        self.assertEqual(snap, before)

    def test_a_newer_score_lookup_replaces_the_pinned_scores_only_when_given(self):
        snap = snapshot([finding(cve=CVE)], [candidate(scores(kev=False, epss=0.05))])
        pinned = assess_snapshot(snap, DEFAULT_POLICY, None)["findings"]["f-1"]
        newer = assess_snapshot(snap, DEFAULT_POLICY, None, scores_lookup=lambda cve: scores(cve, kev=True) if cve == CVE else None)["findings"]["f-1"]
        self.assertEqual((pinned["likelihood"], newer["likelihood"]), (2, 4))
        missing = assess_snapshot(snap, DEFAULT_POLICY, None, scores_lookup=lambda cve: None)["findings"]["f-1"]
        self.assertEqual(missing["likelihood"], 2, "a lookup with no answer keeps the pinned data")


if __name__ == "__main__":
    unittest.main()
