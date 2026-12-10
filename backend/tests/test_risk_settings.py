"""SET-13: the risk engine settings (``policy.riskSettings``): validation, effect on the formula, the digest a re-assessment compares."""
from __future__ import annotations

import unittest
from copy import deepcopy

from backend.arkon import risk_model, risk_settings
from backend.arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from backend.arkon.candidate_risk import explain_epss
from backend.arkon.risk_inputs import CATEGORIES as INPUT_CATEGORIES, CATEGORY_NAMES as INPUT_CATEGORY_NAMES, CRITICALITY_NAMES as INPUT_NAMES, basis, policy_digest
from backend.arkon.risk_model import DEFAULT_LIKELIHOOD, EPSS_BANDS, LIKELIHOODS, assess
from backend.arkon.risk_settings import DEFAULTS, effective, is_default, validate_risk_settings, view
from backend.tests.risk_fixtures import asset_of, candidate, criticality, device, finding, inputs, mitigation, scores, snapshot, when

AT = when(0)
SERVER = asset_of()


def policy_with(**settings):
    return validate_policy({**DEFAULT_POLICY, "riskSettings": settings})


def run(policy=None, *, pinned=None, subject=None, **kwargs):
    return assess(subject or finding(severity="Yuqori"), kwargs.pop("device", device()), policy or DEFAULT_POLICY, kwargs.pop("inputs", None), scores=pinned, **kwargs)


def factor(result, ident):
    return next(item for item in result["factors"] if item["id"] == ident)


class ConsistencyTests(unittest.TestCase):
    def test_the_constants_of_this_module_are_the_ones_the_risk_model_documents(self):
        # risk_settings cannot import risk_model (risk_model imports it), so the two lists are held equal here.
        self.assertEqual(risk_settings.LIKELIHOODS, LIKELIHOODS)
        self.assertEqual(risk_settings.DEFAULT_LIKELIHOOD, DEFAULT_LIKELIHOOD)
        self.assertEqual(risk_settings.EXPOSURE_STEPS, risk_model.EXPOSURE_STEPS)
        self.assertEqual(risk_settings.MITIGATION_STEPS, risk_model.MITIGATION_STEPS)
        self.assertEqual(risk_settings.CRITICALITY_NAMES, risk_model.CRITICALITY_NAMES)
        self.assertEqual(INPUT_NAMES, risk_model.CRITICALITY_NAMES)
        self.assertEqual(risk_settings.epss_bands(effective({})), EPSS_BANDS)
        self.assertEqual(risk_settings.STALE_DEFAULT, risk_model.MODEL["defaults"]["epssStaleAfterDays"])
        self.assertEqual(tuple(risk_settings.CATEGORIES), tuple(INPUT_CATEGORIES))
        self.assertEqual(risk_settings.CATEGORY_NAMES, INPUT_CATEGORY_NAMES)

    def test_the_default_settings_change_nothing_and_the_model_fingerprint_is_unchanged(self):
        self.assertEqual(risk_model.fingerprint(), "1249d07dc90dc42c74590ac35b66c1326aa8bab13d69ec53b824a2e49a9018a7")
        self.assertEqual(effective({}), DEFAULTS)
        self.assertEqual(effective(DEFAULT_POLICY), DEFAULTS)
        self.assertTrue(is_default({}))
        self.assertTrue(is_default(policy_with()))
        self.assertTrue(is_default(policy_with(epssStaleAfterDays=30, exposureSteps=1, mitigationSteps=1)))
        self.assertFalse(is_default(policy_with(exposureSteps=2)))
        self.assertEqual(policy_digest(DEFAULT_POLICY), policy_digest(policy_with(epssStaleAfterDays=30, defaultLikelihood="O‘rta")))
        pinned = scores(kev=False, epss=0.2)
        self.assertEqual(run(pinned=pinned), run(policy_with(), pinned=pinned))

    def test_every_described_field_exists_and_has_a_default_and_help_text(self):
        for item in risk_settings.DESCRIPTION:
            with self.subTest(item["field"]):
                self.assertTrue(item["label"] and item["help"] and "default" in item)
        shown = view(policy_with(exposureSteps=2))
        self.assertEqual(shown["stored"], {"exposureSteps": 2})
        self.assertEqual(shown["effective"]["exposureSteps"], 2)
        self.assertEqual(shown["defaults"], DEFAULTS)


class ValidationTests(unittest.TestCase):
    def test_valid_settings_are_accepted_through_the_policy(self):
        value = {"epssStaleAfterDays": 90, "epssBands": {"veryHigh": 0.4, "high": 0.2, "medium": 0.02}, "defaultLikelihood": "Yuqori", "exposureSteps": 2,
                 "mitigationSteps": 0, "criticalityDefaults": {"server": 3, "printer": 1}}
        self.assertEqual(validate_policy({**DEFAULT_POLICY, "riskSettings": value})["riskSettings"], value)
        validate_risk_settings({})
        validate_risk_settings({"epssBands": {"high": 0.2}})  # a missing band keeps its default, which must still be descending

    def test_bad_settings_are_refused_with_a_plain_message(self):
        cases = {
            "not an object": [],
            "unknown field": {"weights": {"kev": 5}},
            "stale zero": {"epssStaleAfterDays": 0},
            "stale too long": {"epssStaleAfterDays": 366},
            "stale bool": {"epssStaleAfterDays": True},
            "stale float": {"epssStaleAfterDays": 30.5},
            "bands not an object": {"epssBands": [0.5, 0.1, 0.01]},
            "unknown band": {"epssBands": {"extreme": 0.9}},
            "band out of range": {"epssBands": {"veryHigh": 0.99}},
            "band below range": {"epssBands": {"medium": 0.001}},
            "band not a number": {"epssBands": {"high": "0.1"}},
            "band nan": {"epssBands": {"high": float("nan")}},
            "bands not descending": {"epssBands": {"veryHigh": 0.3, "high": 0.4, "medium": 0.02}},
            "bands equal": {"epssBands": {"veryHigh": 0.3, "high": 0.3, "medium": 0.02}},
            "high above default very high": {"epssBands": {"high": 0.5}},
            "likelihood lowered": {"defaultLikelihood": "Past"},
            "likelihood top": {"defaultLikelihood": "Juda yuqori"},
            "likelihood unknown": {"defaultLikelihood": "o‘rta"},
            "exposure zero": {"exposureSteps": 0},
            "exposure three": {"exposureSteps": 3},
            "mitigation two": {"mitigationSteps": 2},
            "mitigation negative": {"mitigationSteps": -1},
            "criticality unknown category": {"criticalityDefaults": {"toaster": 2}},
            "criticality level zero": {"criticalityDefaults": {"server": 0}},
            "criticality level five": {"criticalityDefaults": {"server": 5}},
            "criticality bool": {"criticalityDefaults": {"server": True}},
            "criticality not a map": {"criticalityDefaults": ["server"]},
        }
        for label, value in cases.items():
            with self.subTest(label), self.assertRaises(ValueError) as caught:
                validate_policy({**DEFAULT_POLICY, "riskSettings": value})
            self.assertTrue(str(caught.exception))

    def test_json_null_is_a_wrong_value_not_an_absent_field_and_is_refused_for_every_field(self):
        # JSON ``null`` used to read as "field absent": it was saved, then crashed effective() and the risk endpoints.
        nulls = {name: None for name in risk_settings.FIELDS}
        self.assertEqual(set(nulls), {"epssStaleAfterDays", "epssBands", "defaultLikelihood", "exposureSteps", "mitigationSteps", "criticalityDefaults"})
        for name in nulls:
            with self.subTest(name), self.assertRaises(ValueError) as caught:
                validate_policy({**DEFAULT_POLICY, "riskSettings": {name: None}})
            self.assertTrue(str(caught.exception))
            with self.assertRaises(ValueError):
                validate_risk_settings({name: None})
        with self.assertRaises(ValueError):
            validate_risk_settings(nulls)
        for name in ("epssBands", "criticalityDefaults"):  # the message says what is wrong, not only what is allowed
            with self.assertRaises(ValueError) as caught:
                validate_risk_settings({name: None})
            self.assertIn("null", str(caught.exception))
        for value in ({"epssBands": {"veryHigh": None}}, {"epssBands": {"high": None, "medium": 0.02}}, {"criticalityDefaults": {"server": None}}):
            with self.subTest(value), self.assertRaises(ValueError):
                validate_policy({**DEFAULT_POLICY, "riskSettings": value})
        for value in (None, "x", 5, [], True):
            with self.subTest(whole=value), self.assertRaises(ValueError):
                validate_policy({**DEFAULT_POLICY, "riskSettings": value})

    def test_other_wrong_types_are_refused_for_every_field_too(self):
        wrong = {"epssStaleAfterDays": ["30", [30], {"a": 1}], "epssBands": ["x", 5, True], "defaultLikelihood": [5, ["O‘rta"], {"a": 1}, True],
                 "exposureSteps": ["1", [1], {"a": 1}], "mitigationSteps": ["1", [1], {"a": 1}], "criticalityDefaults": ["x", 5, True]}
        for name, values in wrong.items():
            for value in values:
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    validate_risk_settings({name: value})

    def test_a_stored_null_in_any_field_falls_back_to_that_fields_default_and_never_raises(self):
        # A policy saved by an older build (or edited by hand) may hold null; every consumer must keep working on it.
        for name in risk_settings.FIELDS:
            with self.subTest(name):
                damaged = {"riskSettings": {name: None}}
                self.assertEqual(effective(damaged), DEFAULTS)
                self.assertTrue(is_default(damaged))
                self.assertEqual(view(damaged)["effective"], DEFAULTS)
        mixed = {"riskSettings": {"epssBands": None, "criticalityDefaults": None, "epssStaleAfterDays": None, "defaultLikelihood": None,
                                  "exposureSteps": None, "mitigationSteps": None}}
        self.assertEqual(effective(mixed), DEFAULTS)
        # a valid field next to a null one still applies
        self.assertEqual(effective({"riskSettings": {"epssBands": None, "exposureSteps": 2, "criticalityDefaults": {"server": 3}}}),
                         {**DEFAULTS, "exposureSteps": 2, "criticalityDefaults": {"server": 3}})
        # junk inside a band or a criticality map is skipped as a whole field, whatever the junk is
        for stored in ({"epssBands": {"veryHigh": None}}, {"epssBands": {"high": [0.1]}}, {"criticalityDefaults": {"server": None}}, {"criticalityDefaults": {5: 2}},
                       {"epssBands": {3: 0.1}}):
            with self.subTest(stored=stored):
                self.assertEqual(effective({"riskSettings": stored}), DEFAULTS)

    def test_a_policy_holding_null_does_not_break_the_formula_the_epss_explanation_or_the_enrichment(self):
        damaged = {**DEFAULT_POLICY, "riskSettings": {"epssBands": None, "criticalityDefaults": None, "epssStaleAfterDays": None, "defaultLikelihood": None,
                                                     "exposureSteps": None, "mitigationSteps": None}}
        for pinned in (scores(kev=False, epss=0.6, epss_age=10), scores(kev=False, epss=0.6, epss_age=45), scores(kev=True), scores(kev=None, epss=None)):
            with self.subTest(pinned=pinned):
                self.assertEqual(run(damaged, pinned=pinned), run(pinned=pinned))
        flagged = inputs(exposure={SERVER: {"internetFacing": True}}, mitigations=[mitigation("vuln-x")], at=AT)
        self.assertEqual(run(damaged, pinned=scores(kev=True), inputs=flagged, record_id="vuln-x"), run(pinned=scores(kev=True), inputs=flagged, record_id="vuln-x"))
        self.assertEqual(policy_digest(damaged), policy_digest(DEFAULT_POLICY))
        snap = snapshot(findings=[finding(severity="Yuqori")], candidates=[candidate(scores(kev=False, epss=0.6, epss_age=10))])
        plain = enrich(deepcopy(snap), {"policy": validate_policy(DEFAULT_POLICY)})
        broken = enrich(deepcopy(snap), {"policy": damaged})
        self.assertEqual(broken["findings"][0]["contextRisk"], plain["findings"][0]["contextRisk"])
        self.assertEqual(broken["devices"][0]["advisories"][0]["candidateRisk"], plain["devices"][0]["advisories"][0]["candidateRisk"])

    def test_a_damaged_stored_value_is_ignored_field_by_field_and_never_raises(self):
        damaged = {"riskSettings": {"epssStaleAfterDays": "x", "exposureSteps": 2, "epssBands": {"veryHigh": 0.1, "high": 0.4}, "defaultLikelihood": "Past",
                                    "criticalityDefaults": {"server": 9}}}
        self.assertEqual(effective(damaged), {**DEFAULTS, "exposureSteps": 2})
        for junk in (None, "x", 5, [], {"riskSettings": "x"}, {"riskSettings": None}):
            self.assertEqual(effective(junk), DEFAULTS)


class FormulaTests(unittest.TestCase):
    def test_a_stricter_stale_limit_stops_a_recent_epss_value_from_counting(self):
        pinned = scores(kev=False, epss=0.6, epss_age=10)
        self.assertEqual(run(pinned=pinned)["likelihood"], 4)  # the default limit (30 days) accepts a 10 day old value
        strict = run(policy_with(epssStaleAfterDays=5), pinned=pinned)
        self.assertEqual(factor(strict, "epss")["state"], "stale")
        self.assertEqual(strict["likelihood"], 2)  # no usable EPSS: the stated default likelihood
        self.assertTrue(strict["provisional"])
        info, value = explain_epss(pinned, 5)
        self.assertEqual(info["state"], "stale")
        self.assertIsNone(value)

    def test_a_longer_stale_limit_accepts_an_older_value(self):
        pinned = scores(kev=False, epss=0.6, epss_age=45)
        self.assertEqual(factor(run(pinned=pinned), "epss")["state"], "stale")
        longer = run(policy_with(epssStaleAfterDays=90), pinned=pinned)
        self.assertEqual((factor(longer, "epss")["state"], longer["likelihood"]), ("used", 4))

    def test_the_epss_bands_move_the_likelihood(self):
        pinned = scores(kev=False, epss=0.3)
        self.assertEqual(run(pinned=pinned)["likelihood"], 3)
        higher = run(policy_with(epssBands={"veryHigh": 0.25, "high": 0.1, "medium": 0.01}), pinned=pinned)
        self.assertEqual(higher["likelihood"], 4)
        lower_floor = scores(kev=False, epss=0.015)
        self.assertEqual(run(pinned=lower_floor)["likelihood"], 2)
        self.assertEqual(run(policy_with(epssBands={"veryHigh": 0.5, "high": 0.1, "medium": 0.02}), pinned=lower_floor)["likelihood"], 1)

    def test_kev_always_wins_whatever_the_settings(self):
        pinned = scores(kev=True, epss=0.001)
        for settings in ({}, {"epssBands": {"veryHigh": 0.9, "high": 0.5, "medium": 0.1}}, {"epssStaleAfterDays": 1}, {"mitigationSteps": 0}):
            self.assertEqual(run(policy_with(**settings), pinned=pinned)["likelihood"], 4)

    def test_the_default_likelihood_applies_without_kev_or_epss_and_stays_provisional(self):
        none = run(policy_with(defaultLikelihood="Yuqori"), pinned=scores(kev=None, epss=None))
        self.assertEqual((none["likelihood"], none["provisional"]), (3, True))
        self.assertIn("Yuqori", factor(none, "default")["text"])
        self.assertEqual(run(pinned=scores(kev=None, epss=None))["likelihood"], 2)

    def test_exposure_and_mitigation_steps(self):
        flagged = inputs(exposure={SERVER: {"internetFacing": True}}, at=AT)
        base = run(pinned=scores(kev=False, epss=0.001), inputs=flagged)
        wider = run(policy_with(exposureSteps=2), pinned=scores(kev=False, epss=0.001), inputs=flagged)
        self.assertEqual(wider["likelihood"] - base["likelihood"], 1)
        self.assertEqual(factor(wider, "exposure")["weight"], 2)
        covered = inputs(mitigations=[mitigation("vuln-x")], at=AT)
        with_credit = run(pinned=scores(kev=True), inputs=covered, record_id="vuln-x")
        self.assertTrue(with_credit["mitigated"])
        no_credit = run(policy_with(mitigationSteps=0), pinned=scores(kev=True), inputs=covered, record_id="vuln-x")
        self.assertFalse(no_credit["mitigated"])
        self.assertEqual(no_credit["likelihood"], 4)
        self.assertEqual((factor(no_credit, "mitigation")["state"], factor(no_credit, "mitigation")["weight"]), ("active", 0))
        self.assertIn("0 pog‘ona", factor(no_credit, "mitigation")["text"])
        # an expired mitigation never counts, whatever the setting
        late = inputs(mitigations=[mitigation("vuln-x", expires=-0.5)], at=AT)
        self.assertFalse(run(pinned=scores(kev=True), inputs=late, record_id="vuln-x")["mitigated"])

    def test_category_criticality_default_is_the_last_resort_and_stays_provisional(self):
        policy = policy_with(criticalityDefaults={"server": 3})
        used = run(policy)
        self.assertEqual((used["criticality"]["level"], used["criticality"]["source"], used["criticality"]["group"]), (3, "default", "server"))
        self.assertTrue(used["provisional"])
        self.assertIn("administrator belgilagan", factor(used, "criticality")["text"])
        self.assertEqual(used["impact"], 3)
        self.assertIsNone(run(policy_with(criticalityDefaults={"printer": 3}))["criticality"]["level"])
        # everything the operator or the policy states beats the default
        by_operator = run(policy, inputs=inputs(devices={SERVER: criticality(2)}, at=AT))
        self.assertEqual((by_operator["criticality"]["level"], by_operator["criticality"]["source"]), (2, "device"))
        by_group = run(policy, inputs=inputs(groups={"server": criticality(4)}, at=AT))
        self.assertEqual(by_group["criticality"]["source"], "group")
        by_policy = run(validate_policy({**policy, "assetCriticality": {"host-1": 1}}), pinned=scores(kev=True))
        self.assertEqual((by_policy["criticality"]["level"], by_policy["criticality"]["source"]), (1, "policy"))
        self.assertFalse(by_policy["provisional"])  # a policy value for this very device is a stated decision about it
        self.assertTrue(run(policy, pinned=scores(kev=True))["provisional"])  # ... while the category default alone keeps the result provisional

    def test_a_device_without_a_category_gets_no_default(self):
        result = run(policy_with(criticalityDefaults={"server": 4}), device=device(category=None))
        self.assertIsNone(result["criticality"]["level"])


class DigestTests(unittest.TestCase):
    def test_a_changed_setting_changes_the_digest_so_the_reassessment_sees_it(self):
        base = policy_digest(DEFAULT_POLICY)
        digests = {policy_digest(policy_with(**settings)) for settings in ({"exposureSteps": 2}, {"epssStaleAfterDays": 60}, {"mitigationSteps": 0},
                                                                         {"defaultLikelihood": "Yuqori"}, {"criticalityDefaults": {"server": 2}},
                                                                         {"epssBands": {"veryHigh": 0.6, "high": 0.2, "medium": 0.02}})}
        self.assertEqual(len(digests), 6)
        self.assertNotIn(base, digests)
        one, two = policy_with(exposureSteps=2), policy_with(exposureSteps=2)
        self.assertEqual(policy_digest(one), policy_digest(two))
        self.assertNotEqual(basis({}, policy_version=3, policy=DEFAULT_POLICY)["policy"], basis({}, policy_version=3, policy=one)["policy"])

    def test_enrich_uses_the_settings_and_records_them_in_the_basis(self):
        snap = snapshot(findings=[finding(severity="Yuqori")])
        plain = enrich(deepcopy(snap), {"policy": validate_policy({**DEFAULT_POLICY, "version": 2})})
        changed = enrich(deepcopy(snap), {"policy": validate_policy({**DEFAULT_POLICY, "version": 3, "riskSettings": {"defaultLikelihood": "Yuqori"}})})
        self.assertNotEqual(plain["risk"]["basis"]["policy"], changed["risk"]["basis"]["policy"])
        self.assertEqual(plain["findings"][0]["contextRisk"]["likelihood"], 2)
        self.assertEqual(changed["findings"][0]["contextRisk"]["likelihood"], 3)
        self.assertEqual(changed["risk"]["algorithm"], plain["risk"]["algorithm"])

    def test_candidate_risk_uses_the_stale_limit(self):
        pinned = scores(kev=False, epss=0.6, epss_age=10)
        snap = snapshot(findings=[], candidates=[candidate(pinned)])
        default = enrich(deepcopy(snap), {"policy": validate_policy(DEFAULT_POLICY)})
        strict = enrich(deepcopy(snap), {"policy": validate_policy({**DEFAULT_POLICY, "riskSettings": {"epssStaleAfterDays": 5}})})
        first = default["devices"][0]["advisories"][0]["candidateRisk"]
        second = strict["devices"][0]["advisories"][0]["candidateRisk"]
        states = lambda risk: next(item["state"] for item in risk["factors"] if item["id"] == "epss")  # noqa: E731
        self.assertEqual((states(first), states(second)), ("used", "stale"))


if __name__ == "__main__":
    unittest.main()
