"""KEV and EPSS raise the review priority of a CVE candidate and never turn it into a finding (RISK-04, VUL-05, VUL-06)."""
from copy import deepcopy
import unittest

from arkon.analysis import DEFAULT_POLICY, enrich, risk_for
from arkon.candidate_risk import candidate_risk
from arkon.knowledge_scores import ScoreCatalogue
from backend.tests.package_fixtures import V31_CRITICAL, V31_MEDIUM, cvss_document, day, epss_document, iso, kev_document, metric

CVE = "CVE-2026-99001"


def catalogue(kev=True, epss=0.5, cvss=True, epss_age=1, kev_released=1):
    result = ScoreCatalogue()
    if cvss:
        result.add_cvss(cvss_document([{"id": CVE, "metrics": [metric()]}]))
    if kev is not None:
        records = [{"cveID": CVE, "dateAdded": day(20), "dueDate": day(-1), "knownRansomwareCampaignUse": "Known"}] if kev else []
        result.add_kev(kev_document(records, released=kev_released))
    if epss is not None:
        result.add_epss(epss_document([[CVE, epss, 0.9]] if epss is not False else [], model_age=epss_age))
    return result


def candidate(scores=None, **extra):
    base = {"id": "cand-1", "advisoryId": CVE, "deviceId": "host-1", "ip": "192.0.2.4", "matchStatus": "candidate",
            "source": "offline_knowledge", "confidence": "tentative", "manualValidationRequired": True}
    if scores is not None:
        base["scores"] = scores
    return {**base, **extra}


def view(**kwargs):
    return catalogue(**kwargs).lookup(CVE)


def factors(result):
    return {factor["id"]: factor for factor in result["factors"]}


class CandidateRiskTests(unittest.TestCase):
    def rate(self, scores=None, policy=None, device=None, **extra):
        return candidate_risk(candidate(scores, **extra), device or {"id": "host-1"}, policy or DEFAULT_POLICY, risk_for)

    def test_every_factor_is_reported_separately_with_source_and_date(self):
        result = self.rate(view())
        by_id = factors(result)
        self.assertEqual(set(by_id), {"cvss", "kev", "epss", "criticality"})
        self.assertEqual((by_id["cvss"]["state"], by_id["cvss"]["value"]), ("used", 9.8))
        self.assertIn("CVSS 3.1: 9.8", by_id["cvss"]["text"])
        self.assertEqual(by_id["kev"]["state"], "listed")
        self.assertIn("(test fixture)", by_id["kev"]["source"])
        self.assertEqual((by_id["epss"]["state"], by_id["epss"]["score"]), ("used", 0.5))
        self.assertTrue(by_id["epss"]["date"])
        self.assertEqual(by_id["criticality"]["state"], "unknown")

    def test_candidate_is_never_confirmed_whatever_the_scores_say(self):
        result = self.rate(view())
        self.assertTrue(result["candidateOnly"])
        self.assertIs(result["confirmed"], False)
        self.assertEqual(result["kind"], "candidate")
        self.assertIn("tasdiqlangan topilmaga aylantirmaydi", result["note"])

    def test_kev_listing_raises_priority_over_the_same_cve_without_it(self):
        listed = self.rate(view(kev=True, epss=False))
        not_listed = self.rate(view(kev=False, epss=False))
        self.assertEqual(listed["priority"], "P0")
        self.assertGreater(listed["likelihood"], not_listed["likelihood"])
        self.assertNotEqual(listed["priority"], not_listed["priority"])
        self.assertEqual(factors(not_listed)["kev"]["state"], "not_listed")

    def test_epss_tiers_follow_the_published_thresholds(self):
        likelihood = {score: self.rate(view(kev=False, epss=score, cvss=False), severity="high")["likelihood"]
                      for score in (0.0, 0.005, 0.02, 0.3, 0.7)}
        self.assertEqual(likelihood, {0.0: 1, 0.005: 1, 0.02: 2, 0.3: 3, 0.7: 4})

    def test_stale_epss_is_shown_but_not_used(self):
        stale = self.rate(view(kev=False, epss=0.9, epss_age=45))
        by_id = factors(stale)
        self.assertEqual(by_id["epss"]["state"], "stale")
        self.assertEqual(by_id["epss"]["score"], 0.9)
        self.assertIn("hisobga olinmadi", by_id["epss"]["text"])
        fresh = self.rate(view(kev=False, epss=0.9))
        self.assertGreater(fresh["likelihood"], stale["likelihood"])
        self.assertTrue(stale["provisional"], "with no usable KEV or EPSS signal the result stays provisional")

    def test_missing_datasets_are_unknown_and_never_read_as_zero_risk(self):
        none = self.rate(None)
        by_id = factors(none)
        self.assertEqual([by_id[key]["state"] for key in ("cvss", "kev", "epss")], ["unknown"] * 3)
        self.assertTrue(none["provisional"])
        self.assertEqual(none["level"], risk_for({"severity": "O‘rta"}, {"id": "host-1"}, DEFAULT_POLICY)["level"])
        only_kev = self.rate({"kev": view()["kev"], "cvss": {"state": "unknown"}, "epss": {"state": "unknown"}})
        self.assertEqual(factors(only_kev)["epss"]["state"], "unknown")
        self.assertEqual(only_kev["likelihood"], 4, "KEV alone is enough to raise the likelihood; the missing EPSS dataset adds nothing")

    def test_cve_absent_from_the_loaded_datasets_adds_nothing(self):
        scores = catalogue().lookup("CVE-2026-99555")
        result = self.rate(scores)
        by_id = factors(result)
        self.assertEqual((by_id["cvss"]["state"], by_id["kev"]["state"], by_id["epss"]["state"]), ("absent", "not_listed", "not_scored"))
        self.assertIn("ekspluatatsiya yo‘qligini bildirmaydi", by_id["kev"]["text"])

    def test_record_severity_is_the_labelled_fallback_when_there_is_no_cvss(self):
        result = self.rate(None, severity="critical")
        self.assertIn("CVSS emas", factors(result)["cvss"]["text"])
        self.assertEqual(result["impact"], 4)

    def test_an_informational_or_unknown_record_severity_is_labelled_not_silently_medium(self):
        info = self.rate(None, severity="info")
        self.assertEqual(info["impact"], 1)
        self.assertIn("‘info’ (axborot)", factors(info)["cvss"]["text"])
        unknown = self.rate(None, severity="unknown")
        self.assertEqual(unknown["impact"], 2)
        self.assertIn("noma’lum", factors(unknown)["cvss"]["text"])
        self.assertTrue(unknown["provisional"])
        # KEV still raises the likelihood of an informational match; it stays a candidate
        listed = self.rate(view(kev=True, epss=False, cvss=False), severity="info")
        self.assertEqual((listed["likelihood"], listed["confirmed"]), (4, False))

    def test_cvss_31_and_40_are_both_listed_and_the_higher_rating_drives_severity(self):
        document = cvss_document([{"id": CVE, "metrics": [metric(V31_MEDIUM, 5.4), metric("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3, "4.0")]}])
        scores = ScoreCatalogue()
        scores.add_cvss(document)
        result = self.rate(scores.lookup(CVE))
        text = factors(result)["cvss"]["text"]
        self.assertIn("CVSS 3.1: 5.4", text)
        self.assertIn("CVSS 4.0: 9.3", text)
        self.assertEqual(factors(result)["cvss"]["value"], 9.3)

    def test_confirmed_asset_criticality_is_a_separate_factor(self):
        policy = {**deepcopy(DEFAULT_POLICY), "assetCriticality": {"host-1": 4}}
        result = self.rate(view(kev=False, epss=False), policy=policy)
        self.assertEqual(factors(result)["criticality"], {"id": "criticality", "label": "Aktiv muhimligi", "state": "used", "value": 4,
                                                          "text": "Aktivning tasdiqlangan biznes muhimligi hisobga olindi."})
        self.assertGreaterEqual(result["impact"], 4)

    def test_malformed_scores_never_raise_and_stay_unknown(self):
        for scores in ("x", 5, [], {"cvss": "bad", "kev": None, "epss": 3}, {"kev": {"state": "weird"}}):
            with self.subTest(scores=scores):
                result = self.rate(scores)
                self.assertEqual(factors(result)["kev"]["state"], "unknown")
                self.assertIs(result["confirmed"], False)

    def test_a_stored_score_block_with_values_outside_the_scales_is_not_used(self):
        good = view(kev=False)
        without_epss = self.rate(view(kev=False, epss=False))
        for label, epss in {"string": "0.9", "bool": True, "int above one": 7, "negative": -0.1, "nan": float("nan"), "infinity": float("inf"),
                            "bad percentile": 0.5}.items():
            with self.subTest(epss=label):
                block = {**good["epss"], "score": epss}
                if label == "bad percentile":
                    block = {**good["epss"], "percentile": "high"}
                result = factors(self.rate({**good, "epss": block}))["epss"]
                self.assertEqual(result["state"], "unknown")
                self.assertNotIn("used", result["text"].lower())
                self.assertEqual(self.rate({**good, "epss": block})["likelihood"], without_epss["likelihood"], "an unusable EPSS value raises nothing")
        both = ScoreCatalogue()
        both.add_cvss(cvss_document([{"id": CVE, "metrics": [metric(V31_MEDIUM, 5.4), metric("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3, "4.0")]}]))
        pair = both.lookup(CVE)
        for label, score in {"above ten": 99, "negative": -3, "string": "9.8", "bool": True, "nan": float("nan")}.items():
            with self.subTest(cvss=label):
                block = {**pair["cvss"], "v31": {**pair["cvss"]["v31"], "baseScore": score}, "v40": {**pair["cvss"]["v40"], "baseScore": score}}
                result = factors(self.rate({**pair, "cvss": block}))["cvss"]
                self.assertEqual(result["state"], "unknown")
                self.assertNotIn("value", result)
        # one valid and one invalid CVSS value: only the valid one counts
        block = {**pair["cvss"], "v31": {**pair["cvss"]["v31"], "baseScore": 99}}
        result = factors(self.rate({**pair, "cvss": block}))["cvss"]
        self.assertEqual((result["state"], result["value"]), ("used", 9.3))


class EnrichTests(unittest.TestCase):
    def snapshot(self):
        device = {"id": "host-1", "ip": "192.0.2.4", "checks": [], "findings": [], "advisories": [
            candidate(view(), id="cand-kev"), candidate(view(kev=False, epss=False), id="cand-plain", advisoryId="CVE-2026-99002")]}
        return {"auditId": "a1", "source": "network", "demo": False, "devices": [device], "findings": [],
                "advisories": deepcopy(device["advisories"]), "coverage": {"planned": 1}}

    def test_candidates_are_rated_and_summarised_separately_from_findings(self):
        original = self.snapshot()
        result = enrich(original, {})
        rated = {item["id"]: item["candidateRisk"] for item in result["devices"][0]["advisories"]}
        self.assertEqual(rated["cand-kev"]["priority"], "P0")
        self.assertNotIn("candidateRisk", original["devices"][0]["advisories"][0], "the stored snapshot is not modified")
        summary = result["risk"]["candidates"]
        self.assertEqual((summary["total"], summary["kevListed"], summary["confirmed"]), (2, 1, 0))
        self.assertEqual(sum(summary["byPriority"].values()), 2)
        self.assertEqual(result["risk"]["counts"], {"Past": 0, "O‘rta": 0, "Yuqori": 0, "Kritik": 0})
        self.assertIsNone(result["risk"]["highest"], "candidates do not set the highest finding level")
        self.assertEqual(result["findings"], [])
        self.assertEqual({item["matchStatus"] for item in result["advisories"]}, {"candidate"})
        self.assertTrue(all("candidateRisk" in item for item in result["advisories"]))

    def test_snapshot_without_candidates_or_scores_still_enriches(self):
        result = enrich({"auditId": "a2", "source": "network", "demo": False, "devices": [{"id": "h", "checks": []}], "findings": [],
                         "coverage": {"planned": 1}}, {})
        self.assertEqual(result["risk"]["candidates"]["total"], 0)
        plain = enrich({"auditId": "a3", "source": "network", "demo": False, "findings": [], "coverage": {"planned": 0},
                        "devices": [{"id": "h", "checks": [], "advisories": [candidate(None, deviceId="h")]}]}, {})
        self.assertEqual(plain["risk"]["candidates"]["withoutScoreData"], 1)


if __name__ == "__main__":
    unittest.main()
