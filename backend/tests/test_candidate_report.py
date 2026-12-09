"""The technical report lists CVE candidates with their CVSS 3.1/4.0, KEV and EPSS badges, sources and dates, apart from the findings."""
import json
import unittest

from arkon.analysis import DEFAULT_POLICY, risk_for
from arkon.candidate_risk import candidate_risk
from arkon.knowledge_scores import ScoreCatalogue
from arkon.reports import render_report
from backend.tests.package_fixtures import cvss_document, day, epss_document, kev_document, metric
from backend.tests.test_storage_reports import snapshot

CVE = "CVE-2026-99001"


def scores(epss_age=1):
    catalogue = ScoreCatalogue()
    catalogue.add_cvss(cvss_document([{"id": CVE, "metrics": [metric()]}]))
    catalogue.add_kev(kev_document([{"cveID": CVE, "dateAdded": day(20), "dueDate": day(-1), "knownRansomwareCampaignUse": "Known"}]))
    catalogue.add_epss(epss_document([[CVE, 0.5, 0.9]], model_age=epss_age))
    return catalogue.lookup(CVE)


def candidate(**extra):
    base = {"id": "cand-1", "advisoryId": CVE, "deviceId": "host-1", "ip": "192.0.2.4", "source": "offline_knowledge", "matchStatus": "candidate",
            "observedProduct": "fixture-agent", "observedVersion": "1.2.5", "matchBasis": "cpe_configuration", "knowledgeSequence": 4}
    return {**base, **extra}


def report(*candidates, kind="technical", fmt="html"):
    run = snapshot()
    run["advisories"] = list(candidates)
    run["devices"][0]["advisories"] = list(candidates)
    return render_report(run, fmt, {"reportType": kind})[0].decode("utf-8")


class CandidateReportTests(unittest.TestCase):
    def test_every_score_is_listed_with_its_source_and_date_and_the_cve_appears_once(self):
        rated = candidate(scores=scores())
        rated["candidateRisk"] = candidate_risk(rated, {"id": "host-1"}, DEFAULT_POLICY, risk_for)
        section = report(rated).split("<h2>CVE nomzodlari</h2>")[1]
        self.assertEqual(section.count(CVE), 1)
        for expected in ("CVSS 3.1: 9.8", "NVD (test fixture)", "KEV: ro‘yxatda", "FIRST EPSS (test fixture) v2026.01.01", "EPSS: 0.5",
                         "tasdiqlanmagan nomzod", day(20)):
            self.assertIn(expected, section)
        self.assertIn("CVSS 4.0: yozuv yo‘q", section)  # the package carries no 4.0 vector for this CVE: named, not zero

    def test_a_package_without_score_data_is_named_unknown_never_zero(self):
        section = report(candidate()).split("<h2>CVE nomzodlari</h2>")[1]
        self.assertIn("Baho ma’lumoti yo‘q", section)
        self.assertIn("Hisoblanmagan", section)
        self.assertNotIn("EPSS: 0", section)

    def test_stale_epss_is_marked_and_not_counted(self):
        section = report(candidate(scores=scores(epss_age=45))).split("<h2>CVE nomzodlari</h2>")[1]
        self.assertIn("30 kundan eski, ustuvorlikka qo‘shilmadi", section)

    def test_ambiguity_vendor_advisory_and_nuclei_source_are_shown_and_never_called_findings(self):
        unsure = candidate(matchBasis="cpe_range_undecided", ambiguity={"reason": "version_not_numeric", "text": "Versiya sof raqamli emas."})
        vendor = candidate(id="cand-2", advisoryId="CVE-2026-99002", matchBasis="debian_package_version", vendorAdvisory="DSA-5999-1", fixedVersion="1.2.9-1+deb12u1")
        nuclei = candidate(id="cand-3", advisoryId="CVE-2026-99003", source="nuclei", matchBasis="nuclei_template", templateId="fixture-version-page",
                           observedProduct="Fixture version page", observedVersion="http://192.0.2.4:80/fixture-version")
        html = report(unsure, vendor, nuclei)
        section = html.split("<h2>CVE nomzodlari</h2>")[1]
        for expected in ("Noaniqlik sababi: Versiya sof raqamli emas.", "Vendor xabarnomasi: DSA-5999-1", "Nuclei shabloni: fixture-version-page (ekspluatatsiya qilinmagan)",
                         "1.2.9-1+deb12u1"):
            self.assertIn(expected, section)
        for identifier in ("CVE-2026-99001", "CVE-2026-99002", "CVE-2026-99003"):
            self.assertNotIn(identifier, html.split("<h2>CVE nomzodlari</h2>")[0])

    def test_the_other_report_types_do_not_list_candidates(self):
        for kind in ("management", "action_plan", "inventory"):
            with self.subTest(kind=kind):
                self.assertNotIn(CVE, report(candidate(scores=scores()), kind=kind))

    def test_json_report_keeps_scores_and_priority_on_the_candidate(self):
        rated = candidate(scores=scores())
        rated["candidateRisk"] = candidate_risk(rated, {"id": "host-1"}, DEFAULT_POLICY, risk_for)
        document = json.loads(report(rated, fmt="json"))
        stored, = document["snapshot"]["advisories"]
        self.assertFalse(stored["candidateRisk"]["confirmed"])
        self.assertEqual(stored["scores"]["kev"]["state"], "listed")
        self.assertEqual(document["snapshot"]["findings"][0]["id"], "finding-1", "candidates never join the findings")


if __name__ == "__main__":
    unittest.main()
