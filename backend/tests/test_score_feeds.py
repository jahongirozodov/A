"""KEV, EPSS and NVD CVSS source files are normalised from local bytes only; damaged, truncated or contradicting input is refused.

Inputs are synthetic and shaped like the published formats (see tools/score_feeds.py); nothing is fetched.
"""
from __future__ import annotations

import gzip
import json
import unittest

from arkon.knowledge_scores import ScoreCatalogue
from backend.tests.package_fixtures import V31_CRITICAL, V31_MEDIUM, V40_HIGH, day
from tools.score_feeds import normalise_epss, normalise_kev, normalise_nvd_cvss, read_maybe_gzip

RETRIEVED = "2026-12-01T00:00:00Z"


def kev_bytes(rows=None, **overrides):
    document = {"title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2026.12.01", "dateReleased": "2026-12-01T14:30:00.000Z",
                "count": 2, "vulnerabilities": rows if rows is not None else [
                    {"cveID": "CVE-2026-99002", "vendorProject": "Fixture", "product": "tool", "vulnerabilityName": "Fixture bug",
                     "dateAdded": "2026-11-20", "shortDescription": "Synthetic.", "requiredAction": "Apply.", "dueDate": "2026-12-11",
                     "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": []},
                    {"cveID": "CVE-2026-99001", "vendorProject": "Fixture", "product": "tool", "vulnerabilityName": "Other bug",
                     "dateAdded": "2026-11-21", "dueDate": "2026-12-12", "knownRansomwareCampaignUse": "Unknown"}]}
    document.update(overrides)
    return json.dumps(document).encode()


def epss_bytes(rows=None, header="#model_version:v2026.12.01,score_date:2026-12-01T12:55:00Z"):
    rows = rows if rows is not None else ["CVE-2026-99001,0.00043,0.07", "CVE-2026-99002,0.51234,0.97", "CVE-2026-99003,1.00000,1.0"]
    return "\n".join([header, "cve,epss,percentile", *rows, ""]).encode()


def nvd_page(entries, *, total=None, start=0, per_page=2000, **overrides):
    document = {"resultsPerPage": per_page, "startIndex": start, "totalResults": total if total is not None else len(entries),
                "format": "NVD_CVE", "version": "2.0", "timestamp": "2026-12-01T00:00:00.000", "vulnerabilities": entries}
    document.update(overrides)
    return document


def nvd_entry(cve="CVE-2026-99001", **metrics):
    value = {"cve": {"id": cve, "vulnStatus": "Analyzed", "metrics": metrics}}
    return value


def v31(vector=V31_CRITICAL, score=9.8, source="nvd@nist.gov", kind="Primary"):
    return {"source": source, "type": kind, "cvssData": {"version": "3.1", "vectorString": vector, "baseScore": score}}


def v40(vector=V40_HIGH, score=8.8, source="nvd@nist.gov", kind="Primary"):
    return {"source": source, "type": kind, "cvssData": {"version": "4.0", "vectorString": vector, "baseScore": score}}


class KevTests(unittest.TestCase):
    def test_catalogue_is_normalised_sorted_and_accepted_by_the_runtime_validator(self):
        document = normalise_kev(kev_bytes(), retrieved_at=RETRIEVED)
        self.assertEqual([row["cveID"] for row in document["records"]], ["CVE-2026-99001", "CVE-2026-99002"])
        self.assertEqual(document["catalogVersion"], "2026.12.01")
        self.assertEqual(document["source"]["retrievedAt"], RETRIEVED)
        self.assertTrue(document["source"]["url"].startswith("https://www.cisa.gov/"))
        self.assertNotIn("shortDescription", document["records"][0], "free text from the source is not carried")
        catalogue = ScoreCatalogue()
        catalogue.add_kev(document)
        self.assertEqual(catalogue.kev["CVE-2026-99002"]["knownRansomwareCampaignUse"], "Known")

    def test_gzip_input_is_read_and_a_decompression_bomb_is_refused(self):
        self.assertEqual(len(normalise_kev(gzip.compress(kev_bytes()), retrieved_at=RETRIEVED)["records"]), 2)
        with self.assertRaises(ValueError):
            read_maybe_gzip(gzip.compress(b"0" * 5000), limit=1000)

    def test_damaged_truncated_or_inconsistent_files_are_refused(self):
        bad = {
            "empty": b"", "not json": b"{oops", "list": b"[]", "truncated": kev_bytes()[:-30],
            "count mismatch": kev_bytes(count=5), "no version": kev_bytes(catalogVersion=None), "no date": kev_bytes(dateReleased=7),
            "not objects": kev_bytes(rows=["CVE-2026-99001"]), "duplicate": kev_bytes(rows=json.loads(kev_bytes())["vulnerabilities"] * 2, count=4),
            "bad cve": kev_bytes(rows=[{"cveID": "99001", "dateAdded": "2026-11-20", "dueDate": "2026-12-11", "knownRansomwareCampaignUse": "Known"}], count=1),
            "bad flag": kev_bytes(rows=[{"cveID": "CVE-2026-99001", "dateAdded": "2026-11-20", "dueDate": "2026-12-11", "knownRansomwareCampaignUse": "yes"}], count=1),
            "missing date": kev_bytes(rows=[{"cveID": "CVE-2026-99001", "dateAdded": "2026-11-20", "knownRansomwareCampaignUse": "Known"}], count=1),
        }
        for label, data in bad.items():
            with self.subTest(label), self.assertRaises(ValueError):
                normalise_kev(data, retrieved_at=RETRIEVED)
        with self.assertRaises(ValueError):
            normalise_kev(kev_bytes(), retrieved_at="yesterday")

    def test_duplicate_keys_in_the_source_json_are_refused(self):
        data = b'{"catalogVersion":"1","catalogVersion":"2","dateReleased":"2026-12-01T00:00:00Z","vulnerabilities":[]}'
        with self.assertRaises(ValueError):
            normalise_kev(data, retrieved_at=RETRIEVED)


class EpssTests(unittest.TestCase):
    def test_csv_is_normalised_with_model_version_and_date(self):
        document = normalise_epss(epss_bytes(), retrieved_at=RETRIEVED)
        self.assertEqual((document["modelVersion"], document["modelDate"]), ("v2026.12.01", "2026-12-01T12:55:00Z"))
        self.assertEqual(document["scores"][0], ["CVE-2026-99001", 0.00043, 0.07])
        self.assertEqual(len(document["scores"]), 3)
        ScoreCatalogue().add_epss(document)

    def test_gzip_and_restriction_to_the_package_cves(self):
        document = normalise_epss(gzip.compress(epss_bytes()), retrieved_at=RETRIEVED, only={"CVE-2026-99002", "CVE-2026-99777"})
        self.assertEqual([row[0] for row in document["scores"]], ["CVE-2026-99002"], "a CVE outside the list is simply not scored")

    def test_damaged_or_ambiguous_csv_is_refused(self):
        bad = {
            "empty": b"", "no model header": b"cve,epss,percentile\nCVE-2026-99001,0.1,0.1\n", "bad header": epss_bytes(header="#model_version:latest"),
            "no rows": epss_bytes(rows=[]), "wrong columns": b"#model_version:v2026.12.01,score_date:2026-12-01T00:00:00Z\ncve,score\nCVE-2026-99001,0.1\n",
            "short row": epss_bytes(rows=["CVE-2026-99001,0.1"]), "truncated row": epss_bytes(rows=["CVE-2026-99001,0.1,0."]),
            "above one": epss_bytes(rows=["CVE-2026-99001,1.5,0.5"]), "negative": epss_bytes(rows=["CVE-2026-99001,-0.1,0.5"]),
            "text": epss_bytes(rows=["CVE-2026-99001,high,0.5"]), "bad cve": epss_bytes(rows=["CVE-26-1,0.1,0.1"]),
            "duplicate": epss_bytes(rows=["CVE-2026-99001,0.1,0.1", "CVE-2026-99001,0.2,0.2"]), "not utf8": b"\xff\xfe\x00",
            "extra column": epss_bytes(rows=["CVE-2026-99001,0.1,0.1,0.3"]),
        }
        for label, data in bad.items():
            with self.subTest(label), self.assertRaises(ValueError):
                normalise_epss(data, retrieved_at=RETRIEVED)


class NvdCvssTests(unittest.TestCase):
    def test_versions_31_and_40_are_kept_separately_with_source_and_type(self):
        page = nvd_page([nvd_entry(cvssMetricV31=[v31(), v31(V31_MEDIUM, 5.4, "vendor@example.invalid", "Secondary")], cvssMetricV40=[v40()],
                                   cvssMetricV2=[{"cvssData": {"version": "2.0"}}])])
        document, report = normalise_nvd_cvss([page], retrieved_at=RETRIEVED)
        record, = document["records"]
        self.assertEqual([(item["version"], item["baseScore"], item["type"]) for item in record["metrics"]],
                         [("3.1", 9.8, "Primary"), ("3.1", 5.4, "Secondary"), ("4.0", 8.8, "Primary")])
        self.assertEqual(report["skippedVersion"], 1)
        catalogue = ScoreCatalogue()
        catalogue.add_cvss(document)
        self.assertEqual(catalogue.lookup("CVE-2026-99001")["cvss"]["v40"]["baseScore"], 8.8)

    def test_contradicting_or_invalid_entries_are_left_out_and_counted_never_corrected(self):
        page = nvd_page([nvd_entry("CVE-2026-99001", cvssMetricV31=[v31(V31_CRITICAL, 4.0)]),
                         nvd_entry("CVE-2026-99002", cvssMetricV31=[v31("CVSS:3.1/AV:N", 9.8)]),
                         nvd_entry("CVE-2026-99003", cvssMetricV31=[v31(V31_MEDIUM, 5.4)])])
        document, report = normalise_nvd_cvss([page], retrieved_at=RETRIEVED)
        self.assertEqual([row["id"] for row in document["records"]], ["CVE-2026-99003"])
        self.assertEqual(len(report["skippedInvalid"]), 2)

    def test_cve_without_usable_score_gets_no_record_so_it_stays_unknown(self):
        document, _ = normalise_nvd_cvss([nvd_page([nvd_entry("CVE-2026-99001"), nvd_entry("CVE-2026-99002", cvssMetricV31=[v31()])])], retrieved_at=RETRIEVED)
        self.assertEqual([row["id"] for row in document["records"]], ["CVE-2026-99002"])

    def test_rejected_cves_are_skipped(self):
        entry = nvd_entry("CVE-2026-99001", cvssMetricV31=[v31()])
        entry["cve"]["vulnStatus"] = "Rejected"
        document, report = normalise_nvd_cvss([nvd_page([entry])], retrieved_at=RETRIEVED)
        self.assertEqual((document["records"], report["rejectedCves"]), ([], 1))

    def test_conflicting_scores_from_one_source_are_refused(self):
        page = nvd_page([nvd_entry(cvssMetricV31=[v31(), v31(V31_MEDIUM, 5.4)])])
        with self.assertRaises(ValueError):
            normalise_nvd_cvss([page], retrieved_at=RETRIEVED)

    def test_wrong_format_or_truncated_pages_are_refused(self):
        entries = [nvd_entry("CVE-2026-99001", cvssMetricV31=[v31()])]
        bad = [
            [], [{"format": "other"}], [nvd_page(entries, version="1.0")], [nvd_page(entries, vulnerabilities="x")],
            [nvd_page(entries, total=5, per_page=10)], [nvd_page(entries, total="1")], [nvd_page(entries, start=-1)],
            [nvd_page([{"cve": {"id": "bad"}}])], [nvd_page([{"nocve": 1}])], [nvd_page([nvd_entry(cvssMetricV31="x")]) ],
        ]
        for label, documents in enumerate(bad):
            with self.subTest(label), self.assertRaises(ValueError):
                normalise_nvd_cvss(documents, retrieved_at=RETRIEVED)
        normalise_nvd_cvss([nvd_page(entries, total=5, per_page=1)], retrieved_at=RETRIEVED)  # a full page that is not the last one is fine
        normalise_nvd_cvss([nvd_page(entries, total=3, start=2, per_page=2)], retrieved_at=RETRIEVED)  # the last page

    def test_the_source_description_names_the_official_service(self):
        document, _ = normalise_nvd_cvss([nvd_page([nvd_entry(cvssMetricV31=[v31()])])], retrieved_at=RETRIEVED)
        self.assertEqual(document["source"]["name"], "NVD")
        self.assertTrue(document["source"]["url"].startswith("https://services.nvd.nist.gov/"))


if __name__ == "__main__":
    unittest.main()
