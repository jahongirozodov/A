"""Publisher feed tests use synthetic JSON and inject the fetching callback."""
from __future__ import annotations

import unittest
from urllib.parse import parse_qs, urlsplit

from tools.cve_feeds import gather_msrc, gather_nvd


NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MSRC = "https://api.msrc.microsoft.com/cvrf/v3.0"
WINDOW = {"start": "2024-02-01", "end": "2024-02-29"}
RULE = {
    "operator": "AND", "negate": False, "nodes": [
        {"operator": "OR", "cpeMatch": [{
            "vulnerable": True, "criteria": "cpe:2.3:a:fixture:sample:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "1.1", "versionEndExcluding": "2.0",
            "matchCriteriaId": "00000000-0000-0000-0000-000000000001",
        }]},
        {"operator": "OR", "negate": True, "cpeMatch": [{
            "vulnerable": False, "criteria": "cpe:2.3:o:fixture:os:*:*:*:*:*:*:*:*",
        }]},
    ],
}


def vulnerability(number, **fields):
    return {"cve": {"id": f"CVE-2024-{number:04}", "vulnStatus": "Analyzed", "configurations": [RULE],
                    "references": [{"url": "https://outside.example.invalid/ignored"}], **fields}}


def nvd_page(index, total, size, *items):
    return {"format": "NVD_CVE", "version": "2.0", "startIndex": index, "totalResults": total,
            "resultsPerPage": size, "vulnerabilities": list(items)}


class NvdFeedTests(unittest.TestCase):
    def test_fetches_complete_pages_and_preserves_nested_logic_without_links(self):
        pages = [nvd_page(0, 3, 2, vulnerability(1001), vulnerability(1002, vulnStatus="Rejected")),
                 nvd_page(2, 3, 1, vulnerability(1003, configurations=[]))]
        requests, pauses = [], []

        def fetch_json(url, *, headers=None):
            requests.append((url, headers))
            return pages[len(requests) - 1]

        actual = gather_nvd(fetch_json, **WINDOW, page_size=2, api_key="fixture-key", pause=pauses.append)
        self.assertEqual(actual, [{"kind": "nvd", "id": "CVE-2024-1001", "configurations": [RULE]}])
        args = [parse_qs(urlsplit(url).query) for url, _headers in requests]
        self.assertEqual([item["startIndex"] for item in args], [["0"], ["2"]])
        self.assertEqual(args[0]["lastModStartDate"], ["2024-02-01T00:00:00.000Z"])
        self.assertEqual(args[0]["lastModEndDate"], ["2024-02-29T23:59:59.999Z"])
        self.assertEqual(args[0]["resultsPerPage"], ["2"])
        self.assertTrue(all(url.partition("?")[0] == NVD and headers["apiKey"] == "fixture-key" for url, headers in requests))
        self.assertEqual(len(pauses), 1)
        self.assertGreaterEqual(pauses[0], 6)

    def test_incomplete_pages_or_duplicates_never_yield_partial_output(self):
        first = nvd_page(0, 3, 2, vulnerability(1001), vulnerability(1002))
        bad_pages = (nvd_page(2, 4, 1, vulnerability(1003)), nvd_page(1, 3, 1, vulnerability(1003)),
                     nvd_page(2, 3, 0), nvd_page(2, 3, 1, vulnerability(1001)))
        for second in bad_pages:
            with self.subTest(index=second["startIndex"], total=second["totalResults"]):
                pages = iter([first, second])
                with self.assertRaises(ValueError):
                    gather_nvd(lambda _url, **_kwargs: next(pages), **WINDOW, page_size=2, pause=lambda _seconds: None)

    def test_over_budget_and_malformed_applicability_are_rejected(self):
        with self.assertRaises(ValueError):
            gather_nvd(lambda _url, **_kwargs: nvd_page(0, 3, 2, vulnerability(1001), vulnerability(1002)),
                       **WINDOW, page_size=2, max_pages=1)
        for record in ({**RULE, "children": []}, {**RULE, "negate": "false"},
                       {**RULE, "nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": 1, "criteria": "cpe:2.3:a:test"}]}]},
                       {**RULE, "nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:test"}]}]}):
            with self.subTest(rule=record), self.assertRaises(ValueError):
                gather_nvd(lambda _url, **_kwargs: nvd_page(0, 1, 1, vulnerability(1001, configurations=[record])),
                           **WINDOW)

    def test_exact_id_is_mutually_exclusive_with_valid_explicit_interval(self):
        calls = []

        def fetch_json(url, **_kwargs):
            calls.append(url)
            return nvd_page(0, 1, 1, vulnerability(1001))

        self.assertEqual(gather_nvd(fetch_json, cve_id="CVE-2024-1001")[0]["id"], "CVE-2024-1001")
        self.assertEqual(parse_qs(urlsplit(calls[0]).query)["cveId"], ["CVE-2024-1001"])
        with self.assertRaises(ValueError):
            gather_nvd(fetch_json, cve_id="CVE-2024-1002")
        for selection in ({}, {**WINDOW, "cve_id": "CVE-2024-1001"}, {"start": "2024-01-01", "end": "2025-01-01"},
                          {"start": "2024-01-01T01:00:00", "end": "2024-01-01T08:00:00Z"},
                          {"start": "2024-01-01T01:00:00.0001Z", "end": "2024-01-01T08:00:00Z"}):
            with self.subTest(selection=selection), self.assertRaises(ValueError):
                gather_nvd(fetch_json, **selection)
        self.assertEqual(len(calls), 2)


def msrc_document():
    return {"ProductTree": {"FullProductName": [
        {"ProductID": "100", "Value": "Fixture for x64-based Systems", "CPE": "ignore"},
        {"ProductID": "101", "Value": "Fixture for ARM Systems"},
        {"ProductID": "102", "Value": "Not Affected Fixture"},
        {"ProductID": "103", "Value": "Fixture without reported fixed build"},
    ]}, "Vulnerability": [
        {"CVE": "CVE-2024-2001", "ProductStatuses": [{"Type": 3, "ProductID": ["100", "101", "103"]},
                                                   {"Type": 0, "ProductID": ["102"]}],
         "Remediations": [
             {"Type": 2, "ProductID": ["100", "101"], "FixedBuild": "10.0.1.22", "URL": "https://avoid.invalid/fix"},
             {"Type": 2, "ProductID": ["101"], "FixedBuild": "10.0.1.23"},
             {"Type": 5, "ProductID": ["103"], "FixedBuild": "10.0.1.24"},
             {"Type": 2, "ProductID": ["103"], "FixedBuild": "10.3"},
             {"Type": 2, "FixedBuild": "10.0.1.25"},
         ]},
         {"CVE": "CVE-2024-2002", "ProductStatuses": [{"Type": 0, "ProductID": ["102"]}]},
    ]}


class MsrcFeedTests(unittest.TestCase):
    def test_known_affected_uses_full_official_names_and_unambiguous_fixed_builds(self):
        seen = []

        def fetch_json(url, *, headers=None):
            seen.append((url, headers))
            return msrc_document()

        records = gather_msrc(fetch_json, document_ids=["2024-Feb"])
        self.assertEqual(seen, [(f"{MSRC}/cvrf/2024-Feb", {"Accept": "application/json"})])
        self.assertEqual(records, [{"kind": "msrc", "id": "CVE-2024-2001", "documentId": "2024-Feb", "products": [
            {"productId": "100", "name": "Fixture for x64-based Systems", "fixedBuild": "10.0.1.22"},
            {"productId": "101", "name": "Fixture for ARM Systems"},
            {"productId": "103", "name": "Fixture without reported fixed build"},
        ]}])

    def test_year_rebuilds_only_fixed_hosts_from_validated_document_ids(self):
        urls = []

        def fetch_json(url, **_kwargs):
            urls.append(url)
            if "/updates/" in url:
                return {"value": [{"ID": "2024-Mar", "CvrfUrl": "http://outside.invalid/untrusted"},
                                  {"ID": "2024-Jan", "CvrfUrl": "http://outside.invalid/untrusted"}]}
            return msrc_document()

        actual = gather_msrc(fetch_json, year=2024)
        self.assertEqual(urls, [f"{MSRC}/updates/2024", f"{MSRC}/cvrf/2024-Jan", f"{MSRC}/cvrf/2024-Mar"])
        self.assertEqual([item["documentId"] for item in actual], ["2024-Jan", "2024-Mar"])

    def test_rejects_untrusted_selectors_incomplete_list_and_unknown_product(self):
        for selector in ({"document_ids": ["../../2024-Feb"]}, {"year": "2024/Feb"},
                         {"year": 2024, "document_ids": ["2024-Feb"]}):
            with self.subTest(selector=selector), self.assertRaises(ValueError):
                gather_msrc(lambda *_args, **_kwargs: self.fail("Invalid selector reached the endpoint"), **selector)
        for listing in ({"value": [{"ID": "2025-Feb"}]},
                        {"value": [{"ID": "2024-Feb"}], "@odata.nextLink": "https://outside.invalid/continuation"}):
            with self.subTest(listing=listing), self.assertRaises(ValueError):
                gather_msrc(lambda *_args, **_kwargs: listing, year=2024)
        broken = msrc_document()
        broken["Vulnerability"][0]["ProductStatuses"][0]["ProductID"].append("999")
        with self.assertRaises(ValueError):
            gather_msrc(lambda *_args, **_kwargs: broken, document_ids=["2024-Feb"])
