"""VUL-20: the internal web service view consolidates WEB-* results and Nuclei candidates and says what is not covered.

The view is derived from a snapshot. Unreadable, missing, imported and truncated cases must show up as limits and never
as a clean result.
"""
from __future__ import annotations

from copy import deepcopy
import unittest

from arkon.vuln_records import build_records
from arkon.vuln_web import ALWAYS_NOT_COVERED, MAX_SERVICES, web_services

from backend.tests.test_vuln_records import IP, finding, nuclei, snapshot


def web_service(port=8080, name="HTTP", **extra):
    value = {"port": port, "name": name, "protocolConfirmed": True}
    value.update(extra)
    return value


def web_check(code="WEB-HEADERS", port=8080, outcome="pass"):
    return {"id": code, "title": f"{code} tekshiruv", "outcome": outcome, "port": port}


def view(snap):
    return web_services(snap, build_records(snap))


def with_device(snap, **fields):
    snap["devices"][0].update(fields)
    return snap


class WebServiceViewTests(unittest.TestCase):
    def test_service_lists_its_checks_findings_and_candidates_together(self):
        issue = finding("WEB-HEADERS", port=8080)
        snap = with_device(snapshot(findings=[issue], advisories=[nuclei()]), services=[web_service()],
                           checks=[web_check("WEB-HEADERS", outcome="finding"), web_check("WEB-TLS", outcome="pass"),
                                   {"id": "NUCLEI-SCAN", "outcome": "observed"}])
        result = view(snap)
        self.assertEqual(result["total"], 1)
        row = result["services"][0]
        self.assertEqual((row["ip"], row["port"], row["scheme"]), (IP, 8080, "http"))
        self.assertEqual((row["checks"]["pass"], row["checks"]["finding"]), (1, 1))
        self.assertEqual({record["kind"] for record in row["records"]}, {"finding", "candidate"})
        self.assertEqual((result["withFindings"], result["withCandidates"]), (1, 1))

    def test_what_is_not_covered_is_always_stated(self):
        result = view(with_device(snapshot(), services=[web_service()], checks=[web_check()]))
        for line in ALWAYS_NOT_COVERED:
            self.assertIn(line, result["notCovered"])
        empty = view(snapshot())
        self.assertEqual(empty["services"], [])
        for line in ALWAYS_NOT_COVERED:
            self.assertIn(line, empty["notCovered"])

    def test_a_service_whose_checks_were_all_not_checked_is_called_out_and_never_counted_as_pass(self):
        snap = with_device(snapshot(), services=[web_service()],
                           checks=[web_check("WEB-HEADERS", outcome="not_checked"), web_check("WEB-TLS", outcome="error")])
        result = view(snap)
        row = result["services"][0]
        self.assertEqual(row["checks"]["pass"], 0)
        self.assertEqual(row["checks"]["notChecked"], 2)
        self.assertTrue(any("o‘qilmadi" in line for line in result["notCovered"]))

    def test_unknown_outcome_values_are_not_passes(self):
        snap = with_device(snapshot(), services=[web_service()], checks=[web_check(outcome="something-new"), web_check("WEB-X", outcome=None)])
        row = view(snap)["services"][0]
        self.assertEqual(row["checks"]["pass"], 0)
        self.assertEqual(row["checks"]["notChecked"], 2)

    def test_missing_nuclei_run_is_a_stated_limit(self):
        silent = view(with_device(snapshot(), services=[web_service()], checks=[web_check()]))
        self.assertTrue(any("Nuclei" in line and "bajarilmagan" in line for line in silent["notCovered"]))
        ran = view(with_device(snapshot(), services=[web_service()], checks=[web_check(), {"id": "NUCLEI-SCAN", "outcome": "observed"}]))
        self.assertFalse(any("bajarilmagan" in line for line in ran["notCovered"]))

    def test_imported_result_says_arkon_did_not_probe_the_services(self):
        snap = with_device(snapshot(source="import"), services=[web_service()], checks=[web_check()])
        result = view(snap)
        self.assertTrue(result["notCovered"][0].startswith("Bu import qilingan natija"))

    def test_service_found_only_through_a_finding_is_listed_but_not_called_identified(self):
        snap = snapshot(findings=[finding("WEB-HEADERS", port=8443)])
        row = view(snap)["services"][0]
        self.assertEqual(row["port"], 8443)
        self.assertFalse(row["identified"])

    def test_https_is_recognised_from_the_service_name_or_url(self):
        snap = with_device(snapshot(), services=[web_service(8443, "HTTPS"), web_service(9443, "HTTP", url="https://192.0.2.10:9443/")],
                           checks=[web_check(port=8443), web_check(port=9443)])
        schemes = {row["port"]: row["scheme"] for row in view(snap)["services"]}
        self.assertEqual(schemes, {8443: "https", 9443: "https"})

    def test_candidate_without_a_known_web_port_is_listed_separately_not_attached_to_a_guess(self):
        item = nuclei()
        item["evidence"]["details"].pop("matchedAt")
        snap = with_device(snapshot(advisories=[item]), services=[web_service(8080)], checks=[web_check()])
        result = view(snap)
        self.assertEqual(result["services"][0]["candidates"], 0)
        self.assertEqual(len(result["unplaced"]), 1)
        self.assertTrue(any("veb-xizmat porti" in line for line in result["notCovered"]))

    def test_non_web_device_adds_no_rows_and_other_devices_do_not_leak_in(self):
        snap = snapshot(findings=[finding("NET-SSH", port=22)])
        self.assertEqual(view(snap)["services"], [])

    def test_the_list_is_capped_and_says_so(self):
        many = [web_service(port) for port in range(1000, 1000 + MAX_SERVICES + 5)]
        result = view(with_device(snapshot(), services=many))
        self.assertEqual(result["total"], MAX_SERVICES)
        self.assertTrue(any(str(MAX_SERVICES) in line for line in result["notCovered"]))

    def test_view_does_not_change_the_snapshot_and_survives_garbage(self):
        snap = with_device(snapshot(findings=[finding("WEB-HEADERS", port=8080)]), services=[web_service(), "x", None, {"port": "80"}],
                           checks=[web_check(), None, "y"])
        before = deepcopy(snap)
        view(snap)
        self.assertEqual(snap, before)
        self.assertEqual(web_services(None, [])["services"], [])
        self.assertEqual(web_services({"devices": "x"}, [])["services"], [])


if __name__ == "__main__":
    unittest.main()
