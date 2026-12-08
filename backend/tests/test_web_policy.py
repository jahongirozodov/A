"""Organization policy applied to measured web facts: thresholds, webAccess (WEB-10), forbiddenSoftware (WEB-11)."""
from __future__ import annotations

from copy import deepcopy
import unittest
from unittest.mock import patch

from backend.arkon import network
from backend.arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from backend.arkon.web_policy import forbidden_rules, validate_web_access
from backend.tests.test_web_controls import GOOD_HEADERS, HTML, checks, inspect_http, inspect_https, one
from backend.tests.web_fixtures import closed_port, raw_server, response, web_server

REDIRECT = response("301 Moved Permanently", [("Location", "https://device.example/")])
PLAIN = response("200 OK", [HTML, ("Server", "nginx/1.18.0")])


def snapshot(*devices, source="network", demo=False):
    return {"auditId": "AUD-TEST", "source": source, "demo": demo, "scope": "127.0.0.1", "complete": True,
            "devices": list(devices), "findings": [finding for device in devices for finding in device["findings"]],
            "coverage": {"planned": len(devices)}}


def enriched(device, **policy):
    source = snapshot(deepcopy(device))
    result = enrich(source, {"policy": validate_policy({"version": 3, **policy})})
    return result, result["devices"][0]


class ThresholdTests(unittest.TestCase):
    def test_web_thresholds_are_optional_and_validated(self):
        self.assertEqual(validate_policy({})["platformThresholds"], {})
        valid = {"webCertificateExpiryMinDays": 30, "webHstsMaxAgeMinDays": 180}
        self.assertEqual(validate_policy({"platformThresholds": valid})["platformThresholds"], valid)
        for thresholds in ({"webCertificateExpiryMinDays": 0}, {"webCertificateExpiryMinDays": 3651}, {"webHstsMaxAgeMinDays": True},
                           {"webHstsMaxAgeMinDays": "180"}, {"webHstsMaxAgeMinDays": 1.5}):
            with self.subTest(thresholds=thresholds), self.assertRaises(ValueError):
                validate_policy({"platformThresholds": thresholds})

    def test_certificate_expiry_threshold_judges_the_measured_days(self):
        device, _received, port = inspect_https(response("200 OK", GOOD_HEADERS))
        source = snapshot(device)
        before = deepcopy(source)
        _result, strict = enriched(device, platformThresholds={"webCertificateExpiryMinDays": 60})
        item = one(strict, "WEB-CERT-EXPIRY")
        self.assertEqual(item["outcome"], "finding")
        self.assertEqual(item["policyCriterion"]["limit"], 60)
        self.assertEqual(item["policyCriterion"]["comparison"], "at_least")
        self.assertEqual(item["evidence"], one(device, "WEB-CERT-EXPIRY")["evidence"])
        finding = next(entry for entry in strict["findings"] if entry["checkId"] == "WEB-CERT-EXPIRY")
        self.assertEqual((finding["port"], finding["severity"]), (port, "Past"))
        _result, relaxed = enriched(device, platformThresholds={"webCertificateExpiryMinDays": 10})
        self.assertEqual(one(relaxed, "WEB-CERT-EXPIRY")["outcome"], "pass")
        self.assertEqual(before, source)

    def test_hsts_max_age_threshold_converts_days_to_seconds(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS))  # max-age=31536000 (365 days)
        self.assertEqual(one(enriched(device, platformThresholds={"webHstsMaxAgeMinDays": 365})[1], "WEB-HSTS-MAX-AGE")["outcome"], "pass")
        self.assertEqual(one(enriched(device, platformThresholds={"webHstsMaxAgeMinDays": 366})[1], "WEB-HSTS-MAX-AGE")["outcome"], "finding")

    def test_each_web_port_is_judged_on_its_own_measurement(self):
        first, _received, first_port = inspect_https(response("200 OK", GOOD_HEADERS))
        second, _received, second_port = inspect_https(response("200 OK", GOOD_HEADERS), certificate_options={"days_valid": 100})
        merged = deepcopy(first)
        for key in ("services", "checks", "findings"):
            merged[key] = first[key] + second[key]
        _result, device = enriched(merged, platformThresholds={"webCertificateExpiryMinDays": 60})
        outcomes = {item["port"]: item["outcome"] for item in checks(device, "WEB-CERT-EXPIRY")}
        self.assertEqual(outcomes, {first_port: "finding", second_port: "pass"})

    def test_ambiguous_forged_or_foreign_measurements_stay_unassessed(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS))
        duplicated = deepcopy(device)
        duplicated["checks"].append(deepcopy(one(duplicated, "WEB-CERT-EXPIRY")))
        wrong_target = deepcopy(device)
        one(wrong_target, "WEB-CERT-EXPIRY")["evidence"]["target"] = "127.0.0.1:1"
        wrong_method = deepcopy(device)
        one(wrong_method, "WEB-HSTS-MAX-AGE")["evidence"]["method"] = "tls_handshake"
        wrong_unit = deepcopy(device)
        one(wrong_unit, "WEB-CERT-EXPIRY")["measurement"]["unit"] = "seconds"
        negative = deepcopy(device)
        one(negative, "WEB-CERT-EXPIRY")["measurement"]["value"] = -1
        strict = {"webCertificateExpiryMinDays": 3650, "webHstsMaxAgeMinDays": 3650}
        for label, candidate, identifier in (("duplicated", duplicated, "WEB-CERT-EXPIRY"), ("target", wrong_target, "WEB-CERT-EXPIRY"),
                                             ("method", wrong_method, "WEB-HSTS-MAX-AGE"), ("unit", wrong_unit, "WEB-CERT-EXPIRY"),
                                             ("negative", negative, "WEB-CERT-EXPIRY")):
            with self.subTest(label=label):
                judged = enriched(candidate, platformThresholds=strict)[1]
                self.assertEqual({item["outcome"] for item in checks(judged, identifier)}, {"observed"})

    def test_thresholds_are_not_applied_to_demo_or_imported_snapshots(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS))
        for kwargs in ({"source": "import"}, {"demo": True}):
            with self.subTest(kwargs=kwargs):
                result = enrich(snapshot(deepcopy(device), **kwargs), {"policy": validate_policy({"platformThresholds": {"webCertificateExpiryMinDays": 3650}})})
                self.assertEqual(one(result["devices"][0], "WEB-CERT-EXPIRY")["outcome"], "observed")


class AccessPolicyTests(unittest.TestCase):
    def test_default_policy_has_no_web_rules_and_validates(self):
        self.assertEqual(DEFAULT_POLICY["webAccess"], {})
        self.assertEqual(validate_policy({})["webAccess"], {})
        self.assertEqual(validate_web_access({"allowedPorts": [80, 443], "httpPolicy": "redirect_only"}), None)

    def test_invalid_web_access_policy_is_rejected(self):
        for value in (None, [], "forbid", {"typo": 1}, {"allowedPorts": []}, {"allowedPorts": "80"}, {"allowedPorts": [0]},
                      {"allowedPorts": [65536]}, {"allowedPorts": [True]}, {"allowedPorts": [80, 80]}, {"allowedPorts": ["80"]},
                      {"httpPolicy": "block"}, {"httpPolicy": True}, {"allowedPorts": list(range(1, 202))}, {"allowedPorts": [[1]]},
                      {"httpPolicy": [1]}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_policy({"webAccess": value})

    def test_without_a_policy_the_control_stays_not_checked_with_the_reason(self):
        device, _received, _port = inspect_http(PLAIN)
        item = one(device, "WEB-10")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("webAccess", item["reason"])
        for policy in ({}, {"webAccess": {"httpPolicy": "allow"}}):
            with self.subTest(policy=policy):
                self.assertEqual(one(enriched(device, **policy)[1], "WEB-10")["outcome"], "not_checked")

    def test_port_outside_the_allowed_list_is_a_finding_and_inside_it_a_pass(self):
        device, _received, port = inspect_http(PLAIN)
        result, judged = enriched(device, webAccess={"allowedPorts": [port + 1]})
        item = one(judged, "WEB-10")
        self.assertEqual(item["outcome"], "finding")
        self.assertEqual(item["policyCriterion"]["policyVersion"], 3)
        finding = next(entry for entry in judged["findings"] if entry["checkId"] == "WEB-POLICY-PORT")
        self.assertEqual((finding["port"], finding["severity"], finding["confidence"]), (port, "Past", "confirmed"))
        self.assertIn(finding, result["findings"])
        self.assertEqual(finding["evidence"]["method"], "web_policy_facts")
        self.assertEqual(one(enriched(device, webAccess={"allowedPorts": [port]})[1], "WEB-10")["outcome"], "pass")

    def test_http_policies(self):
        plain, _received, _port = inspect_http(PLAIN)
        redirect, _received, _port = inspect_http(REDIRECT)
        expectations = {("forbid", "plain"): "finding", ("forbid", "redirect"): "finding", ("redirect_only", "plain"): "finding",
                        ("redirect_only", "redirect"): "pass"}
        for (policy, kind), outcome in expectations.items():
            with self.subTest(policy=policy, kind=kind):
                judged = enriched(plain if kind == "plain" else redirect, webAccess={"httpPolicy": policy})[1]
                self.assertEqual(one(judged, "WEB-10")["outcome"], outcome)
        judged = enriched(plain, webAccess={"httpPolicy": "redirect_only"})[1]
        self.assertTrue(any(entry["checkId"] == "WEB-POLICY-HTTP" for entry in judged["findings"]))
        self.assertFalse(any(entry["checkId"] == "WEB-POLICY-HTTP" for entry in enriched(redirect, webAccess={"httpPolicy": "redirect_only"})[1]["findings"]))

    def test_redirect_with_an_ambiguous_target_cannot_satisfy_redirect_only(self):
        cases = {"duplicated Location": [("Location", "https://a.example/"), ("Location", "http://b.example/")],
                 "https without host": [("Location", "https://")], "https with an empty host": [("Location", "https:///x")]}
        for label, headers in cases.items():
            with self.subTest(label=label):
                device, _received, _port = inspect_http(response("301 Moved Permanently", headers))
                facts = one(device, "WEB-10")["evidence"]["details"]["services"][0]
                self.assertEqual((facts["redirectsToHttps"], facts["redirectAmbiguous"]), (False, True))
                judged = enriched(device, webAccess={"httpPolicy": "redirect_only"})[1]
                item = one(judged, "WEB-10")
                self.assertEqual(item["outcome"], "not_checked", item["reason"])
                self.assertIn("yo‘naltirish manzili", item["reason"])
                self.assertFalse([entry for entry in judged["findings"] if entry["checkId"].startswith("WEB-POLICY")])
                # A policy that forbids cleartext HTTP does not depend on where the redirect goes.
                self.assertEqual(one(enriched(device, webAccess={"httpPolicy": "forbid"})[1], "WEB-10")["outcome"], "finding")

    def test_a_stored_policy_of_the_wrong_shape_is_skipped_and_never_breaks_reading_results(self):
        device, _received, _port = inspect_http(PLAIN)
        for stored in ({"allowedPorts": "abc"}, {"allowedPorts": 5}, {"allowedPorts": [[1]]}, {"allowedPorts": [{"a": 1}]},
                       {"httpPolicy": [1]}, {"httpPolicy": {"a": 1}}, {"unknown": 1}, {"allowedPorts": [80], "httpPolicy": "block"}):
            with self.subTest(stored=stored):
                result = enrich(snapshot(deepcopy(device)), {"policy": {**DEFAULT_POLICY, "webAccess": stored}})
                self.assertEqual(one(result["devices"][0], "WEB-10")["outcome"], "not_checked")

    def test_https_service_satisfies_a_forbid_http_policy(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS))
        self.assertEqual(one(enriched(device, webAccess={"httpPolicy": "forbid"})[1], "WEB-10")["outcome"], "pass")

    def test_unreadable_http_service_leaves_the_policy_unassessed(self):
        with raw_server(b"SSH-2.0-OpenSSH_9.6\r\n", read_first=False) as port:
            with patch.object(network, "HTTP_PORTS", {port}):
                device = network.inspect_host("127.0.0.1", [port], 1.0)
        judged = enriched(device, webAccess={"httpPolicy": "forbid"})[1]
        item = one(judged, "WEB-10")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn(str(port), item["reason"])
        self.assertFalse([entry for entry in judged["findings"] if entry["checkId"].startswith("WEB-POLICY")])

    def plain_http_on_a_tls_port(self):
        """A port listed as HTTPS that answers a TLS hello with plain HTTP, or with a non-TLS banner."""
        with raw_server(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") as port:
            with patch.object(network, "TLS_PORTS", {port}), patch.object(network, "HTTPS_PORTS", {port}):
                return network.inspect_host("127.0.0.1", [port], 1.0), port

    def test_https_port_that_never_spoke_tls_cannot_satisfy_an_http_policy(self):
        device, port = self.plain_http_on_a_tls_port()
        self.assertEqual(one(device, "WEB-03")["outcome"], "not_applicable")
        service = one(device, "WEB-10")["evidence"]["details"]["services"][0]
        self.assertEqual((service["scheme"], service["confirmed"], service["tlsConfirmed"]), ("https", False, False))
        for policy in ({"httpPolicy": "forbid"}, {"httpPolicy": "redirect_only"}, {"httpPolicy": "forbid", "allowedPorts": [port]},
                       {"httpPolicy": "redirect_only", "allowedPorts": [port]}):
            with self.subTest(policy=policy):
                judged = enriched(device, webAccess=policy)[1]
                item = one(judged, "WEB-10")
                self.assertEqual(item["outcome"], "not_checked", item["reason"])
                self.assertIn(str(port), item["reason"])
                self.assertFalse([entry for entry in judged["findings"] if entry["checkId"].startswith("WEB-POLICY")])

    def test_unconfirmed_https_port_is_unresolved_even_when_a_port_rule_is_broken(self):
        device, port = self.plain_http_on_a_tls_port()
        judged = enriched(device, webAccess={"httpPolicy": "forbid", "allowedPorts": [port + 1]})[1]
        item = one(judged, "WEB-10")
        self.assertEqual(item["outcome"], "finding")
        self.assertIn("to‘liq baholanmadi", item["reason"])
        self.assertEqual({entry["checkId"] for entry in judged["findings"] if entry["checkId"].startswith("WEB-POLICY")}, {"WEB-POLICY-PORT"})

    def test_https_service_with_an_untrusted_certificate_is_still_known_to_be_encrypted(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS), trusted=False)
        service = one(device, "WEB-10")["evidence"]["details"]["services"][0]
        self.assertEqual((service["confirmed"], service["tlsConfirmed"]), (False, True))
        for policy in ("forbid", "redirect_only"):
            with self.subTest(policy=policy):
                self.assertEqual(one(enriched(device, webAccess={"httpPolicy": policy})[1], "WEB-10")["outcome"], "pass")

    def test_https_service_that_answered_over_tls_is_confirmed(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS))
        service = one(device, "WEB-10")["evidence"]["details"]["services"][0]
        self.assertEqual((service["confirmed"], service["tlsConfirmed"]), (True, True))

    def test_tls_confirmation_is_not_taken_from_a_forged_or_missing_fact(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS))
        candidate = deepcopy(device)
        details = one(candidate, "WEB-10")["evidence"]["details"]["services"][0]
        details.update(confirmed=False, tlsConfirmed=None)
        self.assertEqual(one(enriched(candidate, webAccess={"httpPolicy": "forbid"})[1], "WEB-10")["outcome"], "not_checked")
        del details["tlsConfirmed"]
        self.assertEqual(one(enriched(candidate, webAccess={"httpPolicy": "forbid"})[1], "WEB-10")["outcome"], "not_checked")

    def test_unchecked_web_ports_prevent_a_pass(self):
        calls = {"count": 0}

        def gate():
            calls["count"] += 1
            return calls["count"] <= 2  # the first port is inspected, the audit stops before the second
        with web_server(PLAIN) as (port, _received):
            other = closed_port()
            with patch.object(network, "HTTP_PORTS", {port, other}):
                device = network.inspect_host("127.0.0.1", [port, other], .5, gate=gate)
        self.assertEqual(one(device, "WEB-01")["outcome"], "observed")
        self.assertIn("1/2", one(device, "WEB-01")["reason"])
        judged = enriched(device, webAccess={"allowedPorts": [port]})[1]
        item = one(judged, "WEB-10")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("tekshirilmagani", item["reason"])
        violated = enriched(device, webAccess={"allowedPorts": [port + 1]})[1]
        self.assertEqual(one(violated, "WEB-10")["outcome"], "finding")
        self.assertIn("to‘liq baholanmadi", one(violated, "WEB-10")["reason"])

    def test_stored_audit_snapshot_is_never_modified_by_the_policy(self):
        device, _received, port = inspect_http(PLAIN)
        source = snapshot(device)
        before = deepcopy(source)
        enrich(source, {"policy": validate_policy({"webAccess": {"allowedPorts": [port + 1]}, "forbiddenSoftware": ["nginx"]})})
        self.assertEqual(before, source)

    def test_tampered_or_foreign_facts_are_ignored(self):
        device, _received, port = inspect_http(PLAIN)
        for mutate in (lambda item: item["evidence"].update(method="http_head"), lambda item: item["evidence"].update(source="import"),
                       lambda item: item["evidence"].update(details={"services": "x"})):
            candidate = deepcopy(device)
            mutate(one(candidate, "WEB-10"))
            judged = enriched(candidate, webAccess={"allowedPorts": [port + 1]})[1]
            self.assertEqual(one(judged, "WEB-10")["outcome"], "not_checked")


class ForbiddenSoftwareTests(unittest.TestCase):
    def test_entries_are_parsed_strictly(self):
        self.assertEqual(forbidden_rules(["nginx", " Apache/2.4 ", "", "/1.0", 7, None, "x" * 129, "bad\x00name"]),
                         [("nginx", "", "nginx"), ("apache", "2.4", "Apache/2.4")])
        self.assertEqual(forbidden_rules("nginx"), [])

    def test_announced_forbidden_product_is_a_suspected_finding_citing_the_response(self):
        device, _received, port = inspect_http(PLAIN)
        result, judged = enriched(device, forbiddenSoftware=["NGINX"])
        item = one(judged, "WEB-11")
        self.assertEqual(item["outcome"], "finding")
        self.assertIn("gumon", item["reason"])
        finding = next(entry for entry in judged["findings"] if entry["checkId"] == "WEB-POLICY-SOFTWARE")
        self.assertEqual((finding["confidence"], finding["severity"], finding["port"]), ("suspected", "O‘rta", port))
        self.assertEqual(finding["evidence"]["method"], "http_head")
        self.assertTrue(finding["evidence"]["sha256"])
        self.assertIn("contextRisk", finding)
        self.assertIn(finding["id"], {entry["id"] for entry in result["findings"]})

    def test_version_prefix_is_compared_on_dotted_boundaries(self):
        device, _received, _port = inspect_http(PLAIN)  # nginx/1.18.0
        expectations = {"nginx/1.18": "finding", "nginx/1.18.0": "finding", "nginx/1.1": "observed", "nginx/1.180": "observed",
                        "nginx/2": "observed", "NGINX/1": "finding"}
        for entry, outcome in expectations.items():
            with self.subTest(entry=entry):
                self.assertEqual(one(enriched(device, forbiddenSoftware=[entry])[1], "WEB-11")["outcome"], outcome)

    def test_no_match_is_observed_never_a_pass_and_says_the_banner_may_be_hidden(self):
        device, _received, _port = inspect_http(PLAIN)
        item = one(enriched(device, forbiddenSoftware=["apache", "iis/10"])[1], "WEB-11")
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("isboti emas", item["reason"])

    def test_version_limited_entry_cannot_be_decided_without_a_banner_version(self):
        device, _received, _port = inspect_http(response("200 OK", [HTML, ("Server", "nginx")]))
        item = one(enriched(device, forbiddenSoftware=["nginx/1.18"])[1], "WEB-11")
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("versiya yo‘qligi", item["reason"])
        self.assertEqual(one(enriched(device, forbiddenSoftware=["nginx"])[1], "WEB-11")["outcome"], "finding")

    def test_server_that_announces_nothing_is_not_checked(self):
        device, _received, _port = inspect_http(response("200 OK", [HTML]))
        item = one(enriched(device, forbiddenSoftware=["nginx"])[1], "WEB-11")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("e’lon qilmadi", item["reason"])

    def test_without_a_list_the_control_stays_not_checked(self):
        device, _received, _port = inspect_http(PLAIN)
        self.assertEqual(one(enriched(device)[1], "WEB-11")["outcome"], "not_checked")
        self.assertEqual(one(enriched(device, forbiddenSoftware=[7, None])[1], "WEB-11")["outcome"], "not_checked")

    def test_web_policy_findings_enter_totals_and_compliance(self):
        device, _received, port = inspect_http(PLAIN)
        source = snapshot(deepcopy(device))
        compliance = {"version": 1, "requirements": [{"id": "ORG-WEB", "title": "Ruxsat etilmagan veb-dastur yo‘q", "checkIds": ["WEB-11"]},
                                                     {"id": "ORG-ACCESS", "title": "Veb-kirish siyosati", "checkIds": ["WEB-10"]}]}
        policy = validate_policy({"forbiddenSoftware": ["nginx"], "webAccess": {"allowedPorts": [port]}})
        result = enrich(source, {"policy": policy, "compliance": compliance})
        statuses = {item["id"]: item["status"] for item in result["compliance"]["requirements"]}
        self.assertEqual(statuses, {"ORG-WEB": "finding", "ORG-ACCESS": "compliant"})
        self.assertGreaterEqual(result["risk"]["counts"]["O‘rta"], 1)
        self.assertEqual(result["checkMetrics"]["known"] >= 2, True)


if __name__ == "__main__":
    unittest.main()
