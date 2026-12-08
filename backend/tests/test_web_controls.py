"""Internal web service controls WEB-01 … WEB-12 against controlled loopback services.

Every test talks to 127.0.0.1 only. HTTP fixtures send exactly the bytes the test gives them, so
duplicate, missing or malformed headers can be expressed; certificates are generated per test.
"""
from __future__ import annotations

import json
import socket
import ssl
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from backend.arkon import network, tls_versions, web_controls
from backend.tests.web_fixtures import certificate, closed_port, legacy_server_context, raw_server, response, web_server

HTML = ("Content-Type", "text/html; charset=utf-8")
GOOD_HEADERS = [HTML, ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
                ("X-Content-Type-Options", "nosniff"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("Referrer-Policy", "no-referrer"), ("Server", "nginx")]
SESSION = "sessionid=SECRET-COOKIE-VALUE-9f3a"


def checks(device, identifier):
    return [item for item in device["checks"] if item["id"] == identifier]


def one(device, identifier):
    found = checks(device, identifier)
    assert len(found) == 1, (identifier, [item["id"] for item in device["checks"]])
    return found[0]


def codes(device):
    return sorted(item["checkId"] for item in device["findings"])


def tls_service(port=443, verified=True, **certificate):
    """A service record with certificate facts as ``network._certificate_strength`` stores them."""
    facts = {"notAfter": "2099-01-01T00:00:00+00:00", "expired": False, "notYetValid": False, "daysRemaining": 100,
             "publicKey": {"algorithm": "RSA", "bits": 2048}, "signatureHash": "sha256", "signatureReadable": True, **certificate}
    tls = {"verified": verified, "certificate": facts}
    return {"port": port, "tls": tls, "observations": [network.evidence("tls_handshake", f"192.0.2.1:{port}", tls)]}


def web03(service):
    checks_, findings = web_controls._tls_checks(service, "192.0.2.1")
    return next(item for item in checks_ if item["id"] == "WEB-03"), findings


def inspect_http(reply, timeout=1.0, **kwargs):
    with web_server(reply) as (port, received):
        with patch.object(network, "HTTP_PORTS", {port}):
            return network.inspect_host("127.0.0.1", [port], timeout, **kwargs), received, port


def inspect_https(reply, *, trusted=True, certificate_options=None, tls_range=None, timeout=1.5, **kwargs):
    with certificate(**(certificate_options or {})) as (server, client, _path):
        if tls_range:
            legacy_server_context(server, *tls_range)
        with web_server(reply, tls_context=server) as (port, received):
            with patch.object(network, "TLS_PORTS", {port}), patch.object(network, "HTTPS_PORTS", {port}):
                device = network.inspect_host("127.0.0.1", [port], timeout, tls_context=client if trusted else None, **kwargs)
    return device, received, port


class DiscoveryTests(unittest.TestCase):
    """WEB-01: what was identified, and what could not be."""

    def test_http_service_is_identified_from_a_real_response(self):
        device, received, port = inspect_http(response("200 OK", [HTML, ("Server", "nginx")]))
        item = one(device, "WEB-01")
        self.assertEqual(item["outcome"], "observed")
        self.assertIn(f"HTTP/{port}", item["reason"])
        self.assertIn("holat 200", item["reason"])
        details = item["evidence"]["details"]
        self.assertEqual(details["testedWebPorts"], [port])
        self.assertIs(details["portHintIsProof"], False)
        self.assertEqual(details["services"][0]["statusCode"], 200)
        self.assertEqual(len(received), 1)
        self.assertTrue(received[0].startswith(b"HEAD / HTTP/1.1"))

    def test_open_web_port_that_does_not_speak_http_is_not_reported_as_a_web_service(self):
        with raw_server(b"SSH-2.0-OpenSSH_9.6\r\n", read_first=False) as port:
            with patch.object(network, "HTTP_PORTS", {port}):
                device = network.inspect_host("127.0.0.1", [port], 1.0)
        self.assertEqual(one(device, "WEB-01")["outcome"], "not_checked")
        self.assertIn("tasdiqlanmadi", one(device, "WEB-01")["reason"])
        for identifier in ("WEB-02", "WEB-05", "WEB-07", "WEB-09", "WEB-12"):
            self.assertEqual(one(device, identifier)["outcome"], "not_checked", identifier)
        self.assertEqual(codes(device), [])
        self.assertFalse(checks(device, "WEB-08"))

    def test_refused_port_is_absence_only_for_the_tested_port(self):
        port = 49152
        with patch.object(network, "HTTP_PORTS", {port}), \
                patch.object(network.socket, "create_connection", side_effect=ConnectionRefusedError(111, "refused")):
            device = network.inspect_host("127.0.0.1", [port], .2)
        item = one(device, "WEB-01")
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("topilmadi", item["reason"])
        self.assertIn("Boshqa portlarda bo‘lishi mumkin", item["reason"])
        self.assertEqual(item["evidence"]["details"]["refusedPorts"], [port])
        self.assertEqual(item["evidence"]["details"]["services"], [])
        self.assertEqual([entry["id"] for entry in device["checks"] if entry["id"].startswith("WEB-")], ["WEB-01"])

    def test_timeout_never_proves_that_there_is_no_web_service(self):
        port = 49152
        with patch.object(network, "HTTP_PORTS", {port}), \
                patch.object(network.socket, "create_connection", side_effect=TimeoutError("timed out")):
            device = network.inspect_host("127.0.0.1", [port], .2)
        item = one(device, "WEB-01")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("tasdiqlanmadi", item["reason"])
        self.assertEqual(item["evidence"]["details"]["timedOutPorts"], [port])

    def test_stopped_audit_leaves_untested_web_ports_unproven(self):
        first, second = closed_port(), closed_port()
        calls = {"count": 0}

        def gate():
            calls["count"] += 1
            return calls["count"] <= 1
        with patch.object(network, "HTTP_PORTS", {first, second}):
            device = network.inspect_host("127.0.0.1", [first, second], .3, gate=gate)
        item = one(device, "WEB-01")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("1/2", item["reason"])

    def test_ports_outside_the_web_set_produce_no_web_checks(self):
        device = network.inspect_host("127.0.0.1", [closed_port()], .3)
        self.assertFalse([item for item in device["checks"] if item["id"].startswith("WEB-")])

    def test_redirect_target_is_evidence_and_is_never_followed(self):
        target = "https://127.0.0.2:9/escape?token=LEAKED-TOKEN"
        connections = []
        real = socket.create_connection

        def spy(address, *args, **kwargs):
            connections.append(address)
            return real(address, *args, **kwargs)
        with patch.object(network.socket, "create_connection", spy):
            device, received, port = inspect_http(response("301 Moved Permanently", [("Location", target)]))
        self.assertEqual(len(received), 1)
        self.assertEqual({address for address in connections}, {("127.0.0.1", port)})
        item = one(device, "WEB-06")
        self.assertEqual(item["outcome"], "pass")
        self.assertIs(item["evidence"]["details"]["redirectFollowed"], False)
        self.assertNotIn("LEAKED-TOKEN", json.dumps(device))


class HeaderRuleTests(unittest.TestCase):
    """WEB-05 rules as a pure function of one response head."""

    def rules(self, headers=None, status=200, scheme="https", duplicates=()):
        merged = {"content-type": "text/html", **{key.lower(): value for key, value in (headers or {}).items()}}
        details = {"statusCode": status, "scheme": scheme, "headers": merged, "duplicateHeaders": list(duplicates)}
        return {rule["header"]: rule for rule in web_controls.evaluate_headers(details)}

    def good(self, **extra):
        return {"Strict-Transport-Security": "max-age=31536000", "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'", **extra}

    def test_complete_https_html_response_passes_every_required_rule(self):
        rules = self.rules(self.good())
        self.assertEqual({name: rule["outcome"] for name, rule in rules.items() if rule["required"]},
                         {"strict-transport-security": "pass", "x-content-type-options": "pass",
                          "clickjacking": "pass", "content-security-policy": "pass"})
        self.assertEqual(web_controls._aggregate(list(rules.values())), "pass")

    def test_missing_headers_are_findings(self):
        rules = self.rules({})
        self.assertEqual({name: rule["outcome"] for name, rule in rules.items() if rule["required"]},
                         {"strict-transport-security": "finding", "x-content-type-options": "finding",
                          "clickjacking": "finding", "content-security-policy": "finding"})

    def test_hsts_is_not_applicable_over_cleartext_and_invalid_values_are_findings(self):
        self.assertEqual(self.rules(self.good(), scheme="http")["strict-transport-security"]["outcome"], "not_applicable")
        for value in ("max-age=0", "includeSubDomains", "max-age=abc"):
            with self.subTest(value=value):
                self.assertEqual(self.rules(self.good(**{"Strict-Transport-Security": value}))["strict-transport-security"]["outcome"], "finding")

    def test_duplicate_headers_are_ambiguous_not_pass_and_not_finding(self):
        rules = self.rules(self.good(), duplicates=["strict-transport-security", "x-content-type-options", "content-security-policy"])
        self.assertEqual(rules["strict-transport-security"]["outcome"], "not_checked")
        self.assertEqual(rules["x-content-type-options"]["outcome"], "not_checked")
        self.assertEqual(rules["content-security-policy"]["outcome"], "not_checked")
        self.assertEqual(web_controls._aggregate(list(rules.values())), "not_checked")

    def test_clickjacking_is_satisfied_by_x_frame_options_or_frame_ancestors_only(self):
        csp = {"Content-Security-Policy": "default-src 'self'"}
        self.assertEqual(self.rules(self.good(**csp))["clickjacking"]["outcome"], "finding")
        self.assertEqual(self.rules(self.good(**csp, **{"X-Frame-Options": "DENY"}))["clickjacking"]["outcome"], "pass")
        self.assertEqual(self.rules(self.good(**{"Content-Security-Policy": "default-src 'self'; frame-ancestors *"}))["clickjacking"]["outcome"], "finding")
        self.assertEqual(self.rules(self.good(**csp, **{"X-Frame-Options": "ALLOW-FROM x"}))["clickjacking"]["outcome"], "finding")

    def test_weak_or_report_only_csp_is_a_finding(self):
        for policy in ("default-src *", "script-src 'self' 'unsafe-inline'", "script-src 'self' 'unsafe-eval'",
                       "script-src https:", "img-src 'self'"):
            with self.subTest(policy=policy):
                rules = self.rules(self.good(**{"Content-Security-Policy": policy + "; frame-ancestors 'self'"}))
                self.assertEqual(rules["content-security-policy"]["outcome"], "finding")
        only = self.good()
        only.pop("Content-Security-Policy")
        only["Content-Security-Policy-Report-Only"] = "default-src 'self'"
        rules = self.rules(only)
        self.assertEqual(rules["content-security-policy"]["outcome"], "finding")
        self.assertIn("Report-Only", rules["content-security-policy"]["reason"])

    def test_unsafe_inline_with_a_nonce_is_not_flagged(self):
        policy = "script-src 'nonce-abc' 'unsafe-inline'; frame-ancestors 'self'"
        self.assertEqual(self.rules(self.good(**{"Content-Security-Policy": policy}))["content-security-policy"]["outcome"], "pass")

    def test_page_headers_do_not_apply_to_non_html_or_redirect_responses(self):
        rules = self.rules({"Content-Type": "application/json"})
        self.assertEqual(rules["clickjacking"]["outcome"], "not_applicable")
        self.assertEqual(rules["content-security-policy"]["outcome"], "not_applicable")
        self.assertEqual(rules["x-content-type-options"]["outcome"], "finding")
        redirect = self.rules({"Location": "https://x/"}, status=301)
        self.assertEqual({redirect[name]["outcome"] for name in ("x-content-type-options", "clickjacking", "content-security-policy")}, {"not_applicable"})

    def test_missing_content_type_leaves_html_only_rules_unassessed(self):
        details = {"statusCode": 200, "scheme": "https", "headers": {}, "duplicateHeaders": []}
        rules = {rule["header"]: rule for rule in web_controls.evaluate_headers(details)}
        self.assertEqual(rules["clickjacking"]["outcome"], "not_checked")
        self.assertEqual(rules["content-security-policy"]["outcome"], "not_checked")

    def test_header_cut_at_the_length_limit_is_not_judged(self):
        every = ("strict-transport-security", "x-content-type-options", "content-security-policy")
        for name in every + ("x-frame-options",):
            with self.subTest(name=name):
                details = {"statusCode": 200, "scheme": "https", "duplicateHeaders": [], "truncatedHeaders": [name],
                           "headers": {"content-type": "text/html", **{key.lower(): value for key, value in self.good().items()}}}
                rules = {rule["header"]: rule for rule in web_controls.evaluate_headers(details)}
                unclear = {"strict-transport-security": ["strict-transport-security"], "x-content-type-options": ["x-content-type-options"],
                           "content-security-policy": ["content-security-policy", "clickjacking"],
                           "x-frame-options": ["clickjacking"]}[name]
                for header in unclear:
                    self.assertEqual(rules[header]["outcome"], "not_checked", header)
                    self.assertIn("uzunlik chegarasidan oshdi", rules[header]["reason"])
                self.assertEqual(web_controls._aggregate(list(rules.values())), "not_checked")

    def test_a_cut_header_does_not_hide_a_finding_that_was_read_in_full(self):
        details = {"statusCode": 200, "scheme": "https", "duplicateHeaders": [], "truncatedHeaders": ["content-security-policy"],
                   "headers": {"content-type": "text/html"}}
        rules = {rule["header"]: rule for rule in web_controls.evaluate_headers(details)}
        self.assertEqual(rules["strict-transport-security"]["outcome"], "finding")
        self.assertEqual(rules["content-security-policy"]["outcome"], "not_checked")
        self.assertEqual(web_controls._aggregate(list(rules.values())), "finding")

    def test_content_type_cut_at_the_limit_leaves_html_only_rules_unassessed(self):
        details = {"statusCode": 200, "scheme": "https", "duplicateHeaders": [], "truncatedHeaders": ["content-type"],
                   "headers": {"content-type": "text/html"}}
        rules = {rule["header"]: rule for rule in web_controls.evaluate_headers(details)}
        self.assertEqual({rules[name]["outcome"] for name in ("clickjacking", "content-security-policy")}, {"not_checked"})

    def test_content_type_given_twice_leaves_html_only_rules_unassessed(self):
        # Whether the answer is a page is unknown, so neither rule may be "not applicable" and the aggregate cannot be a pass.
        for first in ("application/json", "text/html"):
            with self.subTest(first=first):
                details = {"statusCode": 200, "scheme": "https", "duplicateHeaders": ["content-type"],
                           "headers": {"content-type": first, "strict-transport-security": "max-age=31536000",
                                       "x-content-type-options": "nosniff"}}
                rules = {rule["header"]: rule for rule in web_controls.evaluate_headers(details)}
                self.assertEqual({rules[name]["outcome"] for name in ("clickjacking", "content-security-policy")}, {"not_checked"})
                self.assertIn("bir necha marta", rules["clickjacking"]["reason"])
                self.assertEqual(web_controls._aggregate(list(rules.values())), "not_checked")

    def test_nosniff_is_read_as_a_browser_reads_it(self):
        for value, outcome in (("nosniff", "pass"), ("NoSniff", "pass"), ("nosniff, nosniff", "pass"), (" nosniff ", "pass"),
                               ("sniff, nosniff", "finding"), ("", "finding"), ("nosniffx", "finding")):
            with self.subTest(value=value):
                self.assertEqual(self.rules(self.good(**{"X-Content-Type-Options": value}))["x-content-type-options"]["outcome"], outcome)

    def test_recommended_headers_never_decide_the_outcome(self):
        rules = self.rules(self.good(**{"Referrer-Policy": "unsafe-url"}))
        self.assertFalse(rules["referrer-policy"]["required"])
        self.assertEqual(web_controls._aggregate(list(rules.values())), "pass")


class HeaderAuditTests(unittest.TestCase):
    """WEB-05 through the audit path: the evidence names the response it was read from."""

    def test_complete_https_response_is_a_pass_and_exposes_hsts_max_age(self):
        device, received, port = inspect_https(response("200 OK", GOOD_HEADERS))
        item = one(device, "WEB-05")
        self.assertEqual(item["outcome"], "pass", item["reason"])
        https_proof = next(entry for entry in device["services"][0]["observations"] if entry["method"] == "https_head")
        self.assertEqual(item["evidence"]["details"]["sourceEvidenceSha256"], https_proof["sha256"])
        self.assertEqual(item["evidence"]["details"]["sourceMethod"], "https_head")
        measurement = one(device, "WEB-HSTS-MAX-AGE")
        self.assertEqual(measurement["measurement"], {"value": 31536000, "unit": "seconds"})
        self.assertEqual(measurement["evidence"]["method"], "https_head")
        self.assertEqual(len(received), 1)
        self.assertEqual(codes(device), [])

    def test_missing_headers_over_https_are_reported_with_the_response_they_came_from(self):
        device, _received, port = inspect_https(response("200 OK", [HTML, ("Server", "nginx")]))
        item = one(device, "WEB-05")
        self.assertEqual(item["outcome"], "finding")
        for name in ("strict-transport-security", "x-content-type-options", "content-security-policy"):
            self.assertIn(name, item["reason"])
        self.assertIn(f"HTTPS/{port}", item["reason"])
        finding = next(entry for entry in device["findings"] if entry["checkId"] == "WEB-HEADERS")
        self.assertEqual(finding["severity"], "Past")
        self.assertEqual(finding["port"], port)
        self.assertFalse(checks(device, "WEB-HSTS-MAX-AGE"))

    def test_content_type_given_twice_is_never_a_pass_in_either_order(self):
        base = [("Strict-Transport-Security", "max-age=31536000"), ("X-Content-Type-Options", "nosniff")]
        for label, types in (("json then html", ["application/json", "text/html"]), ("html then json", ["text/html", "application/json"])):
            with self.subTest(label=label):
                headers = base + [("Content-Type", value) for value in types]
                device, _received, _port = inspect_https(response("200 OK", headers))
                item = one(device, "WEB-05")
                self.assertEqual(item["outcome"], "not_checked", item["reason"])
                rules = {rule["header"]: rule for rule in item["evidence"]["details"]["rules"]}
                self.assertEqual({rules[name]["outcome"] for name in ("clickjacking", "content-security-policy")}, {"not_checked"})
                self.assertNotIn("WEB-HEADERS", codes(device))

    def test_headers_of_an_error_page_are_not_judged(self):
        device, _received, _port = inspect_https(response("500 Internal Server Error", [HTML]))
        item = one(device, "WEB-05")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("500", item["reason"])
        self.assertNotIn("WEB-HEADERS", codes(device))

    def test_plain_http_keeps_hsts_out_of_the_requirements(self):
        headers = [HTML, ("X-Content-Type-Options", "nosniff"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")]
        device, _received, _port = inspect_http(response("200 OK", headers))
        self.assertEqual(one(device, "WEB-05")["outcome"], "pass")

    def test_untrusted_certificate_means_no_http_request_and_no_header_verdict(self):
        device, received, _port = inspect_https(response("200 OK", GOOD_HEADERS), trusted=False)
        self.assertEqual(received, [])
        for identifier in ("WEB-02", "WEB-05", "WEB-07", "WEB-09", "WEB-12"):
            item = one(device, identifier)
            self.assertEqual(item["outcome"], "not_checked", identifier)
            self.assertIn("HTTP so‘rovi yuborilmadi", item["reason"])
        self.assertEqual(one(device, "WEB-01")["outcome"], "not_checked")


class HeadTruncationTests(unittest.TestCase):
    """A header value that does not fit the stored length is partial evidence and is never judged as a whole."""

    @staticmethod
    def long_policy(hosts, tail):
        return "default-src 'self'; img-src " + " ".join(f"https://cdn{index}.example.internal" for index in range(hosts)) + "; " + tail

    def audit(self, policy):
        headers = [HTML, ("Strict-Transport-Security", "max-age=31536000"), ("X-Content-Type-Options", "nosniff"),
                   ("Content-Security-Policy", policy)]
        device, _received, _port = inspect_https(response("200 OK", headers))
        return device

    def test_parser_records_which_headers_were_cut_and_keeps_exact_limits_whole(self):
        from backend.arkon.web_http import parse_head
        parsed = parse_head(["Content-Security-Policy: " + "a" * 8192, "Server: " + "b" * 512, "X-Frame-Options: " + "c" * 513,
                             "Permissions-Policy: " + "d" * 1025])
        self.assertEqual(parsed["truncatedHeaders"], ["permissions-policy", "x-frame-options"])
        self.assertEqual(len(parsed["headers"]["content-security-policy"]), 8192)
        self.assertEqual(len(parsed["headers"]["x-frame-options"]), 512)
        self.assertEqual(parse_head(["Content-Security-Policy: " + "a" * 8193])["truncatedHeaders"], ["content-security-policy"])
        self.assertEqual(parse_head(["Server: nginx"])["truncatedHeaders"], [])

    def test_policy_cut_before_its_weak_directive_is_not_a_pass(self):
        policy = self.long_policy(400, "frame-ancestors 'self'; script-src * 'unsafe-inline' 'unsafe-eval'")
        self.assertGreater(len(policy), 8192)
        device = self.audit(policy)
        item = one(device, "WEB-05")
        self.assertEqual(item["outcome"], "not_checked")
        rules = {rule["header"]: rule for rule in item["evidence"]["details"]["rules"]}
        self.assertEqual((rules["content-security-policy"]["outcome"], rules["clickjacking"]["outcome"]), ("not_checked", "not_checked"))
        self.assertIn("uzunlik chegarasidan oshdi", rules["content-security-policy"]["reason"])
        self.assertNotIn("WEB-HEADERS", codes(device))
        self.assertEqual(one(device, "WEB-HSTS-MAX-AGE")["measurement"]["value"], 31536000)

    def test_long_policy_that_fits_is_read_in_full_and_its_late_weak_directive_is_found(self):
        policy = self.long_policy(120, "frame-ancestors 'self'; script-src * 'unsafe-inline' 'unsafe-eval'")
        self.assertTrue(3000 < len(policy) < 8192)
        item = one(self.audit(policy), "WEB-05")
        self.assertEqual(item["outcome"], "finding")
        self.assertIn("content-security-policy", item["reason"])
        self.assertEqual(item["evidence"]["details"]["response"]["statusCode"], 200)
        good = self.long_policy(120, "frame-ancestors 'self'; script-src 'self'")
        self.assertEqual(one(self.audit(good), "WEB-05")["outcome"], "pass")

    def test_server_banner_cut_inside_its_version_is_not_reported_as_a_version(self):
        banner = "(" + "c" * 497 + ") Apache/2.4.49"
        self.assertEqual(len(banner), 513)  # the 512-character limit cuts it to "... Apache/2.4.4"
        device, _received, _port = inspect_http(response("200 OK", [HTML, ("Server", banner)]))
        item = one(device, "WEB-02")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("uzunlik chegarasidan oshdi", item["reason"])
        self.assertEqual(item["evidence"]["details"]["products"], [])
        self.assertNotIn("Apache/2.4.4", item["reason"])
        self.assertEqual(web_controls.banner_products({"headers": {"server": "Apache/2.4.4"}, "truncatedHeaders": ["server"]}), [])


class InterimResponseTests(unittest.TestCase):
    """The headers that are judged come from the final response, never from an interim 1xx one."""

    FINAL = [HTML, ("X-Content-Type-Options", "nosniff"), ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
             ("Set-Cookie", "theme=dark; SameSite=Lax"), ("Server", "nginx/1.18.0")]

    def test_early_hints_are_read_past_and_the_final_response_is_judged(self):
        reply = response("103 Early Hints", [("Link", "</app.css>; rel=preload; as=style")]) + response("200 OK", self.FINAL)
        device, received, _port = inspect_http(reply)
        self.assertEqual(len(received), 1)
        self.assertEqual(one(device, "WEB-05")["outcome"], "pass")
        self.assertEqual(one(device, "WEB-12")["outcome"], "pass")
        self.assertEqual(one(device, "WEB-02")["evidence"]["details"]["products"][0]["version"], "1.18.0")
        details = next(entry for entry in device["services"][0]["observations"] if entry["method"] == "http_head")["details"]
        self.assertEqual((details["statusCode"], details["interimResponses"]), (200, 1))

    def test_interim_headers_never_leak_into_the_final_verdict(self):
        reply = response("103 Early Hints", [("Server", "Apache/2.4.49"), ("Set-Cookie", "sessionid=EARLY-SECRET")]) + response("200 OK", self.FINAL)
        device, _received, _port = inspect_http(reply)
        self.assertEqual(one(device, "WEB-12")["outcome"], "pass")
        self.assertNotIn("Apache", json.dumps(device))
        self.assertNotIn("EARLY-SECRET", json.dumps(device))

    def test_interim_response_without_a_final_one_is_not_a_verdict(self):
        device, _received, _port = inspect_http(response("100 Continue", []))
        for identifier in ("WEB-02", "WEB-05", "WEB-07", "WEB-09", "WEB-12"):
            self.assertEqual(one(device, identifier)["outcome"], "not_checked", identifier)
        self.assertEqual(one(device, "WEB-06")["outcome"], "not_checked")
        self.assertEqual(codes(device), [])

    def test_endless_interim_responses_are_cut_off(self):
        device, _received, _port = inspect_http(response("102 Processing", []) * 6 + response("200 OK", self.FINAL))
        self.assertEqual(one(device, "WEB-05")["outcome"], "not_checked")
        self.assertIn("oraliq", next(item for item in device["checks"] if item["id"].startswith("HTTP-"))["reason"])

    def test_protocol_switch_is_not_a_page(self):
        device, _received, _port = inspect_http(response("101 Switching Protocols", [("Upgrade", "websocket")]))
        item = one(device, "WEB-05")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("101", item["reason"])


class BannerTests(unittest.TestCase):
    """WEB-02 and WEB-09."""

    def test_server_product_and_version_are_observed_not_confirmed(self):
        device, _received, _port = inspect_http(response("200 OK", [HTML, ("Server", "Apache/2.4.49 (Ubuntu) OpenSSL/1.1.1f")]))
        item = one(device, "WEB-02")
        self.assertEqual(item["outcome"], "observed")
        products = item["evidence"]["details"]["products"]
        self.assertEqual([(entry["product"], entry["version"], entry["numeric"]) for entry in products],
                         [("Apache", "2.4.49", True), ("OpenSSL", "1.1.1f", False)])
        self.assertEqual(products[0]["comment"], "Ubuntu")
        self.assertIn("soxtalashtirilgan", item["reason"])

    def test_absent_empty_unparseable_and_duplicate_banners_are_not_checked(self):
        cases = {"absent": [HTML], "empty": [HTML, ("Server", "")], "garbage": [HTML, ("Server", "((( /// )))")],
                 "duplicate": [HTML, ("Server", "nginx/1.18.0"), ("Server", "Apache/2.4.49")]}
        for label, headers in cases.items():
            with self.subTest(label=label):
                device, _received, _port = inspect_http(response("200 OK", headers))
                self.assertEqual(one(device, "WEB-02")["outcome"], "not_checked")
        duplicate, _received, _port = inspect_http(response("200 OK", cases["duplicate"]))
        self.assertIn("bir necha marta", one(duplicate, "WEB-02")["reason"])

    def test_a_technology_header_given_twice_never_supplies_a_product_or_version(self):
        for name in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"):
            with self.subTest(name=name):
                value = {"X-Powered-By": ("PHP/7.4.3", "PHP/8.3.1"), "X-AspNet-Version": ("4.0.30319", "2.0.50727"),
                         "X-AspNetMvc-Version": ("5.2", "3.0")}[name]
                device, _received, _port = inspect_http(response("200 OK", [HTML, ("Server", "nginx/1.18.0"), (name, value[0]), (name, value[1])]))
                item = one(device, "WEB-02")
                self.assertEqual(item["outcome"], "observed")
                self.assertEqual([entry["source"] for entry in item["evidence"]["details"]["products"]], ["server"])
                self.assertEqual(item["evidence"]["details"]["ambiguousHeaders"], [name.lower()])
                self.assertIn("Noaniq sarlavhalar hisobga olinmadi", item["reason"])
                facts = one(device, "WEB-10")["evidence"]["details"]["services"][0]["products"]
                self.assertEqual([entry["source"] for entry in facts], ["server"])

    def test_product_without_version_is_observed_with_an_honest_reason(self):
        device, _received, _port = inspect_http(response("200 OK", [HTML, ("Server", "nginx")]))
        item = one(device, "WEB-02")
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("versiyani ko‘rsatmadi", item["reason"])
        self.assertEqual(one(device, "WEB-09")["outcome"], "observed")
        self.assertNotIn("WEB-DISCLOSURE", codes(device))

    def test_version_and_technology_disclosure_is_a_low_finding(self):
        device, _received, port = inspect_http(response("200 OK", [HTML, ("Server", "Apache/2.4.49"), ("X-Powered-By", "PHP/7.4.3")]))
        item = one(device, "WEB-09")
        self.assertEqual(item["outcome"], "finding")
        kinds = {entry["kind"] for entry in item["evidence"]["details"]["issues"]}
        self.assertEqual(kinds, {"version_disclosure", "technology_disclosure"})
        finding = next(entry for entry in device["findings"] if entry["checkId"] == "WEB-DISCLOSURE")
        self.assertEqual((finding["severity"], finding["port"]), ("Past", port))

    def test_risky_cors_and_trace_are_findings_and_a_clean_response_is_only_observed(self):
        device, _received, _port = inspect_http(response("200 OK", [HTML, ("Access-Control-Allow-Origin", "*"),
                                                                  ("Access-Control-Allow-Credentials", "true"), ("Allow", "GET, TRACE")]))
        kinds = {entry["kind"] for entry in one(device, "WEB-09")["evidence"]["details"]["issues"]}
        self.assertEqual(kinds, {"cors_wildcard_credentials", "trace_enabled"})
        clean, _received, _port = inspect_http(response("200 OK", [HTML, ("Access-Control-Allow-Origin", "*")]))
        self.assertEqual(one(clean, "WEB-09")["outcome"], "observed")
        self.assertIn("to‘liq xavfsiz degani emas", one(clean, "WEB-09")["reason"])

    def test_banner_parser_edge_cases(self):
        from backend.arkon.web_http import parse_banner
        self.assertEqual(parse_banner("nginx/1.18.0")[0]["numeric"], True)
        self.assertEqual(parse_banner("Microsoft-IIS/10.0")[0]["version"], "10.0")
        self.assertEqual(parse_banner("lighttpd")[0]["version"], None)
        self.assertEqual(parse_banner("Apache/2.4.49-rc1")[0]["numeric"], False)
        self.assertEqual(parse_banner(None), [])
        self.assertEqual(parse_banner("a/1 " * 20)[7]["product"], "a")
        self.assertEqual(len(parse_banner("a/1 " * 20)), 8)
        self.assertEqual(parse_banner("(unbalanced"), [])


class ManagementIndicatorTests(unittest.TestCase):
    """WEB-07: indications only; reachability from other networks is not assessed."""

    def test_authentication_realm_and_embedded_console_banner_are_indicators(self):
        device, received, _port = inspect_http(response("401 Unauthorized", [("WWW-Authenticate", 'Basic realm="Router Administration"'),
                                                                           ("Server", "GoAhead-Webs")]))
        item = one(device, "WEB-07")
        self.assertEqual(item["outcome"], "observed")
        kinds = {entry["kind"] for entry in item["evidence"]["details"]["indicators"]}
        self.assertEqual(kinds, {"authentication_realm", "embedded_console_server"})
        self.assertIs(item["evidence"]["details"]["reachabilityAssessed"], False)
        self.assertIn("taxmin", item["reason"])
        self.assertNotIn(b"authorization", received[0].lower())

    def test_login_redirect_is_an_indicator_and_nothing_else_is_requested(self):
        device, received, _port = inspect_http(response("302 Found", [("Location", "/admin/login.html")]))
        kinds = {entry["kind"] for entry in one(device, "WEB-07")["evidence"]["details"]["indicators"]}
        self.assertEqual(kinds, {"redirect_path"})
        self.assertEqual(len(received), 1)

    def test_no_indicator_never_claims_there_is_no_management_interface(self):
        device, _received, _port = inspect_http(response("200 OK", [HTML, ("Server", "nginx")]))
        item = one(device, "WEB-07")
        self.assertEqual(item["outcome"], "observed")
        self.assertEqual(item["evidence"]["details"]["indicators"], [])
        self.assertIn("tasdiqlamaydi", item["reason"])

    def test_management_protocol_ports_are_indicators(self):
        self.assertEqual([entry["kind"] for entry in web_controls.management_indicators(5985, {"headers": {}})], ["management_protocol_port"])
        self.assertEqual(web_controls.management_indicators(8081, {"headers": {}}), [])


class CleartextTests(unittest.TestCase):
    """WEB-06."""

    def test_plain_http_without_redirect_is_a_finding_and_basic_auth_is_a_high_finding(self):
        device, received, _port = inspect_http(response("200 OK", [HTML]))
        self.assertEqual(one(device, "WEB-06")["outcome"], "finding")
        self.assertEqual(codes(device).count("NET-HTTP-CLEARTEXT"), 1)
        self.assertNotIn("WEB-HTTP-BASIC-AUTH", codes(device))
        device, received, _port = inspect_http(response("401 Unauthorized", [("WWW-Authenticate", 'Basic realm="intranet"')]))
        self.assertEqual(one(device, "WEB-06")["outcome"], "finding")
        finding = next(entry for entry in device["findings"] if entry["checkId"] == "WEB-HTTP-BASIC-AUTH")
        self.assertEqual(finding["severity"], "Yuqori")
        self.assertNotIn(b"authorization", received[0].lower())
        challenge = one(device, "WEB-06")["evidence"]["details"]["authenticationSchemes"]
        self.assertEqual(challenge, ["basic"])

    def test_http_that_cannot_be_read_is_not_a_verdict_in_either_direction(self):
        cases = {"not HTTP at all": dict(reply=b"SSH-2.0-OpenSSH_9.6\r\n"),
                 "head cut off before the blank line": dict(reply=b"HTTP/1.1 301 Moved\r\nLocation: https://device.example/\r\n"),
                 "head larger than the limit": dict(reply=b"HTTP/1.1 200 OK\r\n" + b"X-Pad: " + b"a" * 40000),
                 "no answer within the time limit": dict(reply=None, hang=True)}
        for label, options in cases.items():
            with self.subTest(label=label), raw_server(options["reply"], read_first=label != "not HTTP at all", hang=options.get("hang", False)) as port:
                with patch.object(network, "HTTP_PORTS", {port}):
                    device = network.inspect_host("127.0.0.1", [port], .5)
                item = one(device, "WEB-06")
                self.assertEqual(item["outcome"], "not_checked", item["reason"])
                self.assertIsNone(item["evidence"])
                self.assertEqual(one(device, "WEB-01")["outcome"], "not_checked")
                self.assertEqual(codes(device), [])

    def test_only_a_redirect_to_an_https_address_passes(self):
        for status in ("301 Moved Permanently", "302 Found", "303 See Other", "307 Temporary Redirect", "308 Permanent Redirect"):
            for target in ("https://device.example/", "HTTPS://Device.Example/login"):
                with self.subTest(status=status, target=target):
                    device, received, _port = inspect_http(response(status, [("Location", target)]))
                    self.assertEqual(one(device, "WEB-06")["outcome"], "pass")
                    self.assertNotIn("NET-HTTP-CLEARTEXT", codes(device))
                    self.assertEqual(len(received), 1)

    def test_redirects_that_stay_on_cleartext_or_name_no_target_are_findings(self):
        cases = {"to http": ("301 Moved Permanently", [("Location", "http://device.example/")]),
                 "scheme-relative": ("301 Moved Permanently", [("Location", "//device.example/")]),
                 "same-site path": ("302 Found", [("Location", "/login")]),
                 "other scheme": ("302 Found", [("Location", "ftp://device.example/")]),
                 "redirect without Location": ("301 Moved Permanently", []),
                 "empty Location": ("301 Moved Permanently", [("Location", "")]),
                 "304 is not a redirect": ("304 Not Modified", [("Location", "https://device.example/")]),
                 "300 is not a redirect to follow": ("300 Multiple Choices", [("Location", "https://device.example/")]),
                 "plain page": ("200 OK", [HTML, ("Location", "https://device.example/")])}
        for label, (status, headers) in cases.items():
            with self.subTest(label=label):
                device, _received, _port = inspect_http(response(status, headers))
                item = one(device, "WEB-06")
                self.assertEqual(item["outcome"], "finding", item["reason"])
                self.assertIs(item["evidence"]["details"]["redirectFollowed"], False)
                self.assertEqual(codes(device).count("NET-HTTP-CLEARTEXT"), 1)

    def test_a_redirect_with_an_ambiguous_target_is_neither_a_pass_nor_a_secure_redirect(self):
        cases = {"https then https": [("Location", "https://a.example/"), ("Location", "https://b.example/")],
                 "https then http": [("Location", "https://a.example/"), ("Location", "http://b.example/")],
                 "http then https": [("Location", "http://a.example/"), ("Location", "https://b.example/")],
                 "https without host": [("Location", "https://")],
                 "https with empty host and a path": [("Location", "https:///x")],
                 "https with only credentials": [("Location", "https://user@/x")],
                 "https with an unusable port": [("Location", "https://device.example:99999/")],
                 "https with a space in the host": [("Location", "https://device example/")]}
        for label, headers in cases.items():
            with self.subTest(label=label):
                device, received, _port = inspect_http(response("301 Moved Permanently", headers))
                item = one(device, "WEB-06")
                self.assertEqual(item["outcome"], "not_checked", item["reason"])
                self.assertIn("noaniq", item["reason"])
                self.assertIs(item["evidence"]["details"]["redirectFollowed"], False)
                self.assertEqual(item["evidence"]["details"]["redirectState"], "ambiguous")
                # The cleartext answer itself is still reported and nothing was requested a second time.
                self.assertEqual(codes(device).count("NET-HTTP-CLEARTEXT"), 1)
                self.assertEqual(len(received), 1)

    def test_a_location_that_is_cut_at_the_limit_is_not_a_secure_redirect(self):
        target = "https://device.example/" + "a" * 600
        device, _received, _port = inspect_http(response("301 Moved Permanently", [("Location", target)]))
        self.assertEqual(one(device, "WEB-06")["outcome"], "not_checked")
        self.assertEqual(codes(device).count("NET-HTTP-CLEARTEXT"), 1)

    def test_a_duplicated_location_on_a_plain_page_is_not_a_redirect_at_all(self):
        device, _received, _port = inspect_http(response("200 OK", [HTML, ("Location", "https://a.example/"), ("Location", "https://b.example/")]))
        self.assertEqual(one(device, "WEB-06")["outcome"], "finding")

    def test_redirect_state_reads_only_complete_unique_https_targets(self):
        from backend.arkon.web_http import https_redirect_state as state
        redirect = {"statusCode": 301, "headers": {"location": "https://device.example/"}}
        self.assertEqual(state(redirect), "secure")
        self.assertEqual(state({**redirect, "headers": {"location": "https://[::1]:8443/x"}}), "secure")
        self.assertEqual(state({**redirect, "duplicateHeaders": ["location"]}), "ambiguous")
        self.assertEqual(state({**redirect, "truncatedHeaders": ["location"]}), "ambiguous")
        self.assertEqual(state({**redirect, "headers": {"location": "https://"}}), "ambiguous")
        self.assertEqual(state({**redirect, "headers": {"location": network.INVALID_REDIRECT}}), "ambiguous")
        self.assertEqual(state({**redirect, "headers": {"location": 5}}), "ambiguous")
        self.assertEqual(state({**redirect, "headers": {"location": "http://device.example/"}}), "other")
        self.assertEqual(state({**redirect, "headers": {"location": ""}}), "other")
        self.assertEqual(state({**redirect, "headers": {}}), "other")
        self.assertEqual(state({**redirect, "statusCode": 200}), "other")
        self.assertEqual(state({"headers": None}), "other")
        self.assertEqual(state(None), "other")

    def test_challenge_values_other_than_scheme_and_realm_are_never_stored(self):
        header = 'Digest realm="r", nonce="NONCE-SHOULD-NOT-BE-KEPT", opaque="OPAQUE-SECRET"'
        device, _received, _port = inspect_http(response("401 Unauthorized", [("WWW-Authenticate", header)]))
        dump = json.dumps(device)
        self.assertNotIn("NONCE-SHOULD-NOT-BE-KEPT", dump)
        self.assertNotIn("OPAQUE-SECRET", dump)
        self.assertIn("digest", dump)

    def test_https_service_has_no_cleartext_check(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS))
        self.assertFalse(checks(device, "WEB-06"))


class CookieTests(unittest.TestCase):
    """WEB-12: attributes only, never values."""

    def cookies(self, *lines, https=True):
        headers = [HTML, *[("Set-Cookie", line) for line in lines]]
        inspect = inspect_https if https else inspect_http
        device, _received, _port = inspect(response("200 OK", headers))
        return device

    def test_no_cookie_in_the_response_is_not_applicable_and_says_what_was_not_tested(self):
        item = one(self.cookies(), "WEB-12")
        self.assertEqual(item["outcome"], "not_applicable")
        self.assertIn("kirishdan keyingi cookie tekshirilmadi", item["reason"])

    def test_session_cookie_without_secure_and_httponly_is_a_medium_finding_and_the_value_is_not_stored(self):
        device = self.cookies(SESSION)
        item = one(device, "WEB-12")
        self.assertEqual(item["outcome"], "finding")
        row = item["evidence"]["details"]["cookies"][0]
        self.assertEqual(row["name"], "sessionid")
        self.assertEqual(row["issues"], ["Secure atributi yo‘q", "HttpOnly atributi yo‘q"])
        finding = next(entry for entry in device["findings"] if entry["checkId"] == "WEB-COOKIE")
        self.assertEqual(finding["severity"], "O‘rta")
        self.assertNotIn("SECRET-COOKIE-VALUE", json.dumps(device))
        self.assertIs(item["evidence"]["details"]["cookieValuesStored"], False)

    def test_correctly_flagged_cookies_pass(self):
        item = one(self.cookies(SESSION + "; Secure; HttpOnly; SameSite=Lax; Path=/", "theme=dark; Secure; SameSite=Strict"), "WEB-12")
        self.assertEqual(item["outcome"], "pass")

    def test_non_session_cookie_over_http_needs_neither_secure_nor_httponly(self):
        self.assertEqual(one(self.cookies("theme=dark; SameSite=Lax", https=False), "WEB-12")["outcome"], "pass")
        self.assertEqual(one(self.cookies(SESSION + "; Secure", https=False), "WEB-12")["outcome"], "finding")

    def test_samesite_none_without_secure_and_invalid_samesite_are_findings(self):
        for line, issue in (("theme=1; SameSite=None", "SameSite=None Secure atributisiz"), ("theme=1; Secure; SameSite=Maybe", "SameSite qiymati yaroqsiz")):
            with self.subTest(line=line):
                item = one(self.cookies(line, https=False), "WEB-12")
                self.assertEqual(item["outcome"], "finding")
                self.assertIn(issue, item["evidence"]["details"]["cookies"][0]["issues"])

    def test_anti_forgery_cookies_meant_for_scripts_do_not_need_httponly_but_still_need_secure(self):
        lines = ("XSRF-TOKEN=a; Secure; SameSite=Lax", "csrftoken=b; Secure; SameSite=Lax", "X-CSRF-Token=c; Secure; SameSite=Lax")
        self.assertEqual(one(self.cookies(*lines), "WEB-12")["outcome"], "pass")
        item = one(self.cookies("XSRF-TOKEN=a; SameSite=Lax"), "WEB-12")
        self.assertEqual(item["evidence"]["details"]["cookies"][0]["issues"], ["Secure atributi yo‘q"])
        for name in ("sessionid", "csrf_session", "auth_token", "_csrf"):
            with self.subTest(name=name):
                issues = one(self.cookies(f"{name}=v; Secure; SameSite=Lax"), "WEB-12")["evidence"]["details"]["cookies"][0]["issues"]
                self.assertEqual(issues == ["HttpOnly atributi yo‘q"], name != "_csrf", name)

    def test_cookie_prefix_rules(self):
        self.assertEqual(one(self.cookies("__Host-id=1; Secure; Path=/; HttpOnly"), "WEB-12")["outcome"], "pass")
        for line in ("__Host-id=1; Secure; Path=/app; HttpOnly", "__Host-id=1; Secure; Path=/; Domain=x.test; HttpOnly", "__Secure-id=1; HttpOnly"):
            with self.subTest(line=line):
                self.assertEqual(one(self.cookies(line), "WEB-12")["outcome"], "finding")

    def test_invalid_set_cookie_lines_are_not_a_verdict(self):
        item = one(self.cookies("no-equals-sign; Secure"), "WEB-12")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("yaroqsiz", item["reason"])

    def test_cookies_beyond_the_limit_stay_partially_unassessed(self):
        lines = [f"c{index}=1; Secure; HttpOnly; SameSite=Lax" for index in range(25)]
        item = one(self.cookies(*lines), "WEB-12")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("20", item["reason"])
        flawed = self.cookies(*lines, "last=1")
        self.assertEqual(one(flawed, "WEB-12")["outcome"], "not_checked")


class CertificateTests(unittest.TestCase):
    """WEB-03."""

    def test_trusted_strong_certificate_passes_and_expiry_is_measured(self):
        device, _received, port = inspect_https(response("200 OK", GOOD_HEADERS))
        self.assertEqual(one(device, "WEB-03")["outcome"], "pass")
        measurement = one(device, "WEB-CERT-EXPIRY")
        self.assertEqual(measurement["measurement"]["unit"], "days")
        self.assertTrue(28 <= measurement["measurement"]["value"] <= 30)
        self.assertEqual(measurement["evidence"]["target"], f"127.0.0.1:{port}")

    def test_ec_certificate_with_a_modern_curve_passes(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS), certificate_options={"curve": "SECP256R1"})
        self.assertEqual(one(device, "WEB-03")["outcome"], "pass")

    def test_untrusted_self_signed_certificate_is_a_finding_not_a_pass(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS), trusted=False)
        item = one(device, "WEB-03")
        self.assertEqual(item["outcome"], "finding")
        self.assertIn("ishonch", item["reason"])
        self.assertIn("NET-TLS-UNTRUSTED_CHAIN", codes(device))

    def test_expired_certificate_is_a_finding_without_an_expiry_measurement(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS), certificate_options={"expired": True})
        self.assertEqual(one(device, "WEB-03")["outcome"], "finding")
        self.assertFalse(checks(device, "WEB-CERT-EXPIRY"))

    def test_certificate_for_another_name_is_a_finding_not_a_pass(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS), server_name="other.example")
        item = one(device, "WEB-03")
        self.assertEqual(item["outcome"], "finding")
        self.assertEqual(item["evidence"]["details"]["validationError"], "hostname_mismatch")
        self.assertIn("NET-TLS-HOSTNAME_MISMATCH", codes(device))

    def test_certificate_that_is_not_yet_valid_is_a_finding_without_an_expiry_measurement(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS), certificate_options={"not_yet_valid": True})
        self.assertEqual(one(device, "WEB-03")["outcome"], "finding")
        self.assertIs(one(device, "WEB-03")["evidence"]["details"]["certificate"]["notYetValid"], True)
        self.assertFalse(checks(device, "WEB-CERT-EXPIRY"))

    def test_handshake_that_never_produced_a_certificate_is_not_checked(self):
        from backend.tests.test_tls_versions import alert
        with raw_server(alert(40)) as port:  # a TLS alert is a TLS answer, but no certificate was ever presented
            with patch.object(network, "TLS_PORTS", {port}), patch.object(network, "HTTPS_PORTS", {port}):
                device = network.inspect_host("127.0.0.1", [port], 1.0)
        item = one(device, "WEB-03")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("Sertifikat olinmadi", item["reason"])

    def test_weak_rsa_key_is_reported_in_addition_to_the_trust_failure(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS), certificate_options={"bits": 1024})
        self.assertEqual(one(device, "WEB-03")["outcome"], "finding")
        self.assertIn("RSA kaliti 1024 bit", one(device, "WEB-03")["reason"])
        self.assertIn("WEB-CERT-WEAK-KEY", codes(device))

    def test_strength_reader_marks_sha1_and_unreadable_properties(self):
        class Stub:
            subject = issuer = "same"
            signature_hash_algorithm = type("Algorithm", (), {"name": "sha1"})()

            def public_key(self):
                raise ValueError("unsupported key")

            def verify_directly_issued_by(self, _other):
                raise RuntimeError("no verification support")
        details = network._certificate_strength(Stub())
        self.assertEqual(details["signatureHash"], "sha1")
        self.assertNotIn("publicKey", details)
        self.assertIsNone(details["selfSigned"])

    def test_sha1_signature_and_weak_curve_become_findings_from_certificate_facts(self):
        def service(**certificate):
            tls = {"verified": True, "certificate": {"notAfter": "2099-01-01T00:00:00+00:00", "expired": False, "notYetValid": False,
                                                     "daysRemaining": 100, "publicKey": {"algorithm": "RSA", "bits": 2048},
                                                     "signatureHash": "sha256", **certificate}}
            proof = network.evidence("tls_handshake", "192.0.2.1:443", tls)
            return {"port": 443, "tls": tls, "observations": [proof]}
        checks_, findings = web_controls._tls_checks(service(signatureHash="sha1"), "192.0.2.1")
        self.assertEqual(next(item for item in checks_ if item["id"] == "WEB-03")["outcome"], "finding")
        self.assertEqual({item["checkId"] for item in findings}, {"WEB-CERT-WEAK-SIGNATURE"})
        checks_, findings = web_controls._tls_checks(service(publicKey={"algorithm": "EC", "bits": 160, "curve": "secp160r1"}), "192.0.2.1")
        self.assertEqual({item["checkId"] for item in findings}, {"WEB-CERT-WEAK-KEY"})
        checks_, findings = web_controls._tls_checks(service(publicKey=None, signatureHash=None), "192.0.2.1")
        self.assertEqual(next(item for item in checks_ if item["id"] == "WEB-03")["outcome"], "not_checked")
        self.assertEqual(findings, [])

    def test_strength_reader_says_when_the_signature_algorithm_could_not_be_read(self):
        from cryptography.exceptions import UnsupportedAlgorithm

        class Unreadable:
            subject = issuer = "same"

            @property
            def signature_hash_algorithm(self):
                raise UnsupportedAlgorithm("unknown signature algorithm identifier")

            def public_key(self):
                raise ValueError("unsupported key")

            def verify_directly_issued_by(self, _other):
                raise RuntimeError("no verification support")
        details = network._certificate_strength(Unreadable())
        self.assertIs(details["signatureReadable"], False)
        self.assertNotIn("signatureHash", details)

    def test_signature_without_a_separate_hash_is_read_and_passes(self):
        from datetime import datetime, timedelta, timezone
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.x509.oid import NameOID
        key = ed25519.Ed25519PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "loopback.test")])
        now = datetime.now(timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                       .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                       .not_valid_after(now + timedelta(days=30)).sign(key, None))
        details = network._certificate_strength(certificate)
        self.assertEqual((details["signatureReadable"], details["signatureHash"]), (True, None))
        self.assertEqual(details["publicKey"]["algorithm"], "Ed25519")
        item, findings = web03(tls_service(publicKey=details["publicKey"], signatureHash=None))
        self.assertEqual(item["outcome"], "pass")
        self.assertFalse(findings)

    def test_certificate_whose_signature_algorithm_cannot_be_read_is_not_a_pass(self):
        from cryptography.exceptions import UnsupportedAlgorithm
        real = network._certificate_strength

        class Unreadable:
            """A real, trusted certificate whose signature algorithm this runtime reports as unsupported."""
            def __init__(self, certificate):
                self._certificate = certificate

            def __getattr__(self, name):
                return getattr(self._certificate, name)

            @property
            def signature_hash_algorithm(self):
                raise UnsupportedAlgorithm("unknown signature algorithm identifier")
        with patch.object(network, "_certificate_strength", lambda certificate: real(Unreadable(certificate))):
            device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS))
        item = one(device, "WEB-03")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("imzo algoritmi", item["reason"])
        self.assertNotIn("WEB-CERT-WEAK-SIGNATURE", codes(device))
        self.assertEqual(one(device, "WEB-03")["evidence"]["details"]["certificate"]["signatureReadable"], False)

    def test_certificate_facts_that_are_missing_or_malformed_are_never_a_pass(self):
        # label -> (facts that replace the good ones, fact names that are absent from the stored record)
        cases = {"no signature facts at all": ({}, ("signatureHash", "signatureReadable")),
                 "no hash and no explicit reader flag": ({"signatureHash": None}, ("signatureReadable",)),
                 "explicit flag but the hash fact is missing": ({}, ("signatureHash",)),
                 "reader said unreadable": ({"signatureHash": None, "signatureReadable": False}, ()),
                 "unreadable although a name is stored": ({"signatureReadable": False}, ()),
                 "hash name is not text": ({"signatureHash": 5}, ()),
                 "no key": ({"publicKey": None}, ()),
                 "key fact missing": ({}, ("publicKey",)),
                 "key bits missing": ({"publicKey": {"algorithm": "RSA"}}, ()),
                 "key bits not a number": ({"publicKey": {"algorithm": "RSA", "bits": "2048"}}, ()),
                 "key bits zero": ({"publicKey": {"algorithm": "RSA", "bits": 0}}, ()),
                 "unknown key algorithm": ({"publicKey": {"algorithm": "SM2", "bits": 256}}, ()),
                 "key is not a record": ({"publicKey": "RSA-2048"}, ())}
        for label, (facts, absent) in cases.items():
            with self.subTest(label=label):
                service = tls_service(**facts)
                for name in absent:
                    del service["tls"]["certificate"][name]
                item, findings = web03(service)
                self.assertEqual(item["outcome"], "not_checked", item["reason"])
                self.assertFalse(findings)
        # What was missing is the only difference: with every fact read, the same certificate is a pass.
        self.assertEqual(web03(tls_service())[0]["outcome"], "pass")

    def test_a_weak_key_is_still_a_finding_when_the_signature_could_not_be_read(self):
        item, findings = web03(tls_service(publicKey={"algorithm": "RSA", "bits": 1024}, signatureHash=None, signatureReadable=False))
        self.assertEqual(item["outcome"], "finding")
        self.assertIn("imzo algoritmi o‘qilmadi", item["reason"])
        self.assertEqual({entry["checkId"] for entry in findings}, {"WEB-CERT-WEAK-KEY"})

    def test_metadata_that_could_not_be_read_is_not_a_pass(self):
        tls = {"verified": True, "certificate": {"sha256Fingerprint": "a" * 64, "metadataLimitation": "cryptography moduli o‘rnatilmagan"}}
        proof = network.evidence("tls_handshake", "192.0.2.1:443", tls)
        checks_, findings = web_controls._tls_checks({"port": 443, "tls": tls, "observations": [proof]}, "192.0.2.1")
        self.assertEqual(next(item for item in checks_ if item["id"] == "WEB-03")["outcome"], "not_checked")
        self.assertFalse(findings)

    def test_tls_port_that_speaks_plain_http_is_not_applicable(self):
        with raw_server(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n") as port:
            with patch.object(network, "TLS_PORTS", {port}), patch.object(network, "HTTPS_PORTS", {port}):
                device = network.inspect_host("127.0.0.1", [port], 1.0)
        self.assertEqual(one(device, "WEB-03")["outcome"], "not_applicable")
        self.assertEqual(one(device, "WEB-04")["outcome"], "not_applicable")


class LegacyProtocolTests(unittest.TestCase):
    """WEB-04 through the audit path."""

    def test_modern_only_server_passes_and_the_matrix_is_stored_as_evidence(self):
        device, received, _port = inspect_https(response("200 OK", GOOD_HEADERS))
        item = one(device, "WEB-04")
        self.assertEqual(item["outcome"], "pass")
        details = item["evidence"]["details"]
        self.assertEqual(item["evidence"]["method"], "tls_version_matrix")
        self.assertIs(details["applicationDataSent"], False)
        self.assertEqual(set(details["versions"]), set(tls_versions.PROTOCOLS))
        self.assertEqual(len(received), 1)  # only the single HEAD request; the protocol probes sent no application data

    def test_tls10_server_is_a_medium_finding(self):
        try:
            device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS),
                                                     tls_range=(ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_3))
        except (ValueError, ssl.SSLError) as error:
            self.skipTest(f"Bu OpenSSL eski protokol serverini sozlay olmaydi: {error}")
        item = one(device, "WEB-04")
        self.assertEqual(item["outcome"], "finding")
        self.assertIn("TLSv1.0", item["reason"])
        finding = next(entry for entry in device["findings"] if entry["checkId"] == "WEB-TLS-LEGACY")
        self.assertEqual(finding["severity"], "O‘rta")

    def test_sslv3_hello_makes_a_high_finding_even_without_a_working_handshake(self):
        from backend.tests.test_tls_versions import server_hello
        with raw_server(server_hello(0x0300)) as port:
            with patch.object(network, "TLS_PORTS", {port}), patch.object(network, "HTTPS_PORTS", {port}):
                device = network.inspect_host("127.0.0.1", [port], 1.0)
        self.assertEqual(one(device, "WEB-04")["outcome"], "finding")
        finding = next(entry for entry in device["findings"] if entry["checkId"] == "WEB-TLS-LEGACY")
        self.assertEqual(finding["severity"], "Yuqori")
        self.assertIn("SSLv3", finding["title"])

    def test_untestable_runtime_is_stated_and_never_a_pass(self):
        with patch.object(tls_versions.ssl, "HAS_TLSv1_2", False), patch.object(tls_versions.ssl, "HAS_TLSv1_3", False):
            device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS))
        item = one(device, "WEB-04")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertEqual(item["evidence"]["details"]["versions"]["TLSv1.2"]["result"], "untestable")

    def test_stopped_audit_leaves_the_protocol_check_unproven(self):
        state = {"calls": 0}

        def gate():
            state["calls"] += 1
            return state["calls"] <= 6  # connection, handshake, HEAD and matrix start are allowed; then the audit stops
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS), gate=gate)
        item = one(device, "WEB-04")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIs(item["evidence"]["details"]["complete"], False)
        self.assertIn("to‘liq bajarilmadi", item["reason"])
        self.assertEqual(item["evidence"]["details"]["versions"]["TLSv1.0"]["result"], "unknown")


class EvidenceSafetyTests(unittest.TestCase):
    def test_nothing_secret_or_unrequested_is_stored_or_sent(self):
        headers = [HTML, ("Set-Cookie", SESSION), ("Set-Cookie", "token=ANOTHER-SECRET; Secure"),
                   ("WWW-Authenticate", 'Bearer realm="api", error="invalid_token", scope="SECRET-SCOPE"'),
                   ("X-Internal-Debug", "TOP-SECRET-DEBUG")]
        device, received, _port = inspect_https(response("401 Unauthorized", headers))
        dump = json.dumps(device)
        for secret in ("SECRET-COOKIE-VALUE", "ANOTHER-SECRET", "SECRET-SCOPE", "TOP-SECRET-DEBUG"):
            self.assertNotIn(secret, dump)
        self.assertEqual(len(received), 1)
        request = received[0].lower()
        self.assertIn(b"head / http/1.1", request)
        for forbidden in (b"authorization", b"cookie", b"post ", b"get "):
            self.assertNotIn(forbidden, request)

    def test_every_web_check_carries_a_plain_uzbek_reason_and_an_outcome_from_the_known_vocabulary(self):
        device, _received, _port = inspect_https(response("200 OK", GOOD_HEADERS))
        vocabulary = {"observed", "pass", "finding", "not_checked", "permission_denied", "error", "unreachable", "not_applicable"}
        for item in device["checks"]:
            if item["id"].startswith("WEB-"):
                self.assertIn(item["outcome"], vocabulary, item["id"])
                self.assertEqual(item["status"], item["outcome"])
                self.assertTrue(item["title"])
                self.assertTrue(item["reason"] or item["evidence"], item["id"])


if __name__ == "__main__":
    unittest.main()
