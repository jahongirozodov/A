"""Read-only RESTCONF checks with a local TLS fixture."""
from __future__ import annotations

import base64
import json
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from backend.arkon import restconf_acl
from backend.tests.test_engine import certificate_contexts


MODEL = "Loopback-FX1"
PASSWORD = "LOCAL-RESTCONF-FIXTURE"
HARDWARE_PATH = "/restconf/data/ietf-hardware:hardware"
ACL_PATH = "/restconf/data/ietf-access-control-list:acls"
AUTH = "Basic " + base64.b64encode(f"fixture:{PASSWORD}".encode()).decode()
MEDIA_TYPE = "application/yang-data+json"


def hardware(*models):
    return {"ietf-hardware:hardware": {"component": [
        {"name": f"chassis-{index}", "class": "iana-hardware:chassis", "model-name": model}
        for index, model in enumerate(models)
    ]}}


def access_lists():
    return {"ietf-access-control-list:acls": {
        "acl": [{"name": "FILTER-A", "type": "ietf-access-control-list:ipv4-acl-type",
                 "aces": {"ace": [
                     {"name": "z-first", "actions": {"forwarding": "ietf-access-control-list:drop"},
                      "matches": {"ipv4": {"destination-ipv4-network": "192.0.2.0/24"}}},
                     {"name": "a-second", "actions": {"forwarding": "accept", "internal-note": PASSWORD}},
                 ]}}],
        "attachment-points": {"interface": [
            {"interface-id": "Eth1/1", "egress": {"acl-sets": {"acl-set": [{"name": "FILTER-A"}]}}}
        ]},
    }}


@contextmanager
def service(*, hardware_data=None, acl_data=None, status=200, media_type=MEDIA_TYPE, acl_length_extra=0):
    body_by_path = {HARDWARE_PATH: hardware(MODEL) if hardware_data is None else hardware_data,
                    ACL_PATH: access_lists() if acl_data is None else acl_data}
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            authorized = self.headers.get("Authorization") == AUTH
            requests.append((self.command, self.path, authorized, self.headers.get("Host")))
            if not authorized:
                self.send_error(401)
                return
            if status != 200 and self.path == ACL_PATH:
                self.send_response(status)
                self.send_header("Location", "https://should-not-resolve.invalid/acl")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path not in body_by_path:
                self.send_error(404)
                return
            value = body_by_path[self.path]
            body = value if isinstance(value, bytes) else json.dumps(value).encode()
            self.send_response(200)
            self.send_header("Content-Type", media_type)
            self.send_header("Content-Length", str(len(body) + (acl_length_extra if self.path == ACL_PATH else 0)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (ConnectionResetError, BrokenPipeError):
                pass  # An oversized response is abandoned once its headers are parsed.

        def log_message(self, *_args):
            pass

    with certificate_contexts(include_paths=True) as (server_context, _client_context, ca):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.socket = server_context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        thread.start()
        try:
            yield ({"kind": "restconf", "scope": "127.0.0.1", "expectedModel": MODEL,
                    "expectedHostname": "loopback.test", "caCertPath": str(ca), "port": server.server_port,
                    "username": "fixture", "password": PASSWORD}, requests)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class RestconfAclTests(unittest.TestCase):
    def test_verified_ip_pinned_get_returns_only_ordered_acl_metadata(self):
        with service() as (credential, requests):
            with patch("socket.getaddrinfo", side_effect=AssertionError("RESTCONF used DNS")):
                result = restconf_acl.collect_restconf("127.0.0.1", credential, timeout=5)
        self.assertEqual(requests, [("GET", path, True, f"loopback.test:{credential['port']}")
                                    for path in (HARDWARE_PATH, ACL_PATH)])
        self.assertEqual([(item["id"], item["outcome"]) for item in result["checks"]],
                         [("RESTCONF-HARDWARE", "observed"), ("RESTCONF-ACLS", "observed")])
        details = result["checks"][1]["evidence"]["details"]
        self.assertEqual(details["acls"], [{"name": "FILTER-A", "type": "ipv4-acl-type", "aces": [
            {"name": "z-first", "action": "drop"}, {"name": "a-second", "action": "accept"},
        ]}])
        self.assertEqual(details["attachments"], [{"interface": "Eth1/1", "direction": "egress", "acl": "FILTER-A"}])
        self.assertEqual(result["findings"], [])
        self.assertNotIn(PASSWORD, repr(result))
        self.assertNotIn("192.0.2.0/24", repr(result))

    def test_unsupported_model_or_ambiguous_chassis_never_reads_acl(self):
        for device in (hardware("Other"), hardware(MODEL, MODEL), hardware()):
            with self.subTest(device=device), service(hardware_data=device) as (credential, requests):
                result = restconf_acl.collect_restconf("127.0.0.1", credential, timeout=5)
                self.assertEqual([item[1] for item in requests], [HARDWARE_PATH])
                self.assertEqual([item["outcome"] for item in result["checks"]], ["not_checked", "not_checked"])

    def test_scope_or_transport_input_is_rejected_before_dialing(self):
        base = {"kind": "restconf", "scope": "127.0.0.1", "expectedModel": MODEL,
                "username": "fixture", "password": PASSWORD}
        cases = (("127.0.0.2", {}), ("localhost", {}), ("127.0.0.1", {"scope": "127.0.0.0/24"}),
                 ("127.0.0.1", {"expectedHostname": "https://fixture.invalid/"}),
                 ("127.0.0.1", {"expectedModel": None}), ("127.0.0.1", {"port": True}),
                 ("127.0.0.1", {"transport": "http"}),
                 ("127.0.0.1", {"caCertPath": "//should-not-resolve.invalid/share/ca.pem"}))
        for ip, update in cases:
            with self.subTest(ip=ip, update=update), patch.object(restconf_acl, "_get", side_effect=AssertionError("Unexpected I/O")):
                result = restconf_acl.collect_restconf(ip, {**base, **update}, timeout=5)
                self.assertEqual(len(result["checks"]), 2)
                self.assertTrue(all(item["outcome"] == "not_checked" for item in result["checks"]))

    def test_untrusted_certificate_or_wrong_identity_sends_no_http(self):
        with service() as (credential, requests):
            no_trust = dict(credential)
            del no_trust["caCertPath"]
            for value in (no_trust, {**credential, "expectedHostname": "wrong.invalid"}):
                with self.subTest(value=value.get("expectedHostname")):
                    result = restconf_acl.collect_restconf("127.0.0.1", value, timeout=5)
                    self.assertEqual(requests, [])
                    self.assertTrue(all(item["outcome"] != "observed" for item in result["checks"]))

    def test_without_hostname_the_certificate_must_match_the_numeric_address(self):
        with service() as (credential, requests):
            del credential["expectedHostname"]
            result = restconf_acl.collect_restconf("127.0.0.1", credential, timeout=5)
        self.assertEqual([item[3] for item in requests], [f"127.0.0.1:{credential['port']}"] * 2)
        self.assertEqual([item["outcome"] for item in result["checks"]], ["observed", "observed"])

    def test_redirect_is_not_followed_and_auth_failure_does_not_retry(self):
        for status, outcome in ((302, "not_checked"), (403, "permission_denied")):
            with self.subTest(status=status), service(status=status) as (credential, requests):
                result = restconf_acl.collect_restconf("127.0.0.1", credential, timeout=5)
                self.assertEqual([item[1] for item in requests], [HARDWARE_PATH, ACL_PATH])
                self.assertEqual([item["outcome"] for item in result["checks"]], ["observed", outcome])
                self.assertNotIn("should-not-resolve", repr(result))

    def test_unrecognized_ace_is_partial_and_unknown_attachment_is_explicit(self):
        payload = access_lists()
        acls = payload["ietf-access-control-list:acls"]
        del acls["attachment-points"]
        acls["acl"][0]["aces"]["ace"].append({"name": PASSWORD, "actions": {"forwarding": "vendor:custom"}})
        with service(acl_data=payload) as (credential, _requests):
            result = restconf_acl.collect_restconf("127.0.0.1", credential, timeout=5)
        acl = result["checks"][1]
        self.assertEqual(acl["outcome"], "not_checked")
        details = acl["evidence"]["details"]
        self.assertTrue(details["partial"])
        self.assertEqual(details["attachmentsStatus"], "not_checked")
        self.assertEqual(len(details["acls"][0]["aces"]), 2)
        self.assertNotIn(PASSWORD, repr(result))
        self.assertEqual(result["findings"], [])

    def test_missing_oversized_and_duplicate_data_produce_no_observation(self):
        duplicate = b'{"ietf-access-control-list:acls": {"acl": [], "acl": []}}'
        for payload in (duplicate, b" " * (256 * 1024 + 1), {"ietf-access-control-list:acls": {"acl": []}}):
            with self.subTest(payload_type=type(payload)), service(acl_data=payload) as (credential, _requests):
                result = restconf_acl.collect_restconf("127.0.0.1", credential, timeout=5)
                self.assertEqual(result["checks"][1]["outcome"], "not_checked")
                self.assertEqual(result["findings"], [])

    def test_early_close_with_valid_json_still_leaves_the_acl_incomplete(self):
        with service(acl_length_extra=100) as (credential, _requests):
            result = restconf_acl.collect_restconf("127.0.0.1", credential, timeout=5)
        self.assertEqual(result["checks"][1]["outcome"], "not_checked")
        self.assertIsNone(result["checks"][1]["evidence"])

    def test_cancellation_after_hardware_prevents_acl_get(self):
        with service() as (credential, requests):
            result = restconf_acl.collect_restconf("127.0.0.1", credential, timeout=5, gate=lambda: not requests)
        self.assertEqual([item[1] for item in requests], [HARDWARE_PATH])
        self.assertEqual(result["checks"][1]["outcome"], "not_checked")
