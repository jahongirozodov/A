"""Pinned HTTPS ONVIF fixture: WSSE/Digest verification and scope boundaries."""
from __future__ import annotations

import base64
import hashlib
import json
import ssl
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import parse_http_list, parse_keqv_list
from unittest.mock import patch

from backend.arkon import onvif
from backend.tests.test_engine import certificate_contexts


TEST_PASSWORD = "ONVIF-LOCAL-PASSWORD"


def response_xml(operation):
    root = ET.Element(f"{{{onvif.SOAP}}}Envelope")
    body = ET.SubElement(root, f"{{{onvif.SOAP}}}Body")
    response = ET.SubElement(body, f"{{{onvif.TDS}}}{operation}Response")
    def element(parent, name, value):
        ET.SubElement(parent, f"{{{onvif.TT}}}{name}").text = str(value)
    if operation == "GetDeviceInformation":
        for key, value in {"Manufacturer": "Loopback Manufacturer", "Model": "Fixture", "FirmwareVersion": "1.0-test",
                           "SerialNumber": "TEST123", "HardwareId": "FIXTURE"}.items():
            element(response, key, value)
    elif operation == "GetSystemDateAndTime":
        now = datetime.now(timezone.utc)
        system = ET.SubElement(response, f"{{{onvif.TDS}}}SystemDateAndTime")
        element(system, "DateTimeType", "NTP")
        element(system, "DaylightSavings", "false")
        utc = ET.SubElement(system, f"{{{onvif.TT}}}UTCDateTime")
        for name, value in {"Year": now.year, "Month": now.month, "Day": now.day, "Hour": now.hour,
                            "Minute": now.minute, "Second": now.second}.items():
            element(utc, name, value)
    elif operation == "GetNetworkProtocols":
        for name, port in (("HTTPS", 443), ("HTTP", 80)):
            protocol = ET.SubElement(response, f"{{{onvif.TDS}}}NetworkProtocols")
            element(protocol, "Name", name)
            element(protocol, "Enabled", "true")
            element(protocol, "Port", port)
    elif operation == "GetNTP":
        ntp = ET.SubElement(response, f"{{{onvif.TDS}}}NTPInformation")
        element(ntp, "FromDHCP", "false")
        manual = ET.SubElement(ntp, f"{{{onvif.TT}}}NTPManual")
        element(manual, "Type", "DNS")
        element(manual, "DNSname", "do-not-connect.invalid")
    elif operation == "GetCapabilities":
        caps = ET.SubElement(response, f"{{{onvif.TDS}}}Capabilities")
        device = ET.SubElement(caps, f"{{{onvif.TT}}}Device")
        element(device, "XAddr", "https://alice:do-not-export@external.invalid/onvif/device_service?token=do-not-export")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


@contextmanager
def onvif_server(context, digest=False, redirect=False, malicious_xml=False, chunked=False, script=None):
    """``script(operation, body, path, state)`` may answer an operation itself: bytes (200), (status, bytes) or
    ``"drop"`` (close the connection without a response). ``None`` leaves the default fixture answer."""
    state = {"operations": [], "authenticated": 0, "plaintextPasswordReceived": False, "paths": []}
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            state["plaintextPasswordReceived"] |= TEST_PASSWORD.encode() in raw
            state["paths"].append(self.path)
            xml = ET.fromstring(raw)
            body = xml.find(f"{{{onvif.SOAP}}}Body")
            operation = list(body)[0].tag.rsplit("}", 1)[-1]
            state["operations"].append(operation)
            nonce = xml.find(f".//{{{onvif.WSSE}}}Nonce").text
            created = xml.find(f".//{{{onvif.WSU}}}Created").text
            given = xml.find(f".//{{{onvif.WSSE}}}Password").text
            expected = base64.b64encode(hashlib.sha1(base64.b64decode(nonce) + created.encode() + TEST_PASSWORD.encode()).digest()).decode()
            verified = given == expected
            if digest:
                auth = self.headers.get("Authorization", "")
                if not auth.startswith("Digest "):
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Digest realm="ONVIF Fixture", nonce="nonce-do-not-export", algorithm=SHA-256, qop="auth"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                values = parse_keqv_list(parse_http_list(auth[7:]))
                h = lambda value: hashlib.sha256(value.encode()).hexdigest()
                a1 = h(f"fixture:ONVIF Fixture:{TEST_PASSWORD}")
                a2 = h(f"POST:{self.path}")
                expected_digest = h(f"{a1}:nonce-do-not-export:{values['nc']}:{values['cnonce']}:auth:{a2}")
                verified &= values.get("response") == expected_digest
            if not verified:
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            state["authenticated"] += 1
            if redirect:
                self.send_response(302)
                self.send_header("Location", "https://external.invalid/should-not-follow")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            payload = response_xml(operation)
            status = 200
            if script is not None:
                scripted = script(operation, body, self.path, state)
                if scripted == "drop":
                    self.close_connection = True
                    return
                if isinstance(scripted, tuple):
                    status, payload = scripted
                elif scripted is not None:
                    payload = scripted
            if malicious_xml:
                payload = b'<!DOCTYPE x [<!ENTITY external SYSTEM "file:///etc/passwd">]><x>&external;</x>'
            self.send_response(status)
            self.send_header("Content-Type", "application/soap+xml")
            self.send_header("Transfer-Encoding" if chunked else "Content-Length", "chunked" if chunked else str(len(payload)))
            self.end_headers()
            if chunked:
                for start in range(0, len(payload), 50):
                    part = payload[start:start + 50]
                    self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            else:
                self.wfile.write(payload)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    state["port"] = server.server_port
    server.daemon_threads = True
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
    thread.start()
    try:
        yield server.server_port, state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@contextmanager
def tls_fixture(**options):
    with certificate_contexts(include_paths=True) as (server_tls, _trusted_tls, ca):
        with onvif_server(server_tls, **options) as (port, state):
            credential = {"kind": "onvif", "scope": "127.0.0.1/32", "username": "fixture", "password": TEST_PASSWORD,
                          "port": port, "expectedHostname": "loopback.test", "caFile": str(ca)}
            yield credential, state


class OnvifTests(unittest.TestCase):
    def test_actual_verified_tls_and_wsse_read_only_operations(self):
        with tls_fixture(chunked=True) as (credential, state):
            result = onvif.collect_onvif("127.0.0.1", credential, timeout=5)
        self.assertEqual([item["outcome"] for item in result["checks"]], ["observed"] * 5, result)
        self.assertEqual(set(state["operations"]), {item[0] for item in onvif.OPERATIONS})
        self.assertEqual(state["authenticated"], 5)
        self.assertFalse(state["plaintextPasswordReceived"])
        self.assertEqual(result["inventory"]["vendor"], "Loopback Manufacturer")
        caps = result["inventory"]["onvif"]["GetCapabilities"]
        self.assertFalse(caps["xAddrsFollowed"])
        self.assertEqual(caps["reportedXAddrs"], ["https://external.invalid/onvif/device_service"])
        self.assertEqual(set(state["paths"]), {"/onvif/device_service"})
        serialized = json.dumps(result)
        self.assertNotIn(TEST_PASSWORD, serialized)
        self.assertNotIn("do-not-export", serialized)
        self.assertNotIn("UsernameToken", serialized)
        self.assertEqual(result["findings"][0]["checkId"], "ONVIF-HTTP-ENABLED")

    def test_actual_http_digest_retry_over_verified_tls(self):
        with tls_fixture(digest=True) as (credential, state):
            result = onvif.collect_onvif("127.0.0.1", credential, timeout=5)
        self.assertEqual(state["authenticated"], 5, result)
        self.assertEqual(len(state["operations"]), 10)
        self.assertTrue(all("HTTP Digest" in item["evidence"]["details"]["authentication"] for item in result["checks"]))
        self.assertNotIn("nonce-do-not-export", json.dumps(result))

    def test_untrusted_tls_sends_no_http_or_credentials(self):
        with tls_fixture() as (credential, state):
            credential.pop("caFile")
            result = onvif.collect_onvif("127.0.0.1", credential, timeout=3)
        self.assertEqual(state["operations"], [])
        self.assertEqual(result["checks"][0]["outcome"], "error")
        self.assertIn("TLS", result["checks"][0]["reason"])

    def test_hostname_mismatch_sends_no_http(self):
        with tls_fixture() as (credential, state):
            credential["expectedHostname"] = "wrong.invalid"
            result = onvif.collect_onvif("127.0.0.1", credential, timeout=3)
        self.assertEqual(state["operations"], [])
        self.assertEqual(result["checks"][0]["outcome"], "error")

    def test_redirect_is_not_followed(self):
        with tls_fixture(redirect=True) as (credential, state):
            result = onvif.collect_onvif("127.0.0.1", credential, timeout=5)
        self.assertEqual(len(state["operations"]), 5)
        self.assertTrue(all(item["outcome"] == "error" and "redirect" in item["reason"] for item in result["checks"]))

    def test_external_entities_rejected(self):
        with tls_fixture(malicious_xml=True) as (credential, _state):
            result = onvif.collect_onvif("127.0.0.1", credential, timeout=5)
        self.assertTrue(all(item["outcome"] == "error" and "DTD/entity" in item["reason"] for item in result["checks"]))
        self.assertNotIn("root:", json.dumps(result))
        self.assertNotIn("file:///", json.dumps(result))

    def test_scope_transport_path_and_mutation_boundaries(self):
        base = {"kind": "onvif", "scope": "127.0.0.1", "username": "fixture", "password": TEST_PASSWORD}
        with patch.object(onvif, "_post") as post:
            for changes in ({"scope": "127.0.0.2"}, {"domainAdmin": True}, {"transport": "http"},
                            {"deviceServicePath": "https://external.invalid/"}, {"deviceServicePath": "//external.invalid/"}):
                result = onvif.collect_onvif("127.0.0.1", {**base, **changes})
                self.assertIn(result["checks"][0]["outcome"], ("not_checked", "not_applicable"))
            onvif.collect_onvif("127.0.0.1", base, gate=lambda: False)
            post.assert_not_called()
        with self.assertRaises(ValueError):
            onvif._envelope("SystemReboot", "fixture", TEST_PASSWORD)


if __name__ == "__main__":
    unittest.main()
