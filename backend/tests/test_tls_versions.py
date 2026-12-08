"""SSL/TLS protocol version matrix (WEB-04): classification, verdict and live loopback probes."""
from __future__ import annotations

import socket
import ssl
import struct
import threading
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from backend.arkon import tls_versions as tv
from backend.tests.web_fixtures import certificate, closed_port, legacy_server_context, raw_server

V = ssl.TLSVersion


def server_hello(version: int) -> bytes:
    """A TLS record carrying a ServerHello that announces ``version`` (enough for classification)."""
    body = struct.pack(">H", version) + b"\x00" * 32 + b"\x00" + b"\x00\x2f\x00"
    handshake = b"\x02" + struct.pack(">I", len(body))[1:] + body
    return b"\x16" + struct.pack(">H", version) + struct.pack(">H", len(handshake)) + handshake


def alert(description: int, version: int = 0x0301) -> bytes:
    return b"\x15" + struct.pack(">H", version) + b"\x00\x02\x02" + bytes([description])


def matrix(**results):
    base = {name: {"result": "refused", "detail": ""} for name in tv.PROTOCOLS}
    base["TLSv1.2"] = {"result": "accepted", "detail": ""}
    for name, state in results.items():
        base[name.replace("_", ".")] = {"result": state, "detail": ""}
    return {"versions": base, "tlsDetected": True, "complete": True}


@contextmanager
def tls_server(minimum=None, maximum=None, legacy=False, **certificate_options):
    """A loopback TLS server limited to the protocol range under test; the handshake runs in a worker thread."""
    with certificate(**certificate_options) as (context, _client, _path):
        if legacy:
            legacy_server_context(context, minimum, maximum)
        else:
            if minimum:
                context.minimum_version = minimum
            if maximum:
                context.maximum_version = maximum
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        listener.settimeout(.05)
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    connection, _ = listener.accept()
                except (socket.timeout, OSError):
                    continue

                def talk(connection=connection):
                    try:
                        connection.settimeout(1)
                        with context.wrap_socket(connection, server_side=True) as secure:
                            secure.recv(16)
                    except (OSError, ssl.SSLError):
                        pass
                threading.Thread(target=talk, daemon=True).start()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield listener.getsockname()[1]
        finally:
            stop.set()
            listener.close()
            thread.join(timeout=2)


class ClassifyReplyTests(unittest.TestCase):
    def test_server_hello_of_the_offered_version_is_accepted(self):
        for protocol, wire in (("SSLv3", 0x0300), ("TLSv1.0", 0x0301), ("TLSv1.1", 0x0302)):
            with self.subTest(protocol=protocol):
                result = tv.classify_reply(protocol, server_hello(wire), closed=False)
                self.assertEqual(result["result"], "accepted")
                self.assertEqual(result["negotiated"], protocol)

    def test_lower_version_reply_is_a_refusal_of_the_offered_one(self):
        result = tv.classify_reply("TLSv1.1", server_hello(0x0301), closed=False)
        self.assertEqual(result["result"], "refused")
        self.assertEqual(result["negotiated"], "TLSv1.0")

    def test_fatal_alerts_for_version_or_suites_are_refusals(self):
        for code in (40, 70, 71, 86):
            with self.subTest(alert=code):
                self.assertEqual(tv.classify_reply("SSLv3", alert(code), closed=True)["result"], "refused")

    def test_unrelated_alert_and_truncated_alert_stay_unknown(self):
        self.assertEqual(tv.classify_reply("TLSv1.0", alert(80), closed=True)["result"], "unknown")
        self.assertEqual(tv.classify_reply("TLSv1.0", alert(70)[:4], closed=True)["result"], "unknown")

    def test_truncated_or_unexpected_server_hello_is_unknown_not_accepted(self):
        self.assertEqual(tv.classify_reply("TLSv1.0", server_hello(0x0301)[:8], closed=True)["result"], "unknown")
        self.assertEqual(tv.classify_reply("TLSv1.0", server_hello(0x0305), closed=True)["result"], "unknown")
        self.assertEqual(tv.classify_reply("TLSv1.0", b"\x17\x03\x01\x00\x01\x00", closed=True)["result"], "unknown")

    def test_silence_timeout_and_close_are_told_apart(self):
        self.assertEqual(tv.classify_reply("TLSv1.0", b"", closed=False, timed_out=True)["result"], "unknown")
        self.assertEqual(tv.classify_reply("TLSv1.0", b"", closed=True)["result"], "refused")
        self.assertEqual(tv.classify_reply("TLSv1.0", b"", closed=False)["result"], "unknown")

    def test_http_reply_means_the_port_does_not_speak_tls(self):
        for data in (b"HTTP/1.1 400 Bad Request\r\n\r\n", b"<html>", b"\r\n"):
            self.assertEqual(tv.classify_reply("TLSv1.0", data, closed=True)["result"], "not_tls")

    def test_sslv2_replies(self):
        self.assertEqual(tv.classify_reply("SSLv2", b"\x80\x2e\x04\x00", closed=False)["result"], "accepted")
        self.assertEqual(tv.classify_reply("SSLv2", b"\x80\x03\x00\x00\x01", closed=True)["result"], "refused")
        self.assertEqual(tv.classify_reply("SSLv2", alert(40, 0x0301), closed=True)["result"], "refused")
        self.assertEqual(tv.classify_reply("SSLv2", b"\x80\x03\x09", closed=True)["result"], "unknown")
        self.assertEqual(tv.classify_reply("SSLv2", b"\x00\x00\x00", closed=True)["result"], "unknown")

    def test_sslv2_hello_answered_by_a_tls_alert_follows_the_same_rule_as_the_tls_versions(self):
        for code in (40, 70, 71, 86):
            with self.subTest(alert=code):
                result = tv.classify_reply("SSLv2", alert(code), closed=True)
                self.assertEqual((result["result"], result["tlsAlert"]), ("refused", code))
        for code in (0, 10, 20, 80, 90):
            with self.subTest(alert=code):
                self.assertEqual(tv.classify_reply("SSLv2", alert(code), closed=True)["result"], "unknown")
        self.assertEqual(tv.classify_reply("SSLv2", alert(70)[:5], closed=True)["result"], "unknown")

    def test_only_an_answerless_close_is_marked_silent(self):
        self.assertIs(tv.classify_reply("TLSv1.0", b"", closed=True)["silent"], True)
        for reply in (alert(70), server_hello(0x0300)):
            self.assertNotIn("silent", tv.classify_reply("TLSv1.1", reply, closed=True))
        self.assertNotIn("silent", tv.classify_reply("SSLv2", b"\x80\x03\x00\x00\x01", closed=True))


class HelloTests(unittest.TestCase):
    def test_client_hello_offers_exactly_one_maximum_version_and_is_a_handshake_record(self):
        for protocol, wire in (("SSLv3", 0x0300), ("TLSv1.0", 0x0301), ("TLSv1.1", 0x0302)):
            data = tv.client_hello(wire, "device.example")
            self.assertEqual(data[0], 0x16)
            self.assertEqual(struct.unpack(">H", data[3:5])[0], len(data) - 5)
            self.assertEqual(data[5], 0x01)
            self.assertEqual(struct.unpack(">H", data[9:11])[0], wire, protocol)

    def test_server_name_is_sent_only_for_dns_names_never_for_addresses_or_sslv3(self):
        self.assertIn(b"device.example", tv.client_hello(0x0301, "device.example"))
        self.assertNotIn(b"127.0.0.1", tv.client_hello(0x0301, "127.0.0.1"))
        self.assertNotIn(b"::1", tv.client_hello(0x0301, "::1"))
        self.assertNotIn(b"device.example", tv.client_hello(0x0300, "device.example"))
        self.assertNotIn(b"device.example", tv.client_hello(0x0301, "device.example\r\n.evil"))

    def test_sslv2_hello_is_a_two_byte_header_client_hello(self):
        data = tv.sslv2_hello(challenge=b"c" * 16)
        self.assertTrue(data[0] & 0x80)
        self.assertEqual(data[2], 0x01)
        self.assertEqual(struct.unpack(">H", data[0:2])[0] & 0x7FFF, len(data) - 2)


class VerdictTests(unittest.TestCase):
    def test_all_legacy_refused_with_modern_control_is_a_pass(self):
        self.assertEqual(tv.verdict(matrix())["outcome"], "pass")

    def test_pass_that_rests_on_answerless_closes_says_so(self):
        quiet = matrix()
        quiet["versions"]["SSLv2"] = {"result": "refused", "detail": "", "silent": True}
        quiet["versions"]["TLSv1.0"] = {"result": "refused", "detail": "", "silent": True}
        result = tv.verdict(quiet)
        self.assertEqual(result["outcome"], "pass")
        self.assertIn("SSLv2, TLSv1.0 uchun server ogohlantirishsiz ulanishni yopdi", result["reason"])
        self.assertIn("xavfsizlik devori", result["reason"])
        self.assertNotIn("ogohlantirishsiz", tv.verdict(matrix())["reason"])

    def test_each_accepted_legacy_version_is_a_finding(self):
        for name in tv.LEGACY:
            with self.subTest(name=name):
                result = tv.verdict(matrix(**{name: "accepted"}))
                self.assertEqual(result["outcome"], "finding")
                self.assertEqual(result["legacyAccepted"], [name])

    def test_unknown_or_untestable_legacy_version_is_never_a_pass(self):
        for state in ("unknown", "untestable", "not_tls"):
            with self.subTest(state=state):
                result = tv.verdict(matrix(SSLv3=state))
                self.assertEqual(result["outcome"], "not_checked")
                self.assertIn("SSLv3", result["reason"])

    def test_untestable_is_explained_as_a_runtime_limit_not_a_refusal(self):
        result = tv.verdict(matrix(SSLv3="untestable"))
        self.assertIn("sinab bo‘lmadi", result["reason"])

    def test_without_a_modern_control_handshake_nothing_is_proven(self):
        result = tv.verdict(matrix(TLSv1_2="unknown"))
        self.assertEqual(result["outcome"], "not_checked")
        self.assertIn("nazorat", result["reason"])

    def test_incomplete_matrix_and_undetected_tls_are_not_a_pass(self):
        incomplete = {**matrix(), "complete": False}
        self.assertEqual(tv.verdict(incomplete)["outcome"], "not_checked")
        silent = {**matrix(), "tlsDetected": False}
        self.assertEqual(tv.verdict(silent)["outcome"], "not_checked")

    def test_accepted_legacy_is_a_finding_even_when_the_matrix_is_incomplete(self):
        result = tv.verdict({**matrix(TLSv1_0="accepted"), "complete": False})
        self.assertEqual(result["outcome"], "finding")

    def test_all_not_tls_is_not_applicable(self):
        plain = {"versions": {name: {"result": "not_tls", "detail": ""} for name in tv.PROTOCOLS}, "tlsDetected": False, "complete": True}
        self.assertEqual(tv.verdict(plain)["outcome"], "not_applicable")

    def test_invalid_or_partial_matrix_is_not_checked(self):
        for broken in (None, {}, {"versions": {}}, {"versions": {name: "accepted" for name in tv.PROTOCOLS}},
                       {"versions": {name: {"result": "maybe"} for name in tv.PROTOCOLS}}):
            with self.subTest(broken=broken):
                self.assertEqual(tv.verdict(broken)["outcome"], "not_checked")


class LiveProbeTests(unittest.TestCase):
    def probe(self, port, **options):
        result = tv.probe_protocols("127.0.0.1", port, 1.5, **options)
        return result, tv.verdict(result)

    def test_default_modern_server_passes_and_sends_no_application_data(self):
        with tls_server() as port:
            result, verdict = self.probe(port)
        self.assertEqual(verdict["outcome"], "pass", result)
        self.assertEqual({name: result["versions"][name]["result"] for name in tv.LEGACY}, {name: "refused" for name in tv.LEGACY})
        self.assertEqual(result["versions"]["TLSv1.2"]["result"], "accepted")
        self.assertIs(result["applicationDataSent"], False)
        self.assertTrue(result["tlsDetected"])
        self.assertTrue(result["complete"])

    def test_tls12_only_and_tls13_only_servers_pass_with_the_other_modern_version_refused(self):
        with tls_server(V.TLSv1_2, V.TLSv1_2) as port:
            result, verdict = self.probe(port)
        self.assertEqual(verdict["outcome"], "pass")
        self.assertEqual(result["versions"]["TLSv1.3"]["result"], "refused")
        with tls_server(V.TLSv1_3, V.TLSv1_3) as port:
            result, verdict = self.probe(port)
        self.assertEqual(verdict["outcome"], "pass")
        self.assertEqual(result["versions"]["TLSv1.2"]["result"], "refused")

    def test_tls10_only_and_tls11_only_servers_are_findings(self):
        for version, name in ((V.TLSv1, "TLSv1.0"), (V.TLSv1_1, "TLSv1.1")):
            with self.subTest(version=name):
                try:
                    manager = tls_server(version, version, legacy=True)
                    port = manager.__enter__()
                except (ValueError, ssl.SSLError) as error:
                    self.skipTest(f"Bu OpenSSL {name} serverini sozlay olmaydi: {error}")
                try:
                    result, verdict = self.probe(port)
                finally:
                    manager.__exit__(None, None, None)
                self.assertEqual(verdict["outcome"], "finding", result)
                self.assertEqual(verdict["legacyAccepted"], [name])
                self.assertEqual(result["versions"][name]["result"], "accepted")

    def test_server_accepting_everything_lists_every_accepted_legacy_version(self):
        try:
            manager = tls_server(V.TLSv1, V.TLSv1_3, legacy=True)
            port = manager.__enter__()
        except (ValueError, ssl.SSLError) as error:
            self.skipTest(f"Bu OpenSSL eski server sozlamasini qo‘llamaydi: {error}")
        try:
            _result, verdict = self.probe(port)
        finally:
            manager.__exit__(None, None, None)
        self.assertEqual(verdict["outcome"], "finding")
        self.assertEqual(verdict["legacyAccepted"], ["TLSv1.0", "TLSv1.1"])

    def test_raw_sslv3_and_sslv2_server_hellos_are_findings(self):
        with raw_server(server_hello(0x0300)) as port:
            result, verdict = self.probe(port)
        self.assertEqual(result["versions"]["SSLv3"]["result"], "accepted")
        self.assertIn("SSLv3", verdict["legacyAccepted"])
        self.assertEqual(verdict["outcome"], "finding")
        with raw_server(b"\x80\x2e\x04\x00\x01\x00\x02") as port:
            result, verdict = self.probe(port)
        self.assertEqual(result["versions"]["SSLv2"]["result"], "accepted")
        self.assertIn("SSLv2", verdict["legacyAccepted"])
        self.assertEqual(verdict["outcome"], "finding")

    def test_http_on_the_tls_port_is_not_applicable(self):
        with raw_server(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n") as port:
            result, verdict = self.probe(port)
        self.assertEqual(verdict["outcome"], "not_applicable")
        self.assertFalse(result["tlsDetected"])

    def test_silent_and_closed_ports_are_never_a_pass(self):
        with raw_server(None, hang=True) as port:
            result = tv.probe_protocols("127.0.0.1", port, .2)
        verdict = tv.verdict(result)
        self.assertEqual(verdict["outcome"], "not_checked")
        self.assertEqual(result["versions"]["TLSv1.0"]["result"], "unknown")
        result = tv.probe_protocols("127.0.0.1", closed_port(), .3)
        self.assertEqual(tv.verdict(result)["outcome"], "not_checked")
        self.assertNotIn("refused", {item["result"] for item in result["versions"].values()})

    def test_stopping_the_audit_leaves_the_matrix_incomplete_and_unproven(self):
        calls = {"count": 0}

        def gate():
            calls["count"] += 1
            return calls["count"] <= 2
        with tls_server() as port:
            result, verdict = self.probe(port, gate=gate)
        self.assertFalse(result["complete"])
        self.assertEqual(verdict["outcome"], "not_checked")
        self.assertEqual(result["versions"]["SSLv2"]["result"], "unknown")
        self.assertIn("to‘xtatilgani", result["versions"]["SSLv2"]["detail"])

    def test_runtime_without_modern_tls_reports_untestable_and_never_pass(self):
        with tls_server() as port, patch.object(tv.ssl, "HAS_TLSv1_2", False), patch.object(tv.ssl, "HAS_TLSv1_3", False):
            result, verdict = self.probe(port)
        self.assertEqual(result["versions"]["TLSv1.2"]["result"], "untestable")
        self.assertEqual(verdict["outcome"], "not_checked")

    def test_one_untestable_modern_version_still_leaves_the_other_as_control(self):
        with tls_server() as port, patch.object(tv.ssl, "HAS_TLSv1_3", False):
            result, verdict = self.probe(port)
        self.assertEqual(result["versions"]["TLSv1.3"]["result"], "untestable")
        self.assertEqual(verdict["outcome"], "pass")

    def test_probes_only_reach_the_given_address(self):
        seen = []
        real = socket.create_connection

        def spy(address, *args, **kwargs):
            seen.append(address)
            return real(address, *args, **kwargs)
        with tls_server() as port, patch.object(tv.socket, "create_connection", spy):
            self.probe(port)
        self.assertEqual(set(seen), {("127.0.0.1", port)})
        self.assertEqual(len(seen), len(tv.PROTOCOLS))


if __name__ == "__main__":
    unittest.main()
