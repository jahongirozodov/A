"""SEC-16: no telemetry; outbound is default-deny except loopback and the audit scope the operator approved.

Nothing here leaves the machine: the underlying socket calls are replaced by recorders before the guard wraps them, and the only real
connection is to a listener on 127.0.0.1."""
from __future__ import annotations

import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from arkon import egress
from arkon.egress import EgressDenied

ROOT = Path(__file__).resolve().parents[2]


class GuardCase(unittest.TestCase):
    """Install the guard on top of recorders, so an approved connect is observable without touching a network."""

    def setUp(self):
        self.connects, self.sends, self.lookups = [], [], []
        patches = [patch.object(socket.socket, "connect", lambda this, address: self.connects.append(address)),
                   patch.object(socket.socket, "connect_ex", lambda this, address: self.connects.append(address) or 0),
                   patch.object(socket.socket, "sendto", lambda this, data, *rest: self.sends.append(rest[-1]) or len(data)),
                   patch.object(socket, "getaddrinfo", lambda host, *a, **k: self.lookups.append(host) or [(2, 1, 6, "", ("127.0.0.1", 0))])]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        egress.reset_counters()
        egress.install()
        self.addCleanup(egress.uninstall)
        self.addCleanup(lambda: [egress.release(token) for token in list(egress._permits)])

    def tcp(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(sock.close)
        return sock

    def udp(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        return sock


class DefaultDenyTests(GuardCase):
    def test_loopback_is_always_reachable(self):
        for address in (("127.0.0.1", 80), ("127.8.9.10", 1), ("localhost", 8080)):
            self.tcp().connect(address)
        self.udp().sendto(b"x", ("127.0.0.1", 9))
        self.assertTrue(egress.is_allowed("::1"))
        self.assertTrue(egress.is_allowed("::ffff:127.0.0.1"))
        self.assertEqual(egress.status()["denied"], 0)
        self.assertEqual(len(self.connects), 3)

    def test_everything_else_is_refused_before_it_reaches_the_network(self):
        for address in (("192.0.2.10", 443), ("8.8.8.8", 53), ("203.0.113.5", 80), ("10.1.2.3", 22), ("example.com", 443), ("169.254.169.254", 80)):
            with self.subTest(address):
                with self.assertRaises(EgressDenied):
                    self.tcp().connect(address)
                with self.assertRaises(EgressDenied):
                    self.tcp().connect_ex(address)
        with self.assertRaises(EgressDenied):
            self.udp().sendto(b"telemetry", ("198.51.100.1", 443))
        with self.assertRaises(EgressDenied):
            self.udp().sendto(b"telemetry", 0, ("198.51.100.1", 443))
        self.assertEqual(self.connects + self.sends, [], "a refused connection never reached the socket layer")
        self.assertGreaterEqual(egress.status()["denied"], 14)
        self.assertIn("198.51.100.1:443", egress.status()["recentDenied"])

    def test_a_refusal_is_a_permission_error_so_callers_report_a_failed_connection(self):
        with self.assertRaises(PermissionError):
            self.tcp().connect(("192.0.2.1", 80))
        self.assertTrue(issubclass(EgressDenied, OSError))

    def test_names_are_looked_up_only_when_the_operator_typed_them(self):
        with self.assertRaises(EgressDenied):
            socket.getaddrinfo("telemetry.vendor.example", 443)
        with self.assertRaises(EgressDenied):
            socket.gethostbyname("telemetry.vendor.example")
        socket.getaddrinfo("localhost", 80)
        socket.getaddrinfo("192.0.2.4", 80)  # a literal needs no lookup (the connect that follows is checked)
        self.assertEqual(self.lookups, ["localhost", "192.0.2.4"])
        with egress.resolving(["scan.example.test"]):
            socket.getaddrinfo("scan.example.test", None)
            with self.assertRaises(EgressDenied):
                socket.getaddrinfo("other.example.test", None)
        with self.assertRaises(EgressDenied):
            socket.getaddrinfo("scan.example.test", None)

    def test_local_ipc_is_not_a_network_connection(self):
        left, right = socket.socketpair()
        left.close()
        right.close()
        unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(unix.close)
        unix.connect("/tmp/arkon-test-unused.sock")
        self.assertEqual(egress.status()["denied"], 0)


class RealLoopbackTests(unittest.TestCase):
    def test_a_real_listener_on_127_0_0_1_is_reachable_with_the_guard_installed(self):
        egress.install()
        self.addCleanup(egress.uninstall)
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        accepted = []
        thread = threading.Thread(target=lambda: accepted.append(listener.accept()[0]), daemon=True)
        thread.start()
        client = socket.create_connection(("127.0.0.1", listener.getsockname()[1]), timeout=5)
        self.addCleanup(client.close)
        thread.join(5)
        self.assertTrue(accepted)
        with self.assertRaises(EgressDenied):
            socket.create_connection(("192.0.2.44", 9), timeout=1)
        for connection in accepted:
            connection.close()

    def test_uninstall_restores_the_original_socket_behaviour(self):
        original = socket.socket.connect
        egress.install()
        self.assertIsNot(socket.socket.connect, original)
        egress.install()
        egress.uninstall()
        self.assertIsNot(socket.socket.connect, original, "one owner leaving does not disarm the other")
        egress.uninstall()
        self.assertIs(socket.socket.connect, original)
        self.assertFalse(egress.installed())
        egress.uninstall()  # an extra call is harmless
        self.assertIs(socket.socket.connect, original)


class ApprovalTests(GuardCase):
    def test_an_approved_audit_reaches_exactly_its_addresses_and_only_while_it_runs(self):
        token = egress.permit(["192.0.2.4", "192.0.2.5"], ["scan.example.test"])
        self.tcp().connect(("192.0.2.4", 443))
        self.tcp().connect(("192.0.2.5", 22))
        self.tcp().connect(("scan.example.test", 443))
        self.udp().sendto(b"x", ("192.0.2.5", 161))
        self.assertEqual(len(self.connects) + len(self.sends), 4)
        for outside in ("192.0.2.6", "192.0.2.3", "198.51.100.9", "other.example.test"):
            with self.subTest(outside), self.assertRaises(EgressDenied):
                self.tcp().connect((outside, 443))
        egress.release(token)
        with self.assertRaises(EgressDenied):
            self.tcp().connect(("192.0.2.4", 443))
        self.assertEqual(egress.status()["activeApprovals"], 0)

    def test_an_excluded_address_is_never_part_of_an_approval(self):
        from arkon.scope import parse_scope
        plan = parse_scope("192.0.2.0/30", ["192.0.2.2"], 16)
        egress.permit(plan.addresses, plan.hostnames.values())
        self.assertIn("192.0.2.1", plan.addresses)
        self.assertNotIn("192.0.2.2", plan.addresses)
        self.tcp().connect(("192.0.2.1", 80))
        with self.assertRaises(EgressDenied):
            self.tcp().connect(("192.0.2.2", 80))

    def test_ipv4_mapped_ipv6_and_zone_ids_cannot_slip_past(self):
        egress.permit(["192.0.2.4"])
        self.assertTrue(egress.is_allowed("::ffff:192.0.2.4"))
        self.assertTrue(egress.is_allowed("::ffff:192.0.2.4%eth0"))
        self.assertFalse(egress.is_allowed("::ffff:192.0.2.9"))
        self.assertFalse(egress.is_allowed("2001:db8::1"))
        self.assertFalse(egress.is_allowed(None))
        with self.assertRaises(EgressDenied):
            self.tcp().connect(("192.0.2.4.evil.example", 443))
        with self.assertRaises(EgressDenied):
            self.tcp().connect(("", 443))
        with self.assertRaises(EgressDenied):
            self.tcp().connect("not-a-tuple")

    def test_engine_approves_the_plan_of_each_audit_and_releases_it_when_the_audit_ends(self):
        from arkon.engine import AuditEngine
        from datetime import datetime, timedelta, timezone
        import time
        permits, released = [], []
        real_permit, real_release = egress.permit, egress.release
        def spy_permit(addresses=(), hostnames=()):
            token = real_permit(addresses, hostnames)
            permits.append((tuple(addresses), tuple(hostnames)))
            return token
        def spy_release(token):
            released.append(token)
            return real_release(token)
        engine = AuditEngine(on_snapshot=None)
        try:
            with patch.object(egress, "permit", spy_permit), patch.object(egress, "release", spy_release):
                expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
                started = engine.start({"scope": "127.0.0.1", "ports": [1], "timeoutMs": 200, "concurrency": 1,
                                        "authorization": {"confirmed": True, "expiresAt": expires}})
                deadline = time.monotonic() + 20
                while engine.is_busy() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertFalse(engine.is_busy())
        finally:
            engine.shutdown()
        run_permits = [item for item in permits if item[0] == ("127.0.0.1",)]
        self.assertEqual(len(run_permits), 1, permits)
        self.assertTrue(started["auditId"])
        self.assertEqual(egress.status()["activeApprovals"], 0, "the audit's approval ends with the audit")
        self.assertTrue(released)

    def test_a_scope_with_a_hostname_may_look_up_only_that_hostname_while_it_is_parsed(self):
        from arkon.scope import parse_scope
        def resolver(name, *args, **kwargs):
            return [(2, 1, 6, "", ("192.0.2.77", 0))]
        with egress.resolving(["scan.example.test"]):
            plan = parse_scope("scan.example.test", [], 16, resolver=lambda host, *a, **k: socket.getaddrinfo(host, None))
        self.assertEqual(plan.addresses, ("127.0.0.1",))  # the fake lookup answered; the point is that it was allowed
        with self.assertRaises(ValueError):
            parse_scope("unlisted.example.test", [], 16, resolver=lambda host, *a, **k: socket.getaddrinfo(host, None))


class ApplicationTests(unittest.TestCase):
    def test_the_running_application_arms_the_guard_and_disarms_it_on_shutdown(self):
        from fastapi.testclient import TestClient
        from arkon.api import create_app
        self.assertFalse(egress.installed())
        with tempfile.TemporaryDirectory() as directory:
            with TestClient(create_app(directory, allow_test_host=True)) as client:
                self.assertTrue(egress.installed())
                self.assertEqual(client.get("/api/bootstrap").status_code, 200)
                with self.assertRaises(EgressDenied):
                    socket.create_connection(("192.0.2.200", 80), timeout=1)
        self.assertFalse(egress.installed())


if __name__ == "__main__":
    unittest.main()
