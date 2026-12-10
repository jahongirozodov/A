"""SET-03: every channel ARKON opens itself leaves from the chosen source address; the default route is untouched when none is chosen.

Each test listens on 127.0.0.1 and reads the address the peer connected from (127.0.0.2 is a loopback address of this computer)."""
from __future__ import annotations

import logging
import socket
import ssl
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import ldap3

from backend.arkon import collectors, connection_errors, netsource, network, onvif, restconf_acl, tls_versions
from backend.tests.test_snmp import credential as snmp_credential

SOURCE = "127.0.0.2"


class Listener:
    """TCP listener that records who connected and closes at once (TLS, SSH and LDAP clients then fail, which is all these tests need)."""

    def __init__(self):
        self.seen = []
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(16)
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                connection, peer = self.server.accept()
            except OSError:
                return
            self.seen.append(peer[0])
            connection.close()

    def close(self):
        self.server.close()


class ChannelTests(unittest.TestCase):
    def listener(self):
        value = Listener()
        self.addCleanup(value.close)
        return value

    def assertFrom(self, listener, expected=SOURCE):
        deadline = time.monotonic() + 2
        while not listener.seen and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(listener.seen, "the peer never connected")
        self.assertEqual(set(listener.seen), {expected})

    def test_the_connection_diagnostic_probe(self):
        server = self.listener()
        with netsource.bound(SOURCE):
            state = connection_errors.probe_tcp("127.0.0.1", server.port)
        self.assertEqual(state["openPorts"], [server.port])
        self.assertFrom(server)

    def test_the_tcp_and_tls_inspection(self):
        server = self.listener()
        with netsource.bound(SOURCE):
            network._tls_probe("127.0.0.1", server.port, 1.0, None, lambda: True)
        self.assertFrom(server)

    def test_the_legacy_tls_version_probe(self):
        server = self.listener()
        with netsource.bound(SOURCE):
            tls_versions._raw_probe("127.0.0.1", server.port, "TLSv1.0", 1.0, None)
        self.assertFrom(server)

    def test_onvif(self):
        server = self.listener()
        context = ssl.create_default_context()
        with netsource.bound(SOURCE), self.assertRaises(Exception):
            onvif._post("127.0.0.1", server.port, "127.0.0.1", "/onvif/device_service", "GetServices", b"<x/>", context, 1.0)
        self.assertFrom(server)

    def test_restconf(self):
        server = self.listener()
        context = ssl.create_default_context()
        with netsource.bound(SOURCE), self.assertRaises(Exception):
            restconf_acl._get("127.0.0.1", server.port, "127.0.0.1", restconf_acl._ACLS, "dGVzdA==", context, time.monotonic() + 2, lambda: True)
        self.assertFrom(server)

    def test_ssh(self):
        logging.disable(logging.CRITICAL)  # paramiko reports the closed socket on stderr
        self.addCleanup(logging.disable, logging.NOTSET)
        server = self.listener()
        with tempfile.TemporaryDirectory() as temp:
            known_hosts = Path(temp) / "known_hosts"
            known_hosts.touch()
            with netsource.bound(SOURCE):
                result = collectors.collect_ssh("127.0.0.1", {"username": "t", "password": "fixture-only-value", "port": server.port,
                                                              "knownHostsPath": str(known_hosts)}, timeout=2)
        self.assertFrom(server)
        self.assertNotEqual({item["id"]: item["outcome"] for item in result["checks"]}["LIN-CONNECT"], "observed", "a closed socket is not a connection")

    def test_ldaps(self):
        server = self.listener()
        with netsource.bound(SOURCE):
            collectors.collect_ad("127.0.0.1", {"username": "t", "password": "fixture-only-value", "port": server.port, "scope": "127.0.0.1/32"}, timeout=2)
        self.assertFrom(server)

    def test_ldaps_keeps_its_call_unchanged_without_a_choice(self):
        with patch.object(ldap3, "Connection", side_effect=RuntimeError("stop")) as connection, patch.object(ldap3, "Server"), patch.object(ldap3, "Tls"):
            collectors.collect_ad("127.0.0.1", {"username": "t", "password": "fixture-only-value", "scope": "127.0.0.1/32"}, timeout=2)
            self.assertNotIn("source_address", connection.call_args.kwargs)
            with netsource.bound(SOURCE):
                collectors.collect_ad("127.0.0.1", {"username": "t", "password": "fixture-only-value", "scope": "127.0.0.1/32"}, timeout=2)
            self.assertEqual(connection.call_args.kwargs["source_address"], SOURCE)

    def test_snmp(self):
        from backend.arkon.snmp import collect_snmp
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        self.addCleanup(server.close)
        sender = []

        def receive():
            try:
                _data, peer = server.recvfrom(4096)
                sender.append(peer[0])
            except OSError:
                pass
        thread = threading.Thread(target=receive, daemon=True)
        thread.start()
        with netsource.bound(SOURCE):
            collect_snmp("127.0.0.1", snmp_credential(server.getsockname()[1], scope="127.0.0.1/32"), timeout=2)
        thread.join(timeout=3)
        self.assertEqual(sender, [SOURCE])

    def test_nothing_is_bound_without_a_choice(self):
        server = self.listener()
        connection_errors.probe_tcp("127.0.0.1", server.port)
        self.assertFrom(server, "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
