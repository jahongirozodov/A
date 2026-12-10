"""SET-03: read-only interface list, a source interface that must exist, and a source address only for ARKON's own connections."""
from __future__ import annotations

import socket
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from backend.arkon import netsource
from backend.arkon.engine import AuditEngine
from backend.tests.settings_fixtures import SettingsApiCase

ROWS = [
    {"name": "Ethernet", "family": 4, "address": "192.168.10.5", "netmask": "255.255.255.0", "isUp": True},
    {"name": "Ethernet", "family": 6, "address": "fe80::1%Ethernet", "netmask": "ffff:ffff:ffff:ffff::", "isUp": True},
    {"name": "Wi-Fi", "family": 4, "address": "10.1.2.3", "netmask": "255.0.0.0", "isUp": False},
    {"name": "docker0", "family": 4, "address": "172.17.0.1", "netmask": "255.255.0.0", "isUp": True},
    {"name": "lo", "family": 4, "address": "127.0.0.1", "netmask": "255.0.0.0", "isUp": True},
]


def reader(rows=ROWS):
    return lambda: [dict(row) for row in rows]


def broken():
    raise OSError("no table")


class ListingTests(unittest.TestCase):
    def test_every_interface_is_listed_with_its_addresses_and_state(self):
        listing = netsource.list_interfaces(reader())
        self.assertTrue(listing["available"])
        by_name = {item["name"]: item for item in listing["interfaces"]}
        self.assertEqual(set(by_name), {"Ethernet", "Wi-Fi", "docker0", "lo"})
        self.assertEqual((by_name["Ethernet"]["state"], by_name["Wi-Fi"]["state"]), ("up", "down"))
        families = {a["family"]: a for a in by_name["Ethernet"]["addresses"]}
        self.assertEqual(families["IPv4"]["address"], "192.168.10.5")
        self.assertEqual(families["IPv4"]["prefix"], 24)
        self.assertTrue(families["IPv4"]["selectable"])
        self.assertEqual(families["IPv6"]["address"], "fe80::1")  # the zone suffix is not shown
        self.assertFalse(families["IPv6"]["selectable"])
        self.assertTrue(families["IPv6"]["linkLocal"])
        self.assertTrue(by_name["docker0"]["virtual"])
        self.assertFalse(by_name["Ethernet"]["virtual"])

    def test_real_adapters_come_before_virtual_ones(self):
        names = [item["name"] for item in netsource.list_interfaces(reader())["interfaces"]]
        self.assertLess(names.index("Ethernet"), names.index("docker0"))

    def test_an_unreadable_table_is_reported_not_shown_as_empty(self):
        listing = netsource.list_interfaces(broken)
        self.assertFalse(listing["available"])
        self.assertEqual(listing["interfaces"], [])
        self.assertIn("o‘qib bo‘lmadi", listing["message"])

    def test_malformed_rows_are_skipped_and_the_real_reader_runs(self):
        junk = [None, "x", {"name": "", "address": "1.2.3.4"}, {"name": "a", "address": "not-an-ip"}, {"name": "ok", "family": 4, "address": "10.9.9.9", "netmask": "255.255.255.0", "isUp": True}]
        self.assertEqual([item["name"] for item in netsource.list_interfaces(lambda: junk)["interfaces"]], ["ok"])
        real = netsource.list_interfaces()  # the operating system's own table; read only
        self.assertTrue(real["available"])
        self.assertTrue(all(set(item) >= {"name", "state", "addresses"} for item in real["interfaces"]))


class ChoiceTests(unittest.TestCase):
    def check(self, value, **kwargs):
        return netsource.check_choice(value, reader(), **kwargs)

    def test_no_choice_means_the_operating_system_route(self):
        for empty in (None, "", {}):
            self.assertIsNone(self.check(empty))

    def test_an_existing_up_interface_is_accepted_and_named(self):
        self.assertEqual(self.check({"address": "192.168.10.5"}), {"name": "Ethernet", "address": "192.168.10.5"})
        self.assertEqual(self.check({"name": "Ethernet", "address": "192.168.10.5"}), {"name": "Ethernet", "address": "192.168.10.5"})

    def test_a_missing_address_or_a_wrong_name_is_refused(self):
        for value in ({"address": "192.168.10.99"}, {"name": "Wi-Fi", "address": "192.168.10.5"}, {"name": "eth9", "address": "192.168.10.5"}):
            with self.assertRaises(ValueError, msg=value) as raised:
                self.check(value)
            self.assertIn("topilmadi", str(raised.exception))

    def test_a_down_interface_is_refused(self):
        with self.assertRaises(ValueError) as raised:
            self.check({"name": "Wi-Fi", "address": "10.1.2.3"})
        self.assertIn("o‘chiq", str(raised.exception))

    def test_other_shapes_are_refused(self):
        for value in ([], "eth0", {"address": ""}, {"address": "fe80::1"}, {"address": "0.0.0.0"}, {"address": "224.0.0.1"}, {"address": "abc"},
                      {"address": "192.168.10.5", "gateway": "1.1.1.1"}, {"address": "192.168.10.5", "name": 5}, {"address": "192.168.10.5", "name": "x" * 65}, {"address": 5}):
            with self.assertRaises(ValueError, msg=repr(value)):
                self.check(value)

    def test_an_unreadable_table_never_saves_an_unverified_choice(self):
        with self.assertRaises(ValueError) as raised:
            netsource.check_choice({"address": "192.168.10.5"}, broken)
        self.assertIn("Tanlov saqlanmadi", str(raised.exception))

    def test_at_audit_start_a_vanished_interface_stops_the_audit_with_its_own_message(self):
        with self.assertRaises(ValueError) as gone:
            self.check({"name": "Ethernet", "address": "192.168.10.77"}, at_start=True)
        self.assertIn("Audit boshlanmadi", str(gone.exception))
        with self.assertRaises(ValueError) as down:
            self.check({"name": "Wi-Fi", "address": "10.1.2.3"}, at_start=True)
        self.assertIn("Audit boshlanmadi", str(down.exception))
        with self.assertRaises(ValueError) as unreadable:
            netsource.check_choice({"address": "192.168.10.5"}, broken, at_start=True)
        self.assertIn("Audit boshlanmadi", str(unreadable.exception))

    def test_description_states_what_was_and_was_not_bound(self):
        block = netsource.description({"name": "Ethernet", "address": "192.168.10.5"})
        self.assertEqual((block["interface"], block["sourceAddress"]), ("Ethernet", "192.168.10.5"))
        self.assertTrue(any("WinRM" in item for item in block["notBound"]))
        self.assertTrue(any("IPv6" in item for item in block["notBound"]))
        self.assertTrue(any("Nuclei" in item for item in block["notBound"]))  # an external program opens its own sockets: the source address cannot be bound for it
        self.assertFalse(any("Nuclei" in item for item in block["boundChannels"]))
        self.assertIn("SSH", block["boundChannels"])


class BindingTests(unittest.TestCase):
    def test_nothing_is_bound_by_default(self):
        self.assertIsNone(netsource.current())
        self.assertIsNone(netsource.source_for("192.0.2.1"))

    def test_the_address_applies_to_ipv4_targets_only_and_only_inside_the_block(self):
        with netsource.bound("127.0.0.2"):
            self.assertEqual(netsource.source_for("192.0.2.1"), ("127.0.0.2", 0))
            self.assertIsNone(netsource.source_for("2001:db8::1"))
            self.assertIsNone(netsource.source_for("not an ip"))
        self.assertIsNone(netsource.current())

    def test_overlapping_blocks_keep_the_binding_until_the_last_one_ends(self):
        with netsource.bound("127.0.0.2"):
            with netsource.bound("127.0.0.2"):
                pass
            self.assertEqual(netsource.current(), "127.0.0.2")
            with self.assertRaises(RuntimeError):
                with netsource.bound("127.0.0.3"):
                    pass
            self.assertEqual(netsource.current(), "127.0.0.2")
        self.assertIsNone(netsource.current())

    def test_a_falsy_address_changes_nothing(self):
        with netsource.bound("127.0.0.2"):
            with netsource.bound(None):
                self.assertEqual(netsource.current(), "127.0.0.2")
        self.assertIsNone(netsource.current())

    def test_a_connection_really_leaves_from_the_chosen_address(self):
        seen = []
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(4)
        port = server.getsockname()[1]

        def accept():
            for _ in range(2):
                connection, peer = server.accept()
                seen.append(peer[0])
                connection.close()
        thread = threading.Thread(target=accept, daemon=True)
        thread.start()
        try:
            with netsource.bound("127.0.0.2"):
                netsource.create_connection(("127.0.0.1", port), timeout=2).close()
            netsource.create_connection(("127.0.0.1", port), timeout=2).close()  # outside the block: the operating system picks
        finally:
            thread.join(timeout=3)
            server.close()
        self.assertEqual(seen, ["127.0.0.2", "127.0.0.1"])


class AuditTests(unittest.TestCase):
    def run_audit(self, network, port):
        engine = AuditEngine()
        self.addCleanup(engine.shutdown)
        expiry = (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat()
        engine.start({"scope": "127.0.0.1", "ports": [port], "timeoutMs": 300, "concurrency": 1, "authorization": {"confirmed": True, "expiresAt": expiry}}, network=network)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            snapshot = engine.snapshot()
            if snapshot["resultStatus"] in ("complete", "stopped") and not engine.is_busy():
                return snapshot
            time.sleep(0.02)
        raise AssertionError("audit did not finish")

    def listener(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(16)
        seen = []

        def accept():
            while True:
                try:
                    connection, peer = server.accept()
                except OSError:
                    return
                seen.append(peer[0])
                connection.close()
        threading.Thread(target=accept, daemon=True).start()
        self.addCleanup(server.close)
        return server.getsockname()[1], seen

    def test_the_audit_connects_from_the_chosen_address_and_records_it(self):
        port, seen = self.listener()
        snapshot = self.run_audit(netsource.description({"name": "lo", "address": "127.0.0.2"}), port)
        self.assertTrue(seen)
        self.assertEqual(set(seen), {"127.0.0.2"})
        self.assertEqual(snapshot["network"]["sourceAddress"], "127.0.0.2")
        self.assertEqual(snapshot["network"]["interface"], "lo")
        self.assertIsNone(netsource.current(), "the binding ends with the audit")

    def test_without_a_choice_the_audit_is_unchanged_and_has_no_network_block(self):
        port, seen = self.listener()
        snapshot = self.run_audit(None, port)
        self.assertTrue(seen)
        self.assertEqual(set(seen), {"127.0.0.1"})
        self.assertNotIn("network", snapshot)


class ApiTests(SettingsApiCase):
    def fake(self, rows=ROWS):
        return patch("arkon.netsource.read_interface_rows", lambda: [dict(row) for row in rows])

    def test_the_interface_list_is_read_only_and_needs_a_session(self):
        with self.fake():
            listing = self.get("/api/network/interfaces")
        self.assertEqual(listing.status_code, 200, listing.text)
        value = listing.json()
        self.assertEqual({item["name"] for item in value["interfaces"]}, {"Ethernet", "Wi-Fi", "docker0", "lo"})
        self.assertIsNone(value["selected"])
        self.assertTrue(any("WinRM" in item for item in value["notBound"]))
        self.post("/api/logout", {})
        self.assertIn(self.get("/api/network/interfaces").status_code, (401, 403))

    def test_the_choice_is_saved_only_when_the_interface_exists(self):
        with self.fake():
            bad = self.put("/api/settings", {"networkInterface": {"name": "Ethernet", "address": "192.168.10.99"}})
            self.assertEqual(bad.status_code, 400)
            self.assertIn("topilmadi", bad.json()["detail"])
            self.assertIsNone(self.get("/api/settings").json()["networkInterface"])
            good = self.put("/api/settings", {"networkInterface": {"address": "192.168.10.5"}})
            self.assertEqual(good.status_code, 200, good.text)
            self.assertEqual(good.json()["networkInterface"], {"name": "Ethernet", "address": "192.168.10.5"})
            listing = self.get("/api/network/interfaces").json()
            self.assertEqual(listing["selected"]["address"], "192.168.10.5")
            self.assertTrue(listing["selectedState"]["ok"])
        with self.fake(ROWS[2:]):
            gone = self.get("/api/network/interfaces").json()
        self.assertFalse(gone["selectedState"]["ok"])
        self.assertIn("Audit boshlanmadi", gone["selectedState"]["message"])

    def test_the_choice_can_be_cleared(self):
        with self.fake():
            self.put("/api/settings", {"networkInterface": {"address": "192.168.10.5"}})
            cleared = self.put("/api/settings", {"networkInterface": None})
        self.assertEqual(cleared.status_code, 200)
        self.assertIsNone(cleared.json()["networkInterface"])

    def test_no_audit_starts_when_the_chosen_interface_is_gone(self):
        with self.fake():
            self.put("/api/settings", {"networkInterface": {"address": "192.168.10.5"}})
        expiry = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        request = {"scope": "127.0.0.1", "ports": [65533], "authorization": {"confirmed": True, "expiresAt": expiry}}
        with self.fake(ROWS[2:]):
            refused = self.post("/api/audits", request)
        self.assertEqual(refused.status_code, 400, refused.text)
        self.assertIn("Audit boshlanmadi", refused.json()["detail"])
        self.assertEqual(self.get("/api/audits").json()["items"], [])

    def test_only_an_administrator_changes_it(self):
        self.login_as("auditor1", "auditor")
        with self.fake():
            self.assertEqual(self.put("/api/settings", {"networkInterface": {"address": "192.168.10.5"}}).status_code, 403)
            self.assertEqual(self.get("/api/network/interfaces").status_code, 200)


if __name__ == "__main__":
    unittest.main()
