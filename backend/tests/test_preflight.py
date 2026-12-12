"""LAN-01: adapter, route, name and authorization preflight, read from this computer only."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from arkon import preflight
from arkon.engine import AuditEngine
from arkon.preflight import build_preflight
from arkon.scope import parse_scope

NOW = datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc)
ETH = [{"name": "eth0", "address": "10.1.0.7", "netmask": "255.255.255.0", "isUp": True}]


def plan(scope, exclusions=()):
    return parse_scope(scope, list(exclusions), 4096)


def preflight_for(scope, interfaces=ETH, route="present", minutes=120, exclusions=()):
    return build_preflight(plan(scope, exclusions), {}, NOW + timedelta(minutes=minutes), interfaces, route, NOW)


class BuildTests(unittest.TestCase):
    def test_on_link_routed_and_own_addresses_are_counted_separately(self):
        result = preflight_for("10.1.0.1-10.1.0.9, 10.2.0.5")
        self.assertEqual(result["targets"], {"onLink": 8, "routed": 1, "ownAddress": 1, "loopback": 0})
        self.assertEqual(result["status"], "warnings")
        self.assertTrue(any("o‘ziga tegishli" in text for text in result["warnings"]))
        self.assertEqual((result["adapterCount"], result["adapters"][0]["network"], result["networkRequests"]), (1, "10.1.0.0/24", False))

    def test_ready_when_everything_is_on_link_and_routed(self):
        result = preflight_for("10.1.0.20-10.1.0.30")
        self.assertEqual((result["status"], result["warnings"]), ("ready", []))
        self.assertEqual(result["authorization"]["minutesRemaining"], 120)

    def test_missing_adapter_route_and_short_authorization_warn(self):
        self.assertTrue(any("adapteri topilmadi" in text for text in preflight_for("10.1.0.20", interfaces=[])["warnings"]))
        down = [{**ETH[0], "isUp": False}]
        self.assertEqual(preflight_for("10.1.0.20", interfaces=down)["adapterCount"], 0)
        self.assertTrue(any("standart marshrut yo‘q" in text for text in preflight_for("10.9.0.1", route="absent")["warnings"]))
        self.assertTrue(any("tasdiqlanmadi" in text for text in preflight_for("10.9.0.1", route="unknown")["warnings"]))
        self.assertTrue(any("5 daqiqa" in text for text in preflight_for("10.1.0.20", minutes=5)["warnings"]))
        self.assertEqual(preflight_for("10.1.0.20", route="absent")["status"], "ready")  # on-link needs no gateway

    def test_unusable_adapters_are_ignored(self):
        rows = [{"name": "lo", "address": "127.0.0.1", "netmask": "255.0.0.0"}, {"name": "x", "address": "169.254.1.2", "netmask": "255.255.0.0"},
                {"name": "bad", "address": "nonsense", "netmask": "255.0.0.0"}, {"name": "m", "address": "10.0.0.1"}, "text"]
        self.assertEqual(preflight_for("10.1.0.20", interfaces=rows)["adapterCount"], 0)

    def test_exclusions_and_loopback_are_reported(self):
        result = preflight_for("10.1.0.20-10.1.0.30", exclusions=["10.1.0.25"])
        self.assertEqual((result["scope"]["planned"], result["scope"]["excluded"], result["scope"]["exclusionRules"]), (10, 1, 1))
        self.assertEqual(preflight_for("127.0.0.1")["targets"]["loopback"], 1)


class RouteReaderTests(unittest.TestCase):
    def read(self, text):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "route"
            if text is not None:
                path.write_text(text)
            with patch.object(preflight, "_PROC_ROUTE", path):
                return preflight.read_default_route()

    def test_default_route_states(self):
        header = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
        self.assertEqual(self.read(header + "eth0 00000000 0100010A 0003 0 0 0 00000000 0 0 0\n"), "present")
        self.assertEqual(self.read(header + "eth0 0001010A 00000000 0001 0 0 0 00FFFFFF 0 0 0\n"), "absent")
        self.assertEqual(self.read(header + "eth0 00000000 0100010A 0002 0 0 0 00000000 0 0 0\n"), "absent")  # route is not up
        self.assertEqual(self.read(None), "unknown")


class GatewayReaderTests(unittest.TestCase):
    HEADER = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"

    def read(self, text):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "route"
            if text is not None:
                path.write_text(text)
            with patch.object(preflight, "_PROC_ROUTE", path):
                return preflight.read_default_gateway()

    def test_the_single_best_default_route_gives_its_next_hop(self):
        self.assertEqual(self.read(self.HEADER + "eth0 00000000 0100010A 0003 0 0 0 00000000 0 0 0\n"), "10.1.0.1")
        rows = ("eth0 00000000 0100010A 0003 0 0 100 00000000 0 0 0\n" "wlan0 00000000 0200010A 0003 0 0 600 00000000 0 0 0\n")
        self.assertEqual(self.read(self.HEADER + rows), "10.1.0.1")  # the lower metric wins

    def test_no_gateway_is_guessed_from_an_unclear_table(self):
        tie = "eth0 00000000 0100010A 0003 0 0 100 00000000 0 0 0\n" "eth1 00000000 0200010A 0003 0 0 100 00000000 0 0 0\n"
        self.assertIsNone(self.read(self.HEADER + tie))  # two equal best routes
        self.assertIsNone(self.read(self.HEADER + "eth0 00000000 0100010A 0002 0 0 0 00000000 0 0 0\n"))  # not up
        self.assertIsNone(self.read(self.HEADER + "eth0 00000000 00000000 0001 0 0 0 00000000 0 0 0\n"))  # on-link default: no next hop
        self.assertIsNone(self.read(self.HEADER + "eth0 0001010A 0100010A 0003 0 0 0 00FFFFFF 0 0 0\n"))  # not a default route
        self.assertIsNone(self.read(self.HEADER + "eth0 00000000 ZZZZ 0003 0 0 0 00000000 0 0 0\n"))
        self.assertIsNone(self.read(self.HEADER + "short row\n"))
        self.assertIsNone(self.read(None))


class GatewayRecordTests(unittest.TestCase):
    def record(self, gateway, route="present"):
        return build_preflight(plan("10.1.0.20"), {}, NOW + timedelta(minutes=120), ETH, route, NOW, default_gateway=gateway)

    def test_the_gateway_is_kept_only_when_the_route_exists_and_the_address_is_a_unicast_ipv4(self):
        self.assertEqual(self.record("10.1.0.1")["defaultGateway"], "10.1.0.1")
        for value, route in (("10.1.0.1", "absent"), ("10.1.0.1", "unknown"), (None, "present"), ("0.0.0.0", "present"), ("127.0.0.1", "present"),
                             ("224.0.0.1", "present"), ("255.255.255.255", "present"), ("fe80::1", "present"), ("nonsense", "present"), (7, "present")):
            self.assertIsNone(self.record(value, route)["defaultGateway"], (value, route))
        self.assertIsNone(build_preflight(plan("10.1.0.20"), {}, NOW + timedelta(minutes=120), ETH, "present", NOW)["defaultGateway"])


class EngineTests(unittest.TestCase):
    def run_audit(self, reader):
        engine = AuditEngine(preflight_reader=reader)
        engine.start({"scope": "127.0.0.1", "ports": [1], "timeoutMs": 200, "concurrency": 1,
                      "authorization": {"confirmed": True, "expiresAt": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()}})
        deadline = time.monotonic() + 5
        while engine.snapshot()["resultStatus"] != "complete" and time.monotonic() < deadline:
            time.sleep(0.02)
        return engine.snapshot()

    def test_snapshot_carries_the_preflight_and_warnings_become_events(self):
        run = self.run_audit(lambda: ([], "absent"))
        self.assertEqual(run["preflight"]["adapterCount"], 0)
        self.assertTrue(any(event["message"].startswith("Tayyorgarlik:") for event in run["events"]))

    def test_a_reader_that_also_reports_the_gateway_is_stored_and_a_two_value_reader_still_works(self):
        run = self.run_audit(lambda: (ETH, "present", "10.1.0.1"))
        self.assertEqual(run["preflight"]["defaultGateway"], "10.1.0.1")
        self.assertIsNone(self.run_audit(lambda: (ETH, "present"))["preflight"]["defaultGateway"])
        self.assertIsNone(self.run_audit(lambda: (ETH, "absent", "10.1.0.1"))["preflight"]["defaultGateway"])

    def test_unreadable_sources_never_stop_the_audit(self):
        def broken():
            raise RuntimeError("no table")
        run = self.run_audit(broken)
        self.assertEqual((run["resultStatus"], run["preflight"]["status"]), ("complete", "unknown"))


if __name__ == "__main__":
    unittest.main()
