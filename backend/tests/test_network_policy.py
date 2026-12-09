"""NET-01, NET-07 and NET-09: organization network policy applied to measured facts, and MAC correlation (LAN-03)."""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import errno
import socket
import time
import unittest
from unittest.mock import patch

from backend.arkon import network
from backend.arkon.analysis import enrich, validate_policy
from backend.arkon.engine import AuditEngine
from backend.arkon.network_policy import add_policy_facts, validate_approved_inventory, validate_segmentation, validate_service_allowlist
from backend.arkon.neighbor_correlation import neighbor_macs, read_neighbor_rows

MAC = "aa:bb:cc:00:11:22"


@contextmanager
def listeners(count):
    sockets = []
    try:
        for _ in range(count):
            server = socket.socket()
            server.bind(("127.0.0.1", 0))
            server.listen(8)
            sockets.append(server)
        yield [server.getsockname()[1] for server in sockets]
    finally:
        for server in sockets:
            server.close()


def closed_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def audited(ports, mac=None, category=None, gate=None):
    device = network.inspect_host("127.0.0.1", ports, 0.5, gate=gate)
    device["mac"] = mac
    if category:
        device["category"] = category
    add_policy_facts(device)
    return device


@contextmanager
def silent_ports(timeouts=(), failures=()):
    """Probe real localhost listeners, but make the given ports time out or fail with a connection error."""
    real = socket.create_connection

    def create_connection(address, *args, **kwargs):
        if address[1] in timeouts:
            raise socket.timeout("timed out")
        if address[1] in failures:
            raise OSError(errno.EHOSTUNREACH, "No route to host")
        return real(address, *args, **kwargs)
    with patch("backend.arkon.network.socket.create_connection", create_connection):
        yield


def snapshot(device, local=None, source="network", demo=False):
    return {"auditId": "AUD-T", "source": source, "demo": demo, "scope": "127.0.0.1", "complete": True,
            "devices": [device], "findings": list(device["findings"]), "coverage": {"planned": 1},
            "localHost": {"interfaces": local or []}}


def judged(device, local=None, **policy):
    result = enrich(snapshot(deepcopy(device), local), {"policy": validate_policy({"version": 4, **policy})})
    return result, result["devices"][0]


def control(device, identifier):
    found = [item for item in device["checks"] if item["id"] == identifier]
    assert len(found) == 1, identifier
    return found[0]


def findings(device, identifier):
    return [item for item in device["findings"] if item["checkId"] == identifier]


class ValidationTests(unittest.TestCase):
    def test_defaults_are_empty_and_policies_normalize(self):
        policy = validate_policy({})
        self.assertEqual((policy["approvedInventory"], policy["serviceAllowlist"], policy["segmentation"]),
                         ([], {}, {"zones": [], "forbidden": []}))
        approved = validate_policy({"approvedInventory": [{"ip": "10.0.0.5", "mac": "AA-BB-CC-00-11-22", "name": " Switch "}]})
        self.assertEqual(approved["approvedInventory"], [{"ip": "10.0.0.5", "mac": MAC, "name": "Switch"}])

    def test_invalid_inventory_is_rejected(self):
        for value in ("x", [1], [{}], [{"ip": "10.0.0"}], [{"ip": "224.0.0.1"}], [{"mac": "01:00:5e:00:00:01"}],
                      [{"ip": "10.0.0.1", "extra": 1}], [{"ip": "10.0.0.1"}, {"ip": "10.0.0.1"}],
                      [{"mac": MAC}, {"mac": MAC.upper()}], [{"ip": "10.0.0.1", "name": "  "}], [{"ip": "10.0.0.1", "name": "x" * 121}],
                      [{"ip": "10.0.0.0/24"}], [{"ip": "fe80::1%eth0"}], [{"ip": "10.0.0.1"}] * 5001):
            with self.subTest(value=str(value)[:60]), self.assertRaises(ValueError):
                validate_approved_inventory(value)

    def test_several_entries_with_only_an_address_or_only_a_mac_are_accepted(self):
        macs = ["aa:bb:cc:00:11:22", "aa:bb:cc:00:11:23", "aa:bb:cc:00:11:24"]
        for value in ([{"ip": "10.0.0.1"}, {"ip": "10.0.0.2"}, {"ip": "10.0.0.3"}],
                      [{"mac": macs[0]}, {"mac": macs[1]}, {"mac": macs[2]}],
                      [{"ip": "10.0.0.1"}, {"mac": macs[0]}, {"mac": macs[1]}, {"ip": "10.0.0.2"}],
                      [{"ip": "10.0.0.1", "mac": macs[0]}, {"ip": "10.0.0.2"}, {"mac": macs[1]}, {"ip": "10.0.0.3"}]):
            with self.subTest(value=str(value)[:60]):
                self.assertEqual(validate_approved_inventory(value), value)
                self.assertEqual(validate_policy({"approvedInventory": value})["approvedInventory"], value)

    def test_true_duplicates_are_still_rejected_among_mixed_entries(self):
        for value in ([{"ip": "10.0.0.1"}, {"mac": MAC}, {"ip": "10.0.0.1"}],
                      [{"ip": "10.0.0.1"}, {"mac": MAC}, {"mac": MAC.upper()}],
                      [{"ip": "10.0.0.1", "mac": MAC}, {"ip": "10.0.0.2", "mac": MAC}],
                      [{"ip": "10.0.0.1", "mac": MAC}, {"ip": "10.0.0.1", "mac": "aa:bb:cc:00:11:99"}],
                      [{"ip": "10.0.0.1"}, {"ip": "10.0.0.2"}, {"ip": "10.0.0.2"}]):
            with self.subTest(value=str(value)[:60]), self.assertRaises(ValueError):
                validate_approved_inventory(value)

    def test_invalid_allowlist_and_segmentation_are_rejected(self):
        for value in ([], {"other": 1}, {"default": []}, {"default": [0]}, {"default": [80, 80]}, {"default": [True]},
                      {"byCategory": {"toaster": [80]}}, {"byCategory": []}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_service_allowlist(value)
        zones = [{"name": "ofis", "cidrs": ["10.1.0.0/24"]}, {"name": "server", "cidrs": ["10.2.0.0/24"]}]
        self.assertEqual(validate_segmentation({"zones": zones, "forbidden": [{"from": "ofis", "to": "server", "ports": [3389]}]})["forbidden"][0]["ports"], [3389])
        for value in ({"zones": [{"name": "a", "cidrs": ["10.1.0.5/24"]}]},
                      {"zones": [zones[0], {"name": "x", "cidrs": ["10.1.0.0/16"]}]},
                      {"zones": [zones[0], {"name": "ofis", "cidrs": ["10.9.0.0/24"]}]},
                      {"zones": zones, "forbidden": [{"from": "ofis", "to": "yo‘q", "ports": [22]}]},
                      {"zones": zones, "forbidden": [{"from": "ofis", "to": "server", "ports": []}]},
                      {"zones": zones, "forbidden": [{"from": "ofis", "to": "server"}]}, {"zones": [{"name": "a"}]}, {"x": 1}):
            with self.subTest(value=str(value)[:60]), self.assertRaises(ValueError):
                validate_segmentation(value)


class FactsTests(unittest.TestCase):
    def test_without_policy_controls_stay_not_checked_and_nothing_is_invented(self):
        with listeners(1) as (port,):
            device = audited([port])
        _result, view = judged(device)
        for identifier in ("NET-01", "NET-07", "NET-09"):
            item = control(view, identifier)
            self.assertEqual(item["outcome"], "not_checked", identifier)
            self.assertNotIn("policyCriterion", item)
        self.assertEqual(view["findings"], [])
        self.assertEqual(control(view, "NET-07")["evidence"]["details"]["openPorts"], [port])

    def test_unreachable_device_gets_no_policy_facts(self):
        device = audited([closed_port()])
        # A refused connection proves a host is there, so the facts exist; a silent host has none.
        silent = {"ip": "127.0.0.1", "responsive": False, "checks": [], "services": [], "findings": []}
        add_policy_facts(silent)
        self.assertEqual(silent["checks"], [])
        self.assertEqual(control(device, "NET-07")["evidence"]["details"]["openPorts"], [])

    def test_imported_and_demo_snapshots_are_never_judged(self):
        with listeners(1) as (port,):
            device = audited([port])
        for source, demo in (("import", False), ("network", True)):
            result = enrich(snapshot(deepcopy(device), source=source, demo=demo),
                            {"policy": validate_policy({"approvedInventory": [{"ip": "10.9.9.9"}]})})
            self.assertEqual(control(result["devices"][0], "NET-01")["outcome"], "not_checked")

    def test_stored_policy_of_wrong_shape_is_skipped(self):
        with listeners(1) as (port,):
            device = audited([port])
        broken = {"version": 1, "approvedInventory": "10.0.0.1", "serviceAllowlist": [], "segmentation": {"zones": "x"}}
        result = enrich(snapshot(deepcopy(device)), {"policy": broken})
        for identifier in ("NET-01", "NET-07", "NET-09"):
            self.assertEqual(control(result["devices"][0], identifier)["outcome"], "not_checked")


class ApprovedInventoryTests(unittest.TestCase):
    def setUp(self):
        with listeners(1) as (port,):
            self.port = port
            self.device = audited([port])
            self.with_mac = audited([port], mac=MAC)

    def test_unknown_device_is_a_finding_that_does_not_call_it_malicious(self):
        result, view = judged(self.device, approvedInventory=[{"ip": "10.9.9.9"}])
        item = control(view, "NET-01")
        self.assertEqual((item["outcome"], item["policyCriterion"]["policyVersion"]), ("finding", 4))
        self.assertIn("zararli ekanini bildirmaydi", item["reason"])
        found = findings(view, "NET-01")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["deviceId"], view["id"])
        self.assertIn(found[0], result["findings"])
        self.assertIn("contextRisk", found[0])

    def test_listed_device_passes_by_ip_or_by_ip_and_mac(self):
        self.assertEqual(control(judged(self.device, approvedInventory=[{"ip": "127.0.0.1"}])[1], "NET-01")["outcome"], "pass")
        entry = [{"ip": "127.0.0.1", "mac": MAC}]
        self.assertEqual(control(judged(self.with_mac, approvedInventory=entry)[1], "NET-01")["outcome"], "pass")

    def test_mac_that_differs_is_a_finding_and_unknown_mac_is_not_a_pass(self):
        other = [{"ip": "127.0.0.1", "mac": "aa:bb:cc:00:11:99"}]
        view = judged(self.with_mac, approvedInventory=other)[1]
        self.assertEqual(control(view, "NET-01")["outcome"], "finding")
        self.assertEqual(len(findings(view, "NET-01")), 1)
        view = judged(self.device, approvedInventory=other)[1]
        self.assertEqual(control(view, "NET-01")["outcome"], "not_checked")
        self.assertEqual(view["findings"], [])

    def test_mac_only_entries(self):
        entry = [{"mac": MAC}]
        self.assertEqual(control(judged(self.with_mac, approvedInventory=entry)[1], "NET-01")["outcome"], "pass")
        # Without an observed MAC the device can be neither matched nor called unknown.
        view = judged(self.device, approvedInventory=entry)[1]
        self.assertEqual((control(view, "NET-01")["outcome"], view["findings"]), ("not_checked", []))
        moved = judged(self.with_mac, approvedInventory=[{"ip": "10.9.9.9", "mac": MAC}])[1]
        self.assertEqual((control(moved, "NET-01")["outcome"], moved["findings"]), ("observed", []))

    def test_forged_evidence_is_not_trusted(self):
        forged = deepcopy(self.device)
        control(forged, "NET-01")["evidence"]["details"]["ip"] = "10.9.9.9"
        self.assertEqual(control(judged(forged, approvedInventory=[{"ip": "127.0.0.1"}])[1], "NET-01")["outcome"], "not_checked")


class ServiceAllowlistTests(unittest.TestCase):
    def test_unlisted_open_port_is_a_finding_for_that_port_only(self):
        with listeners(2) as (kept, extra):
            device = audited([kept, extra, closed_port()])
        view = judged(device, serviceAllowlist={"default": [kept]})[1]
        self.assertEqual(control(view, "NET-07")["outcome"], "finding")
        self.assertEqual([item["port"] for item in findings(view, "NET-07")], [extra])
        self.assertNotIn(kept, [item["port"] for item in findings(view, "NET-07")])

    def test_clean_complete_sweep_passes_but_states_what_was_tested(self):
        with listeners(1) as (port,):
            device = audited([port, closed_port()])
        item = control(judged(device, serviceAllowlist={"default": [port]})[1], "NET-07")
        self.assertEqual(item["outcome"], "pass")
        self.assertIn("Boshqa portlar tekshirilmagan", item["reason"])

    def test_category_list_wins_and_missing_list_is_not_checked(self):
        with listeners(1) as (port,):
            device = audited([port], category="printer")
        self.assertEqual(control(judged(device, serviceAllowlist={"byCategory": {"printer": [port]}, "default": [1]})[1], "NET-07")["outcome"], "pass")
        self.assertEqual(control(judged(device, serviceAllowlist={"byCategory": {"server": [port]}})[1], "NET-07")["outcome"], "not_checked")
        self.assertEqual(control(judged(device, serviceAllowlist={"byCategory": {"printer": [1]}})[1], "NET-07")["outcome"], "finding")

    def test_a_port_that_timed_out_is_unknown_and_never_listed_as_tested(self):
        silent = closed_port()
        with listeners(1) as (port,), silent_ports(timeouts=[silent]):
            device = audited([silent, port])
        details = control(device, "NET-07")["evidence"]["details"]
        self.assertEqual((details["timedOutPorts"], details["answeredPorts"], details["complete"]), ([silent], [port], False))
        item = control(judged(device, serviceAllowlist={"default": [port]})[1], "NET-07")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn(str(silent), item["reason"])
        self.assertIn("yopiq ekani tasdiqlanmadi", item["reason"])

    def test_a_port_with_a_connection_error_is_unknown_and_never_a_pass(self):
        broken = closed_port()
        with listeners(1) as (port,), silent_ports(failures=[broken]):
            device = audited([broken, port])
        details = control(device, "NET-07")["evidence"]["details"]
        self.assertEqual((details["errorPorts"], details["answeredPorts"], details["complete"]), ([broken], [port], False))
        item = control(judged(device, serviceAllowlist={"default": [port]})[1], "NET-07")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn(str(broken), item["reason"])

    def test_every_silent_port_makes_the_sweep_unknown_even_with_a_refused_port_present(self):
        silent, refused = closed_port(), closed_port()
        with silent_ports(timeouts=[silent]):
            device = audited([refused, silent])
        self.assertTrue(device["responsive"])
        self.assertEqual(control(judged(device, serviceAllowlist={"default": [1]})[1], "NET-07")["outcome"], "not_checked")

    def test_open_unlisted_port_is_still_a_finding_when_another_port_timed_out(self):
        silent = closed_port()
        with listeners(2) as (kept, extra), silent_ports(timeouts=[silent]):
            device = audited([kept, extra, silent])
        view = judged(device, serviceAllowlist={"default": [kept]})[1]
        self.assertEqual(control(view, "NET-07")["outcome"], "finding")
        self.assertEqual([item["port"] for item in findings(view, "NET-07")], [extra])

    def test_stopped_sweep_is_never_a_pass(self):
        with listeners(2) as (first, second):
            calls = iter([True, False, False, False, False, False, False, False])
            device = audited([first, second], gate=lambda: next(calls, False))
        self.assertFalse(device["completedNetworkChecks"])
        self.assertEqual(control(judged(device, serviceAllowlist={"default": [first, second]})[1], "NET-07")["outcome"], "not_checked")
        # An open port outside the list is still reported from a partial sweep.
        self.assertEqual(control(judged(device, serviceAllowlist={"default": [1]})[1], "NET-07")["outcome"], "finding")


class SegmentationTests(unittest.TestCase):
    ZONES = [{"name": "ofis", "cidrs": ["10.1.0.0/24"]}, {"name": "lokal", "cidrs": ["127.0.0.0/8"]}]
    LOCAL = [{"name": "eth0", "addresses": [{"address": "10.1.0.7", "netmask": "255.255.255.0"}]}]

    def policy(self, ports, source="ofis"):
        return {"segmentation": {"zones": self.ZONES, "forbidden": [{"from": source, "to": "lokal", "ports": ports}]}}

    def test_open_forbidden_port_from_the_audit_zone_is_a_finding(self):
        with listeners(1) as (port,):
            device = audited([port])
        view = judged(device, self.LOCAL, **self.policy([port]))[1]
        self.assertEqual(control(view, "NET-09")["outcome"], "finding")
        found = findings(view, "NET-09")
        self.assertEqual((len(found), found[0]["port"], found[0]["severity"]), (1, port, "Yuqori"))
        self.assertIn("boshqa yo‘llar tekshirilmagan", found[0]["remediation"][0])

    def test_nothing_observed_is_observed_never_pass(self):
        with listeners(1) as (port,):
            device = audited([port, closed_port()])
        shut = closed_port()
        device = audited([shut])
        item = control(judged(device, self.LOCAL, **self.policy([shut]))[1], "NET-09")
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("muvofiq deb belgilanmaydi", item["reason"])

    def test_unprobed_forbidden_port_or_unknown_vantage_is_not_checked(self):
        with listeners(1) as (port,):
            device = audited([port])
        self.assertEqual(control(judged(device, self.LOCAL, **self.policy([port + 1]))[1], "NET-09")["outcome"], "not_checked")
        self.assertEqual(control(judged(device, [], **self.policy([port]))[1], "NET-09")["outcome"], "not_checked")
        outside = [{"name": "eth0", "addresses": [{"address": "192.168.5.5", "netmask": "255.255.255.0"}]}]
        self.assertEqual(control(judged(device, outside, **self.policy([port]))[1], "NET-09")["outcome"], "not_checked")
        loopback_only = [{"name": "lo", "addresses": [{"address": "127.0.0.1", "netmask": "255.0.0.0"}]}]
        self.assertEqual(control(judged(device, loopback_only, **self.policy([port]))[1], "NET-09")["outcome"], "not_checked")

    def test_forbidden_port_that_timed_out_or_failed_is_unknown_not_observed(self):
        silent, shut = closed_port(), closed_port()
        for kind in ("timeouts", "failures"):
            with self.subTest(kind=kind), listeners(1) as (port,), silent_ports(**{kind: [silent]}):
                device = audited([port, silent, shut])
                item = control(judged(device, self.LOCAL, **self.policy([silent]))[1], "NET-09")
                self.assertEqual(item["outcome"], "not_checked")
                self.assertIn(str(silent), item["reason"])
                self.assertIn("yopiq deb hisoblanmaydi", item["reason"])
                # A forbidden port that was refused does not make the silent one known.
                both = control(judged(device, self.LOCAL, **self.policy([silent, shut]))[1], "NET-09")
                self.assertEqual(both["outcome"], "not_checked")

    def test_open_forbidden_port_is_still_a_finding_when_another_port_timed_out(self):
        silent = closed_port()
        with listeners(1) as (port,), silent_ports(timeouts=[silent]):
            device = audited([port, silent])
        view = judged(device, self.LOCAL, **self.policy([port, silent]))[1]
        self.assertEqual(control(view, "NET-09")["outcome"], "finding")
        self.assertEqual([item["port"] for item in findings(view, "NET-09")], [port])

    def test_a_timeout_on_a_port_the_policy_does_not_forbid_does_not_hide_a_refused_forbidden_port(self):
        silent, shut = closed_port(), closed_port()
        with silent_ports(timeouts=[silent]):
            device = audited([shut, silent])
        item = control(judged(device, self.LOCAL, **self.policy([shut]))[1], "NET-09")
        self.assertEqual(item["outcome"], "observed")

    def test_pair_without_a_rule_is_not_applicable_and_other_direction_is_not_judged(self):
        with listeners(1) as (port,):
            device = audited([port])
        item = control(judged(device, self.LOCAL, **self.policy([port], source="lokal"))[1], "NET-09")
        self.assertEqual(item["outcome"], "not_applicable")

    def test_device_outside_every_zone_is_not_checked(self):
        with listeners(1) as (port,):
            device = audited([port])
        zones = {"segmentation": {"zones": [self.ZONES[0]], "forbidden": []}}
        self.assertEqual(control(judged(device, self.LOCAL, **zones)[1], "NET-09")["outcome"], "not_checked")


class NeighborCorrelationTests(unittest.TestCase):
    ROWS = [{"IPAddress": "10.1.0.9", "LinkLayerAddress": MAC, "State": "Reachable"},
            {"IPAddress": "10.1.0.10", "LinkLayerAddress": "aa:bb:cc:00:11:33", "State": "Stale"},
            {"IPAddress": "10.1.0.10", "LinkLayerAddress": "aa:bb:cc:00:11:44", "State": "Stale"},
            {"IPAddress": "10.1.0.11", "LinkLayerAddress": "00:00:00:00:00:00", "State": "Stale"},
            {"IPAddress": "10.1.0.12", "LinkLayerAddress": "ff:ff:ff:ff:ff:ff", "State": "Stale"},
            {"IPAddress": "10.9.9.9", "LinkLayerAddress": MAC, "State": "Stale"}, {"IPAddress": "nonsense"}]

    def test_only_unambiguous_requested_addresses_get_a_mac(self):
        found = neighbor_macs(["10.1.0.9", "10.1.0.10", "10.1.0.11", "10.1.0.12", "10.1.0.13"], lambda: self.ROWS)
        self.assertEqual(found, {"10.1.0.9": MAC})

    def test_unreadable_table_is_empty(self):
        def unreadable():
            raise OSError("no table")
        self.assertEqual(neighbor_macs(["10.1.0.9"], unreadable), {})
        self.assertEqual(neighbor_macs(["10.1.0.9"], lambda: "bad"), {})

    def test_linux_reader_parses_only_completed_rows(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        text = ("IP address       HW type     Flags       HW address            Mask     Device\n"
                f"10.1.0.9         0x1         0x2         {MAC}     *        eth0\n"
                "10.1.0.8         0x1         0x0         00:00:00:00:00:00     *        eth0\n")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "arp"
            path.write_text(text)
            with patch("backend.arkon.neighbor_correlation._PROC_ARP", path), patch("backend.arkon.neighbor_correlation.sys.platform", "linux"):
                rows = read_neighbor_rows()
        self.assertEqual([row["IPAddress"] for row in rows], ["10.1.0.9"])

    @staticmethod
    def run_engine(engine, port):
        engine.start({"scope": "127.0.0.1", "ports": [port], "timeoutMs": 200, "concurrency": 1,
                      "authorization": {"confirmed": True, "expiresAt": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat()}})
        deadline = time.monotonic() + 5
        while engine.snapshot()["resultStatus"] != "complete" and time.monotonic() < deadline:
            time.sleep(0.02)
        return engine.snapshot()

    def test_engine_attaches_the_mac_only_to_audited_responsive_addresses(self):
        with listeners(1) as (port,):
            # The real table never lists loopback, so the lookup itself is replaced here.
            engine = AuditEngine(neighbor_reader=lambda: [])
            with patch("backend.arkon.engine.neighbor_macs", return_value={"127.0.0.1": MAC}):
                device = self.run_engine(engine, port)["devices"][0]
        self.assertEqual((device["mac"], device["macSource"]), (MAC, "os_neighbor_table"))
        self.assertEqual(control(device, "LAN-MAC")["evidence"]["details"]["networkRequests"], False)
        self.assertEqual(control(device, "NET-01")["evidence"]["details"]["mac"], MAC)

    def test_a_silent_address_gets_no_mac_even_if_the_table_lists_it(self):
        reads = []

        def table(addresses, reader):
            reads.append(sorted(addresses))
            return {"127.0.0.1": MAC}
        with silent_ports(timeouts=range(1, 65536)), patch("backend.arkon.engine.neighbor_macs", table):
            device = self.run_engine(AuditEngine(neighbor_reader=lambda: []), closed_port())["devices"][0]
        self.assertFalse(device["responsive"])
        self.assertIsNone(device["mac"])
        self.assertEqual(reads, [])

    def test_the_neighbour_table_is_read_only_after_the_host_was_probed(self):
        order = []
        real = socket.create_connection

        def probed(address, *args, **kwargs):
            connection = real(address, *args, **kwargs)
            order.append("probe")
            return connection

        def table(addresses, reader):
            order.append("read")
            reader()
            return {"127.0.0.1": MAC} if "probe" in order else {}

        def reader():
            order.append("reader")
            return []
        with listeners(1) as (port,), patch("backend.arkon.network.socket.create_connection", probed), \
                patch("backend.arkon.engine.neighbor_macs", table):
            device = self.run_engine(AuditEngine(neighbor_reader=reader), port)["devices"][0]
        self.assertEqual(order[0], "probe")
        self.assertIn("read", order)
        self.assertLess(order.index("probe"), order.index("read"))
        self.assertLess(order.index("read"), order.index("reader"))
        self.assertEqual(device["mac"], MAC)

    def test_a_device_keeps_the_same_identity_whether_or_not_the_cache_was_warm(self):
        """Resolving the address is a side effect of the probe, so a cold cache before the audit must not change the identity."""
        from backend.arkon.storage import Store
        state = {"warm": False}
        real = socket.create_connection

        def probed(address, *args, **kwargs):
            connection = real(address, *args, **kwargs)
            state["warm"] = True
            return connection

        def table(addresses, reader):
            return {"127.0.0.1": MAC} if state["warm"] else {}
        import tempfile
        with tempfile.TemporaryDirectory() as directory, listeners(1) as (port,):
            store = Store(directory)
            self.addCleanup(store.close)
            for _ in range(2):
                state["warm"] = False  # Cold cache before every audit.
                with patch("backend.arkon.network.socket.create_connection", probed), patch("backend.arkon.engine.neighbor_macs", table):
                    result = self.run_engine(AuditEngine(neighbor_reader=lambda: []), port)
                self.assertEqual(result["devices"][0]["mac"], MAC)
                store.save_run(result)
            assets = store.get_inventory()
        self.assertEqual(len(assets), 1)
        self.assertEqual((assets[0]["identityBasis"], assets[0]["observationCount"], assets[0]["mac"]), ("ip_mac", 2, MAC))

    def test_an_unreadable_table_leaves_the_mac_unknown_and_the_audit_intact(self):
        def broken():
            raise RuntimeError("boom")
        with listeners(1) as (port,):
            device = self.run_engine(AuditEngine(neighbor_reader=broken), port)["devices"][0]
        self.assertEqual((device["mac"], device["responsive"]), (None, True))
        self.assertEqual([item["id"] for item in device["checks"] if item["id"] == "ENGINE-HOST"], [])

    def test_linux_rows_carry_no_reachability_state(self):
        import tempfile
        from pathlib import Path
        text = ("IP address       HW type     Flags       HW address            Mask     Device\n"
                f"10.1.0.9         0x1         0x2         {MAC}     *        eth0\n"
                f"10.1.0.8         0x1         zz          {MAC}     *        eth0\n")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "arp"
            path.write_text(text)
            with patch("backend.arkon.neighbor_correlation._PROC_ARP", path), patch("backend.arkon.neighbor_correlation.sys.platform", "linux"):
                rows = read_neighbor_rows()
        self.assertEqual(rows, [{"IPAddress": "10.1.0.9", "LinkLayerAddress": MAC}])


if __name__ == "__main__":
    unittest.main()
