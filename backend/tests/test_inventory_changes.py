"""LAN-07: inventory changes between live audits, from stored evidence only (hand-built snapshots and a controlled localhost API)."""
from __future__ import annotations

import tempfile
import unittest
from copy import deepcopy

from fastapi.testclient import TestClient

from backend.arkon.api import create_app
from backend.arkon.inventory_changes import KINDS, build_changes
from backend.arkon.inventory_identity import inventory_id
from backend.arkon.network import check, evidence

MAC_A = "aa:bb:cc:00:00:01"
MAC_B = "aa:bb:cc:00:00:02"


def reach(open_ports=(), refused=(), timed_out=(), outcome="observed", source="network"):
    return check("NET-REACHABILITY", "Belgilangan TCP portlari", outcome,
                 evidence("tcp_connect_summary", "10.1.0.2", {"attemptedPorts": sorted(set(open_ports) | set(refused) | set(timed_out)), "openPorts": list(open_ports),
                                                              "refusedPorts": list(refused), "timedOutPorts": list(timed_out), "errors": [], "responded": True}, source=source))


def device(ip, mac=None, name=None, checks=(), services=(), os=None, **extra):
    return {"id": "d-" + ip, "ip": ip, "mac": mac, "name": name or ip, "status": "checked", "responsive": True, "checks": list(checks), "services": list(services),
            "findings": [], "os": os, **extra}


def service(port, product=None, version=None):
    return {"port": port, "protocol": "tcp", "name": f"tcp/{port}", **({"product": product} if product else {}), **({"version": version} if version else {})}


def run(ident, started, devices, **extra):
    return {"auditId": ident, "source": "network", "scope": "10.1.0.0/24", "startedAt": started, "finishedAt": started, "complete": True, "resultStatus": "complete",
            "devices": devices, "findings": [], "demo": False, **extra}


def rows(view, kind=None):
    return [row for row in view["rows"] if kind is None or row["kind"] == kind]


class ServiceChangeTests(unittest.TestCase):
    def pair(self, old_checks, new_checks, old_services=(), new_services=(), **extra):
        return [run("A1", "2026-12-01T10:00:00Z", [device("10.1.0.2", MAC_A, checks=old_checks, services=old_services)]),
                run("A2", "2026-12-02T10:00:00Z", [device("10.1.0.2", MAC_A, checks=new_checks, services=new_services, **extra)])]

    def test_a_port_refused_before_and_open_now_is_opened_with_both_evidences(self):
        view = build_changes(self.pair([reach(refused=[3389])], [reach(open_ports=[3389])]), [])
        item, = rows(view, "service_opened")
        self.assertEqual((item["details"]["service"], item["auditId"], item["fromAuditId"], item["ip"]), ("tcp/3389", "A2", "A1", "10.1.0.2"))
        self.assertEqual([ref["checkId"] for ref in item["evidence"]], ["NET-REACHABILITY", "NET-REACHABILITY"])
        self.assertTrue(all(len(ref["sha256"]) == 64 for ref in item["evidence"]))

    def test_a_port_open_before_and_refused_now_is_closed(self):
        view = build_changes(self.pair([reach(open_ports=[445])], [reach(refused=[445])]), [])
        self.assertEqual([row["details"]["service"] for row in rows(view, "service_closed")], ["tcp/445"])

    def test_a_timeout_a_missing_probe_or_a_damaged_summary_is_never_a_change(self):
        self.assertEqual(rows(build_changes(self.pair([reach(open_ports=[445])], [reach(timed_out=[445])]), [])), [], "a timeout is a filtered port, not a closed one")
        self.assertEqual(rows(build_changes(self.pair([reach(open_ports=[22])], [reach(refused=[3389])]), [])), [], "a port the other audit never probed is not a change")
        self.assertEqual(rows(build_changes(self.pair([reach(refused=[3389])], [reach(open_ports=[3389], outcome="not_checked")]), [])), [], "an unchecked summary is unknown")
        self.assertEqual(rows(build_changes(self.pair([reach(refused=[3389])], [reach(open_ports=[3389], source="import")]), [])), [], "only live network evidence counts")
        self.assertEqual(rows(build_changes(self.pair([], []), [])), [])
        self.assertEqual(rows(build_changes(self.pair([{"id": "NET-REACHABILITY", "evidence": "x"}], [{"id": "NET-REACHABILITY", "evidence": None}]), [])), [])

    def test_a_repeated_port_summary_on_either_side_is_not_used(self):
        # two summaries of one device cannot be told apart: the first copy must not drive an opened or closed row
        self.assertEqual(rows(build_changes(self.pair([reach(refused=[3389])], [reach(open_ports=[3389]), reach(refused=[3389])]), [])), [])
        self.assertEqual(rows(build_changes(self.pair([reach(open_ports=[445]), reach(open_ports=[445])], [reach(refused=[445])]), [])), [])
        self.assertEqual([row["details"]["service"] for row in rows(build_changes(self.pair([reach(refused=[3389])], [reach(open_ports=[3389])]), []), "service_opened")], ["tcp/3389"])

    def test_a_summary_of_another_method_or_a_contradictory_port_is_unknown(self):
        other = check("NET-REACHABILITY", "Belgilangan TCP portlari", "observed",
                      evidence("something_else", "10.1.0.2", {"openPorts": [3389], "refusedPorts": []}, source="network"))
        self.assertEqual(rows(build_changes(self.pair([reach(refused=[3389])], [other]), [])), [], "only the TCP summary method is read")
        self.assertEqual(rows(build_changes(self.pair([other], [reach(refused=[3389])]), [])), [])
        # a port listed both as open and as refused in one summary is unknown: it is neither a closed nor an opened service
        self.assertEqual(rows(build_changes(self.pair([reach(open_ports=[445], refused=[445])], [reach(refused=[445])]), [])), [])
        self.assertEqual(rows(build_changes(self.pair([reach(refused=[3389])], [reach(open_ports=[3389], refused=[3389])]), [])), [])
        # the contradiction of one port does not hide a clean change of another
        view = build_changes(self.pair([reach(refused=[3389, 445], open_ports=[445])], [reach(open_ports=[3389])]), [])
        self.assertEqual([row["details"]["service"] for row in rows(view)], ["tcp/3389"])

    def test_a_device_whose_checks_are_not_a_list_is_skipped_not_a_crash(self):
        damaged = [run("A1", "2026-12-01T10:00:00Z", [device("10.1.0.2", MAC_A, checks=[reach(refused=[3389])])]),
                   run("A2", "2026-12-02T10:00:00Z", [{**device("10.1.0.2", MAC_A), "checks": None}])]
        self.assertEqual(rows(build_changes(damaged, [])), [])
        damaged[1]["devices"][0]["checks"] = {"NET-REACHABILITY": 1}
        self.assertEqual(rows(build_changes(damaged, [])), [])

    def test_an_unchanged_port_is_not_reported(self):
        self.assertEqual(rows(build_changes(self.pair([reach(open_ports=[80], refused=[22])], [reach(open_ports=[80], refused=[22])]), [])), [])

    def test_a_version_change_needs_both_sides_to_be_read(self):
        view = build_changes(self.pair([], [], [service(443, "nginx", "1.24.0")], [service(443, "nginx", "1.26.1")], os="Ubuntu 24.04"), [])
        item, = rows(view, "version_changed")
        self.assertEqual((item["details"]["subject"], item["details"]["before"], item["details"]["after"]), ("tcp/443", "nginx 1.24.0", "nginx 1.26.1"))
        self.assertEqual(rows(build_changes(self.pair([], [], [service(443, "nginx")], [service(443, "nginx", "1.26.1")]), [])), [], "an unread side is unknown, not a change")
        self.assertEqual(rows(build_changes(self.pair([], [], [service(443, "nginx", "1.24.0")], [service(443, "nginx", "1.24.0")]), [])), [])
        os_view = build_changes([run("A1", "2026-12-01T10:00:00Z", [device("10.1.0.2", MAC_A, os="Windows Server 2019")]),
                                 run("A2", "2026-12-02T10:00:00Z", [device("10.1.0.2", MAC_A, os="Windows Server 2022")])], [])
        self.assertEqual([(row["details"]["subject"], row["details"]["after"]) for row in rows(os_view, "version_changed")], [("os", "Windows Server 2022")])
        gap = build_changes([run("A1", "2026-12-01T10:00:00Z", [device("10.1.0.2", MAC_A, os="Windows Server 2019")]),
                             run("A2", "2026-12-02T10:00:00Z", [device("10.1.0.2", MAC_A, os=None)])], [])
        self.assertEqual(rows(gap), [])

    def test_a_device_seen_in_only_one_audit_gives_no_service_row(self):
        view = build_changes([run("A1", "2026-12-01T10:00:00Z", [device("10.1.0.2", MAC_A, checks=[reach(refused=[3389])])]),
                              run("A2", "2026-12-02T10:00:00Z", [device("10.1.0.3", MAC_B, checks=[reach(open_ports=[3389])])])], [])
        self.assertEqual(rows(view, "service_opened"), [])

    def test_a_device_that_did_not_answer_is_not_compared(self):
        silent = device("10.1.0.2", MAC_A, checks=[reach(open_ports=[3389])], responsive=False)
        view = build_changes([run("A1", "2026-12-01T10:00:00Z", [device("10.1.0.2", MAC_A, checks=[reach(refused=[3389])])]), run("A2", "2026-12-02T10:00:00Z", [silent])], [])
        self.assertEqual(rows(view), [])


class SeparationTests(unittest.TestCase):
    def test_imports_demo_neighbor_captures_and_offline_configuration_are_never_compared(self):
        base = [run("A1", "2026-12-01T10:00:00Z", [device("10.1.0.2", MAC_A, checks=[reach(refused=[3389])])])]
        for extra in ({"source": "import"}, {"demo": True}, {"source": "neighbor_cache"}, {"source": "import", "provenance": {"format": "arkon-device-configuration-evidence"}}):
            other = run("A2", "2026-12-02T10:00:00Z", [device("10.1.0.2", MAC_A, checks=[reach(open_ports=[3389])])], **extra)
            self.assertEqual(rows(build_changes(base + [other], [])), [], extra)
        self.assertEqual(build_changes(base + [run("neighbor-x", "2026-12-02T10:00:00Z", [device("10.1.0.2", MAC_A, checks=[reach(open_ports=[3389])])])], [])["audits"], ["A1"])

    def test_damaged_input_gives_an_honest_empty_view(self):
        for runs, assets in (([], []), (None, None), ([None, "x", {}], ["x", None, {"history": "no"}]), ([{"auditId": "A", "source": "network", "devices": "no"}], [])):
            view = build_changes(runs, assets)
            self.assertEqual((view["rows"], view["total"], sorted(view["counts"])), ([], 0, sorted(KINDS)))
        self.assertTrue(any("jonli tarmoq" in text for text in build_changes([], [])["limits"]))

    def test_a_malformed_asset_history_gives_no_row_and_never_raises(self):
        runs = [run("A1", "2026-12-01T10:00:00Z", [device("10.1.0.2", MAC_A)]), run("A2", "2026-12-02T10:00:00Z", [device("10.1.0.2", MAC_A)])]
        broken = [None, 5, "x", [], {"auditId": "A2", "state": ["new"], "source": "network"}, {"auditId": {"x": 1}, "state": "new", "source": "network"},
                  {"auditId": ["A2"], "state": "missing", "source": "network"}, {"auditId": "A2", "state": {"new": 1}, "source": "network"}, {"auditId": "A2", "state": "new", "source": ["network"]}]
        for history in (5, "new", {"A2": "new"}, 1.5, True, broken):
            view = build_changes(runs, [{"id": "x", "ip": "10.1.0.2", "mac": MAC_A, "history": history}])
            self.assertEqual((view["rows"], view["total"]), ([], 0), history)

    def test_the_inputs_are_not_changed(self):
        runs = [run("A1", "2026-12-01T10:00:00Z", [device("10.1.0.2", MAC_A, checks=[reach(refused=[3389])])]), run("A2", "2026-12-02T10:00:00Z", [device("10.1.0.2", MAC_A, checks=[reach(open_ports=[3389])])])]
        before = deepcopy(runs)
        build_changes(runs, [])
        self.assertEqual(runs, before)


def asset(ip, mac, first, last, last_audit="A2", history=()):
    return {"id": inventory_id(ip, mac), "ip": ip, "mac": mac, "name": ip, "firstSeen": first, "lastSeen": last, "lastAuditId": last_audit, "history": list(history)}


class LifecycleAndAddressTests(unittest.TestCase):
    runs = [run("A1", "2026-12-01T10:00:00Z", []), run("A2", "2026-12-02T10:00:00Z", []), run("A3", "2026-12-03T10:00:00Z", [])]

    def test_new_not_observed_and_reappeared_come_from_the_inventory_history_of_live_audits_only(self):
        history = [{"auditId": "A1", "at": "2026-12-01T10:00:00Z", "state": "new", "source": "network"}, {"auditId": "A2", "at": "2026-12-02T10:00:00Z", "state": "missing", "source": "network"},
                   {"auditId": "A3", "at": "2026-12-03T10:00:00Z", "state": "reappeared", "source": "network"}, {"auditId": "A3", "at": "2026-12-03T10:00:00Z", "state": "new", "source": "import"}]
        later = [{"auditId": "A2", "at": "2026-12-02T10:00:00Z", "state": "new", "source": "network"}]
        view = build_changes(self.runs, [asset("10.1.0.2", MAC_A, "2026-12-01T10:00:00Z", "2026-12-03T10:00:00Z", "A3", history), asset("10.1.0.9", MAC_B, "2026-12-02T10:00:00Z", "2026-12-02T10:00:00Z", "A2", later)])
        self.assertEqual([row["kind"] for row in view["rows"]], ["reappeared", "not_observed", "new_asset"])
        missing = rows(view, "not_observed")[0]
        self.assertIn("isbotlanmagan", missing["reason"], "not observed never says the device was removed")
        self.assertEqual(missing["auditId"], "A2")
        self.assertEqual((rows(view, "new_asset")[0]["ip"], rows(view, "new_asset")[0]["auditId"]), ("10.1.0.9", "A2"))

    def test_the_first_live_audit_is_the_starting_point_not_a_change(self):
        baseline = [{"auditId": "A1", "at": "2026-12-01T10:00:00Z", "state": "new", "source": "network"}]
        view = build_changes(self.runs, [asset("10.1.0.2", MAC_A, "2026-12-01T10:00:00Z", "2026-12-01T10:00:00Z", "A1", baseline)])
        self.assertEqual(view["rows"], [], "every device of the first audit is 'new' to the inventory, which says nothing about a change")
        self.assertTrue(any("Birinchi jonli audit" in text for text in view["limits"]))
        only = build_changes(self.runs[:1], [asset("10.1.0.2", MAC_A, "2026-12-01T10:00:00Z", "2026-12-01T10:00:00Z", "A1", baseline)])
        self.assertEqual((only["rows"], only["audits"]), ([], ["A1"]))

    def test_an_observation_that_is_not_a_change_gives_no_row(self):
        history = [{"auditId": "A1", "at": "2026-12-01T10:00:00Z", "state": "observed", "source": "network"}, {"auditId": "GONE", "at": "2026-12-02T10:00:00Z", "state": "new", "source": "network"},
                   "x", None, {"state": "new"}]
        self.assertEqual(build_changes(self.runs, [asset("10.1.0.2", MAC_A, "2026-12-01T10:00:00Z", "2026-12-02T10:00:00Z", history=history)])["rows"], [])

    def test_the_same_mac_at_a_later_address_is_an_ip_change_candidate_and_the_records_stay_separate(self):
        old = asset("10.1.0.2", MAC_A, "2026-12-01T10:00:00Z", "2026-12-01T10:00:00Z", "A1")
        new = asset("10.1.0.9", MAC_A, "2026-12-02T10:00:00Z", "2026-12-03T10:00:00Z", "A3")
        view = build_changes(self.runs, [old, new])
        item, = rows(view, "ip_changed")
        self.assertEqual((item["details"]["fromIp"], item["details"]["toIp"], item["details"]["mac"], item["fromAuditId"], item["auditId"]), ("10.1.0.2", "10.1.0.9", MAC_A, "A1", "A3"))
        self.assertIn("birlashtirilmadi", item["reason"])
        self.assertNotEqual(old["id"], new["id"])

    def test_overlapping_addresses_of_one_mac_are_reported_without_a_conclusion(self):
        a = asset("10.1.0.2", MAC_A, "2026-12-01T10:00:00Z", "2026-12-03T10:00:00Z", "A3")
        b = asset("10.1.0.9", MAC_A, "2026-12-02T10:00:00Z", "2026-12-03T10:00:00Z", "A3")
        view = build_changes(self.runs, [a, b])
        self.assertEqual((rows(view, "ip_changed"), [row["kind"] for row in view["rows"]]), ([], ["mac_on_several_addresses"]))

    def test_a_missing_or_different_mac_never_makes_an_ip_candidate(self):
        view = build_changes(self.runs, [asset("10.1.0.2", None, "2026-12-01T10:00:00Z", "2026-12-01T10:00:00Z"), asset("10.1.0.9", None, "2026-12-02T10:00:00Z", "2026-12-03T10:00:00Z"),
                                         asset("10.1.0.3", MAC_A, "2026-12-01T10:00:00Z", "2026-12-01T10:00:00Z"), asset("10.1.0.4", MAC_B, "2026-12-02T10:00:00Z", "2026-12-03T10:00:00Z"),
                                         asset("10.1.0.5", "not-a-mac", "2026-12-02T10:00:00Z", "2026-12-03T10:00:00Z"), asset("10.1.0.5", "not-a-mac", "2026-12-04T10:00:00Z", "2026-12-05T10:00:00Z")])
        self.assertEqual(view["rows"], [])


class InventoryApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app(self.tmp.name, allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(lambda: self.client.__exit__(None, None, None))
        self.store = self.app.state.arkon.store

    def login(self):
        csrf = self.client.get("/api/bootstrap").json()["csrf"]
        # Controlled localhost test account; the password exists only in this temporary data directory.
        response = self.client.post("/api/setup", json={"username": "admin", "password": "Test-password-42!"}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 200, response.text)

    def test_the_route_needs_a_session_and_reads_only_stored_evidence(self):
        self.assertEqual(self.client.get("/api/inventory/changes").status_code, 401)
        self.login()
        self.store.save_run(run("A1", "2026-12-01T10:00:00Z", [device("10.1.0.2", MAC_A, checks=[reach(refused=[3389])])]))
        self.store.save_run(run("A2", "2026-12-02T10:00:00Z", [device("10.1.0.2", MAC_A, checks=[reach(open_ports=[3389])])]))
        self.store.save_run({**run("I1", "2026-12-03T10:00:00Z", [device("10.1.0.2", MAC_A, checks=[reach(refused=[3389])])]), "source": "import"})
        reply = self.client.get("/api/inventory/changes")
        self.assertEqual(reply.status_code, 200, reply.text)
        view = reply.json()
        self.assertEqual((view["origin"], view["audits"], view["counts"]["service_opened"]), ("live", ["A1", "A2"], 1))
        self.assertEqual(sorted(view["counts"]), sorted(KINDS))


if __name__ == "__main__":
    unittest.main()
