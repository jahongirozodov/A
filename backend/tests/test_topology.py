"""TZ 6.1: segments, evidenced links and the zone matrix, built from stored evidence only (hand-built snapshots and a controlled localhost API)."""
from __future__ import annotations

import json
import tempfile
import unittest
from copy import deepcopy

from fastapi.testclient import TestClient

from backend.arkon import i18n
from backend.arkon.api import create_app
from backend.arkon.network import check, evidence
from backend.arkon.network_policy import FACTS_METHOD
from backend.arkon.reports import render_report
from backend.arkon.topology import BASIS_TEXT, KINDS, build_topology, endpoint_label


def table(identifier, rows, source="network", complete=True):
    return check(identifier, identifier, "observed" if complete else "not_checked",
                 evidence("snmpv3_authpriv_getnext", "10.1.0.2:161", {"rows": rows, "complete": complete, "truncated": not complete}, source=source))


def lldp(*names, ports=None):
    return table("SNMP-LLDP", [{"timeMark": 0, "localPortNumber": index + 1, "remoteIndex": 1, "systemName": name, "portDescription": (ports or {}).get(name, f"Gi0/{index + 1}")}
                               for index, name in enumerate(names)])


def cdp(*names):
    return table("SNMP-CDP", [{"localIfIndex": index + 1, "deviceIndex": 1, "deviceId": name, "devicePort": f"Fa0/{index + 1}"} for index, name in enumerate(names)])


def device(ident, ip, name=None, checks=(), **extra):
    return {"id": ident, "ip": ip, "name": name or ip, "status": "limited", "responsive": True, "checks": list(checks), "services": [], "findings": [],
            "inventory": extra.pop("inventory", {}), **extra}


def snapshot(devices, **extra):
    return {"auditId": "T-1", "source": "network", "scope": "10.1.0.0/24", "devices": devices,
            "preflight": {"adapters": [{"name": "eth0", "address": "10.1.0.7", "network": "10.1.0.0/24"}], "defaultRoute": "present", "defaultGateway": None},
            **extra}


def kinds(view):
    return sorted((link["kind"], link["basis"]) for link in view["links"])


class NoInventedLinksTests(unittest.TestCase):
    def test_devices_that_merely_answered_one_audit_are_not_linked(self):
        view = build_topology(snapshot([device("a", "10.1.0.2"), device("b", "10.1.0.3"), device("c", "10.1.0.4")]))
        self.assertEqual((view["links"], view["counts"]["links"]), ([], {kind: 0 for kind in KINDS}))
        self.assertEqual(len(view["nodes"]), 3)
        self.assertTrue(any("ma’lum emas" in text for text in view["limits"]))
        # a neighbour name is text the device wrote: the limits say a "confirmed" physical link is not a cable check
        self.assertTrue(any("nomlari tekshirilmaydi" in text and "kabelni ko‘rib tekshirish" in text for text in view["limits"]))

    def test_unreachable_devices_and_damaged_rows_never_become_nodes(self):
        rows = [device("a", "10.1.0.2"), device("b", "10.1.0.3", responsive=False), device("c", "10.1.0.4", status="unreachable"), device("d", "not-an-ip"),
                device("", "10.1.0.5"), "text", None, {"ip": "10.1.0.6"}]
        view = build_topology(snapshot(rows))
        self.assertEqual([node["id"] for node in view["nodes"]], ["a"])

    def test_empty_and_damaged_snapshots_give_an_honest_empty_view(self):
        for value in (None, {}, [], "x", {"devices": "no"}, {"devices": [None]}):
            view = build_topology(value)
            self.assertEqual((view["nodes"], view["links"], view["segments"], view["matrix"]["cells"]), ([], [], [], []))

    def test_the_stored_snapshot_is_never_changed(self):
        value = snapshot([device("a", "10.1.0.2", checks=[lldp("b")]), device("b", "10.1.0.3", name="b", checks=[lldp("10.1.0.2")])],
                         policy={"segmentation": {"zones": [{"name": "LAN", "cidrs": ["10.1.0.0/24"]}], "forbidden": []}})
        before = deepcopy(value)
        build_topology(value)
        self.assertEqual(value, before)


class NeighborLinkTests(unittest.TestCase):
    def pair(self, a_rows, b_rows, **extra):
        return snapshot([device("a", "10.1.0.2", "sw-a", checks=a_rows), device("b", "10.1.0.3", "sw-b", checks=b_rows)], **extra)

    def test_both_sides_declaring_each_other_is_a_confirmed_physical_link_with_both_evidences(self):
        view = build_topology(self.pair([lldp("sw-b")], [lldp("SW-A")]))
        link, = view["links"]
        self.assertEqual((link["kind"], link["basis"], link["source"]), ("physical", "lldp_cdp_reciprocal", "network"))
        self.assertEqual({link["a"], link["b"]}, {"a", "b"})
        self.assertEqual({ref["deviceId"] for ref in link["evidence"]}, {"a", "b"})
        self.assertTrue(all(len(ref["sha256"]) == 64 and ref["checkId"] == "SNMP-LLDP" and ref["source"] == "network" for ref in link["evidence"]))
        self.assertEqual({row["by"] for row in link["ports"]}, {"a", "b"})
        self.assertEqual(link["basisText"], BASIS_TEXT["lldp_cdp_reciprocal"])

    def test_lldp_on_one_side_and_cdp_on_the_other_still_confirms(self):
        view = build_topology(self.pair([lldp("sw-b")], [cdp("sw-a")]))
        self.assertEqual(kinds(view), [("physical", "lldp_cdp_reciprocal")])

    def test_one_sided_declaration_is_only_estimated(self):
        for a_rows, b_rows in (([lldp("sw-b")], []), ([lldp("sw-b"), cdp("sw-b")], []), ([lldp("sw-b")], [lldp("somebody-else")])):
            view = build_topology(self.pair(a_rows, b_rows))
            self.assertEqual([item for item in kinds(view) if item[0] != "unknown"], [("estimated", "lldp_cdp_one_sided")], (a_rows, b_rows))

    def test_a_table_that_was_not_read_completely_still_shows_the_rows_it_has_but_a_missing_table_shows_nothing(self):
        incomplete = table("SNMP-LLDP", [{"timeMark": 0, "localPortNumber": 1, "remoteIndex": 1, "systemName": "sw-b", "portDescription": "Gi0/1"}], complete=False)
        self.assertEqual(kinds(build_topology(self.pair([incomplete], []))), [("estimated", "lldp_cdp_one_sided")])
        self.assertEqual(build_topology(self.pair([], []))["links"], [])

    def test_a_neighbor_no_audited_device_matches_is_unknown_untrusted_text_and_is_not_added_anywhere_else(self):
        hostile = '<img src=x onerror=alert(1)> evil‮'
        view = build_topology(self.pair([lldp(hostile)], []))
        link, = view["links"]
        self.assertEqual((link["kind"], link["basis"]), ("unknown", "neighbor_unresolved"))
        node, = view["unresolved"]
        self.assertEqual((node["kind"], node["ip"], node["reason"]), ("unresolved", None, "no_match"))
        self.assertNotIn("‮", node["name"])  # control and format characters are dropped; the screen escapes the rest as text
        self.assertTrue(node["id"].startswith("unresolved:"))
        self.assertEqual(len(view["nodes"]), 2)
        self.assertEqual(view["counts"]["unresolved"], 1)

    def test_two_audited_devices_with_the_same_name_make_the_neighbor_ambiguous_not_guessed(self):
        value = snapshot([device("a", "10.1.0.2", "sw-a", checks=[lldp("core")]), device("b", "10.1.0.3", "core"), device("c", "10.1.0.4", "CORE")])
        view = build_topology(value)
        link, = view["links"]
        self.assertEqual((link["kind"], view["unresolved"][0]["reason"]), ("unknown", "ambiguous"))

    def test_a_device_naming_itself_and_repeated_rows_make_no_link_or_one_link(self):
        self.assertEqual(build_topology(self.pair([lldp("sw-a")], []))["links"], [])
        twice = table("SNMP-LLDP", [{"timeMark": 0, "localPortNumber": 1, "remoteIndex": 1, "systemName": "sw-b", "portDescription": "Gi0/1"}] * 3)
        self.assertEqual(len(build_topology(self.pair([twice], []))["links"]), 1)

    def test_names_come_from_the_device_name_hostname_or_snmp_sysname_only(self):
        via_system = device("b", "10.1.0.3", "10.1.0.3", inventory={"snmpSystem": {"sysName": "Edge-Switch"}})
        value = snapshot([device("a", "10.1.0.2", "sw-a", checks=[lldp("edge-switch")]), via_system])
        self.assertEqual(kinds(build_topology(value)), [("estimated", "lldp_cdp_one_sided")])
        value = snapshot([device("a", "10.1.0.2", "sw-a", checks=[lldp("10.1.0.3")]), device("b", "10.1.0.3", "other")])
        self.assertEqual(kinds(build_topology(value)), [("unknown", "neighbor_unresolved")])  # an address in the neighbor field is not a name match

    def test_evidence_that_did_not_come_from_the_network_is_not_used(self):
        foreign = table("SNMP-LLDP", [{"timeMark": 0, "localPortNumber": 1, "remoteIndex": 1, "systemName": "sw-b"}], source="import")
        self.assertEqual(build_topology(self.pair([foreign], [foreign]))["links"], [])

    def test_an_imported_snapshot_can_never_reach_confirmed(self):
        value = self.pair([lldp("sw-b")], [lldp("sw-a")])
        value["source"] = "import"
        view = build_topology(value)
        self.assertEqual([(link["kind"], link["source"]) for link in view["links"]], [("estimated", "import")])
        self.assertTrue(any("import" in text for text in view["limits"]))

    def test_cdp_port_is_named_from_the_interface_table_when_it_has_the_index(self):
        a = device("a", "10.1.0.2", "sw-a", checks=[cdp("sw-b")], inventory={"snmpInterfaces": [{"ifIndex": 1, "ifName": "GigabitEthernet1/0/1"}]})
        view = build_topology(snapshot([a, device("b", "10.1.0.3", "sw-b")]))
        self.assertEqual(view["links"][0]["ports"][0]["localPort"], "GigabitEthernet1/0/1")


class OtherLinkTests(unittest.TestCase):
    def test_the_default_gateway_of_the_audit_computer_is_a_logical_link_only_with_a_present_route(self):
        devices = [device("gw", "10.1.0.1", "gateway"), device("h", "10.1.0.20")]
        view = build_topology(snapshot(devices, preflight={"adapters": [], "defaultRoute": "present", "defaultGateway": "10.1.0.1"}, startedAt="2026-01-01T00:00:00Z"))
        link, = view["links"]
        self.assertEqual((link["kind"], link["basis"], link["a"], link["b"]), ("logical", "default_route", "observer", "gw"))
        self.assertEqual(link["evidence"][0]["source"], "preflight")
        for preflight in ({"defaultRoute": "absent", "defaultGateway": "10.1.0.1"}, {"defaultRoute": "unknown", "defaultGateway": "10.1.0.1"},
                          {"defaultRoute": "present", "defaultGateway": "10.1.0.250"}, {"defaultRoute": "present", "defaultGateway": None}, {"defaultRoute": "present"}):
            self.assertEqual(build_topology(snapshot(devices, preflight={"adapters": [], **preflight}))["links"], [], preflight)

    def test_an_nvr_channel_the_recorder_reported_is_a_directed_logical_link_to_an_audited_camera_only(self):
        proof = evidence("camera_link_analysis", "10.1.0.50", {"sources": [], "channels": 3, "linkedAuditedAddresses": ["10.1.0.60", "10.1.0.99"], "outsideAudit": 1, "complete": True})
        recorder = device("nvr", "10.1.0.50", "recorder", checks=[check("CAM-08", "Kamera va NVR bog‘lanishi", "observed", proof)])
        view = build_topology(snapshot([recorder, device("cam", "10.1.0.60")]))
        link, = view["links"]
        self.assertEqual((link["kind"], link["basis"], link["a"], link["b"], link["directed"]), ("logical", "onvif_receiver", "nvr", "cam", True))
        not_observed = check("CAM-08", "x", "not_checked", proof)
        self.assertEqual(build_topology(snapshot([device("nvr", "10.1.0.50", checks=[not_observed]), device("cam", "10.1.0.60")]))["links"], [])

    def test_imported_link_claims_stay_estimated_and_only_join_devices_of_the_snapshot(self):
        value = snapshot([device("a", "10.1.0.2"), device("b", "10.1.0.3")], source="import",
                         links=[{"a": "a", "b": "b", "portA": "Gi1", "portB": "Gi2", "sha256": "f" * 64}, {"a": "a", "b": "ghost"}, {"a": "a", "b": "a"}, "x"])
        view = build_topology(value)
        self.assertEqual([(link["kind"], link["basis"], link["source"]) for link in view["links"]], [("estimated", "import_declared", "import")])


class DamagedInputTests(unittest.TestCase):
    def test_a_device_whose_checks_are_not_a_list_gives_an_empty_view_of_it_not_a_crash(self):
        view = build_topology(snapshot([{**device("a", "10.1.0.2"), "checks": None}, {**device("b", "10.1.0.3"), "checks": {"SNMP-LLDP": 1}}, {**device("c", "10.1.0.4"), "checks": "x"}]))
        self.assertEqual(sorted(node["id"] for node in view["nodes"]), ["a", "b", "c"])
        self.assertEqual(view["links"], [])

    def test_a_zone_cidr_with_host_bits_is_read_as_its_network_not_a_crash(self):
        policy = {"segmentation": {"zones": [{"name": "Ofis", "cidrs": ["10.1.0.5/24"]}, {"name": "Bad", "cidrs": ["not-a-cidr"]}], "forbidden": []}}
        view = build_topology(snapshot([device("a", "10.1.0.2")], policy=policy))
        zone = next(item for item in view["segments"] if item["id"] == "zone:Ofis")
        self.assertEqual((zone["cidrs"], zone["deviceIds"]), (["10.1.0.0/24"], ["a"]))
        self.assertNotIn("zone:Bad", [item["id"] for item in view["segments"]])


class SegmentTests(unittest.TestCase):
    def test_segments_come_from_adapters_policy_zones_and_only_then_an_estimated_prefix(self):
        value = snapshot([device("a", "10.1.0.2"), device("b", "10.1.0.3"), device("c", "10.7.0.4"), device("d", "172.16.9.9")],
                         policy={"segmentation": {"zones": [{"name": "Servers", "cidrs": ["10.1.0.0/25"]}, {"name": "Cameras", "cidrs": ["10.7.0.0/24"]}], "forbidden": []}})
        view = build_topology(value)
        segments = {item["id"]: item for item in view["segments"]}
        self.assertEqual(segments["adapter:10.1.0.0/24"]["certainty"], "confirmed")
        self.assertEqual(segments["zone:Servers"]["certainty"], "policy")
        self.assertEqual((segments["prefix:172.16.9.0/24"]["certainty"], segments["prefix:172.16.9.0/24"]["basis"]), ("estimated", "prefix_group"))
        self.assertNotIn("prefix:10.1.0.0/24", segments)  # a device already placed by an adapter or a zone is not also guessed into a prefix group
        nodes = {node["id"]: node for node in view["nodes"]}
        self.assertEqual(nodes["a"]["segmentIds"], ["adapter:10.1.0.0/24", "zone:Servers"])
        self.assertEqual(nodes["c"]["segmentIds"], ["zone:Cameras"])
        self.assertEqual(nodes["d"]["segmentIds"], ["prefix:172.16.9.0/24"])

    def test_vlan_names_are_listed_on_the_switch_but_no_host_is_placed_in_a_vlan(self):
        vlans = table("SNMP-VLANS", [{"vlanId": 10, "name": "Offis", "rowStatus": 1}, {"vlanId": 20, "name": "<b>x</b>", "rowStatus": 1}, {"vlanId": True, "name": "bad"}])
        view = build_topology(snapshot([device("sw", "10.1.0.2", checks=[vlans]), device("h", "10.1.0.3")]))
        nodes = {node["id"]: node for node in view["nodes"]}
        self.assertEqual([item["id"] for item in nodes["sw"]["vlans"]], [10, 20])
        self.assertEqual((nodes["h"]["vlans"], nodes["sw"]["vlanMembershipRead"]), ([], False))
        self.assertFalse(any("vlan" in segment["id"].lower() for segment in view["segments"]))

    def test_the_observer_is_shown_for_a_network_audit_and_not_for_an_import(self):
        view = build_topology(snapshot([device("a", "10.1.0.2")], localHost={"hostname": "audit-pc"}))
        self.assertEqual((view["observer"]["name"], view["observer"]["adapters"][0]["network"]), ("audit-pc", "10.1.0.0/24"))
        self.assertIsNone(build_topology(snapshot([device("a", "10.1.0.2")], source="import"))["observer"])

    def test_nodes_carry_a_classification_with_its_confidence(self):
        view = build_topology(snapshot([device("a", "10.1.0.2")]))
        node = view["nodes"][0]
        self.assertEqual((node["role"], node["confidence"]), ("unknown", "unknown"))


def facts(ip, open_ports=(), answered=(), timed_out=()):
    return evidence(FACTS_METHOD, ip, {"ip": ip, "mac": None, "macSource": None, "category": "server", "openPorts": list(open_ports), "attemptedPorts": sorted(set(answered) | set(timed_out)),
                                       "answeredPorts": sorted(set(answered) | set(open_ports)), "timedOutPorts": list(timed_out), "errorPorts": [], "complete": not timed_out})


def net09(ip, **kw):
    item = check("NET-09", "Segmentatsiya siyosatiga mosligi", "observed", facts(ip, **kw))
    return item


ZONES = {"zones": [{"name": "Ofis", "cidrs": ["10.1.0.0/24"]}, {"name": "Serverlar", "cidrs": ["10.2.0.0/24"]}, {"name": "Tashqi", "cidrs": ["10.9.0.0/24"]}],
         "forbidden": [{"from": "Ofis", "to": "Serverlar", "ports": [3389, 445]}, {"from": "Ofis", "to": "Tashqi", "ports": [22]}]}


class MatrixTests(unittest.TestCase):
    def view(self, devices, **extra):
        value = snapshot(devices, scope="10.1.0.0/24, 10.2.0.0/24", policy={"segmentation": ZONES}, localHost={"interfaces": [{"name": "eth0", "addresses": [{"address": "10.1.0.7", "netmask": "255.255.255.0"}]}]}, **extra)
        return {(cell["from"], cell["to"], cell["port"]): cell for cell in build_topology(value)["matrix"]["cells"]}

    def test_an_open_forbidden_port_is_a_violation_with_the_evidence_and_the_source_zone(self):
        cells = self.view([device("s", "10.2.0.5", checks=[net09("10.2.0.5", open_ports=[3389], answered=[445])])])
        cell = cells[("Ofis", "Serverlar", 3389)]
        self.assertEqual((cell["state"], cell["service"], cell["sourceSegment"]), ("violation", "TCP/3389", "zone:Ofis"))
        self.assertEqual((cell["devices"][0]["result"], cell["evidence"][0]["checkId"], len(cell["evidence"][0]["sha256"])), ("open", "NET-09", 64))
        self.assertTrue(cell["observedAt"])
        self.assertEqual(cells[("Ofis", "Serverlar", 445)]["state"], "observed_clean")

    def test_a_clean_answer_is_never_called_compliant_and_the_matrix_says_why(self):
        value = snapshot([device("s", "10.2.0.5", checks=[net09("10.2.0.5", answered=[3389, 445])])], scope="10.2.0.0/24", policy={"segmentation": ZONES},
                         localHost={"interfaces": [{"name": "eth0", "addresses": [{"address": "10.1.0.7", "netmask": "255.255.255.0"}]}]})
        matrix = build_topology(value)["matrix"]
        states = {cell["state"] for cell in matrix["cells"]}
        self.assertEqual(states & {"compliant", "blocked", "pass"}, set())
        self.assertIn("observed_clean", states)
        self.assertEqual((matrix["compliant"]["available"], matrix["blocked"]["available"]), (False, False))
        clean = next(cell for cell in matrix["cells"] if cell["state"] == "observed_clean")
        self.assertIn("muvofiq deb belgilanmaydi", clean["reason"])

    def test_a_port_that_gave_no_answer_is_not_checked_not_closed(self):
        cells = self.view([device("s", "10.2.0.5", checks=[net09("10.2.0.5", answered=[445], timed_out=[3389])])])
        self.assertEqual(cells[("Ofis", "Serverlar", 3389)]["state"], "not_checked")
        self.assertEqual(cells[("Ofis", "Serverlar", 445)]["state"], "observed_clean")
        silent = self.view([device("s", "10.2.0.5")])
        self.assertEqual(silent[("Ofis", "Serverlar", 3389)]["state"], "not_checked")

    def test_a_target_zone_outside_the_audit_scope_is_out_of_scope_and_a_zone_without_answers_is_not_checked(self):
        cells = self.view([device("s", "10.2.0.5", checks=[net09("10.2.0.5", answered=[3389, 445])])])
        self.assertEqual(cells[("Ofis", "Tashqi", 22)]["state"], "out_of_scope")
        in_scope = self.view([device("o", "10.1.0.20")])
        self.assertEqual(in_scope[("Ofis", "Serverlar", 3389)]["state"], "not_checked")

    def test_the_audit_computer_in_another_zone_or_in_no_zone_leaves_the_direction_unmeasured(self):
        other = snapshot([device("s", "10.2.0.5", checks=[net09("10.2.0.5", open_ports=[3389], answered=[445])])], scope="10.2.0.0/24", policy={"segmentation": ZONES},
                         localHost={"interfaces": [{"name": "eth0", "addresses": [{"address": "10.9.0.7", "netmask": "255.255.255.0"}]}]})
        cell = {(c["from"], c["to"], c["port"]): c for c in build_topology(other)["matrix"]["cells"]}[("Ofis", "Serverlar", 3389)]
        self.assertEqual(cell["state"], "not_checked")
        self.assertIn("boshqa zonada", cell["reason"])
        nowhere = snapshot([device("s", "10.2.0.5", checks=[net09("10.2.0.5", open_ports=[3389])])], scope="10.2.0.0/24", policy={"segmentation": ZONES}, localHost={})
        cell = {(c["from"], c["to"], c["port"]): c for c in build_topology(nowhere)["matrix"]["cells"]}[("Ofis", "Serverlar", 3389)]
        self.assertEqual(cell["state"], "not_checked")

    def test_facts_that_are_not_network_evidence_for_this_address_are_not_used(self):
        item = net09("10.2.0.5", open_ports=[3389])
        item["evidence"]["source"] = "import"
        cells = self.view([device("s", "10.2.0.5", checks=[item])])
        self.assertEqual(cells[("Ofis", "Serverlar", 3389)]["state"], "not_checked")

    def test_no_policy_means_no_matrix_and_a_damaged_policy_is_skipped(self):
        for policy in (None, {}, {"segmentation": "x"}, {"segmentation": {"zones": [{"name": 1}], "forbidden": [{"from": "a"}]}}, {"segmentation": {"zones": [], "forbidden": [{"from": "a", "to": "b", "ports": [1]}]}}):
            value = snapshot([device("s", "10.2.0.5")])
            if policy is not None:
                value["policy"] = policy
            matrix = build_topology(value)["matrix"]
            self.assertEqual(matrix["cells"], [], policy)
        self.assertFalse(build_topology(snapshot([]))["matrix"]["defined"])


def report_snapshot(devices, **extra):
    return snapshot(devices, findings=[], coverage={"planned": len(devices), "discovered": len(devices), "checked": 0, "limited": len(devices), "unreachable": 0, "pending": 0},
                    complete=True, resultStatus="complete", partial=False, finishedAt="2026-01-01T00:00:00Z", startedAt="2026-01-01T00:00:00Z", **extra)


def linked_pair():
    return report_snapshot([device("a", "10.1.0.2", "sw-a", checks=[lldp("sw-b", "<script>ghost</script>")]), device("b", "10.1.0.3", "sw-b", checks=[lldp("sw-a")])])


class ReportTests(unittest.TestCase):
    def text(self, value, fmt="html", **settings):
        content, _mime, _name = render_report(value, fmt, settings)
        return content.decode("utf-8-sig") if fmt in {"html", "csv"} else content

    def test_the_topology_section_lists_each_link_kind_with_its_basis_and_evidence_and_keeps_saying_that_nothing_else_is_known(self):
        html = self.text(linked_pair(), settings={})
        self.assertIn("Dalili bor bog‘lanishlar", html)
        self.assertIn("Tasdiqlangan fizik", html)
        self.assertIn(BASIS_TEXT["lldp_cdp_reciprocal"], html)
        self.assertIn(BASIS_TEXT["neighbor_unresolved"], html)
        self.assertIn("SNMP-LLDP:", html)
        self.assertNotIn("<script>ghost</script>", html)  # a neighbour's own text is escaped
        self.assertIn("&lt;script&gt;ghost&lt;/script&gt;", html)
        self.assertIn("boshqa qurilmalar orasidagi ulanishlar kuzatilmagan va taxmin qilinmaydi", html)
        self.assertNotIn("fizik ulanishlar aniqlangan deb olinmaydi", html)  # the general limitation is replaced by the one that says when a physical link counts
        self.assertIn("fizik ulanish faqat ikkala qurilma bir-birini LLDP yoki CDP orqali e’lon qilganda tasdiqlangan", html)

    def test_without_any_link_the_report_still_says_none_was_observed(self):
        html = self.text(report_snapshot([device("a", "10.1.0.2"), device("b", "10.1.0.3")]))
        self.assertNotIn("Dalili bor bog‘lanishlar", html)
        self.assertIn("Qurilmalar orasidagi ulanishlar bu auditda kuzatilmagan", html)
        self.assertIn("fizik ulanishlar aniqlangan deb olinmaydi", html)

    def test_masking_hides_addresses_and_names_in_the_link_tables_too(self):
        html = self.text(linked_pair(), masking={"ip": True, "hostname": True})
        self.assertNotIn("10.1.0.2", html)
        self.assertNotIn("sw-a", html)
        self.assertIn("HOST-", html)

    def test_the_matrix_table_says_not_observed_open_and_never_compliant(self):
        value = report_snapshot([device("s", "10.2.0.5", checks=[net09("10.2.0.5", answered=[3389, 445])])], scope="10.2.0.0/24", policy={"segmentation": ZONES},
                                localHost={"interfaces": [{"name": "eth0", "addresses": [{"address": "10.1.0.7", "netmask": "255.255.255.0"}]}]})
        html = self.text(value)
        self.assertIn("Zonalararo matritsa (taqiqlangan portlar)", html)
        self.assertIn("Ochiq kuzatilmadi", html)
        self.assertIn("Qamrovdan tashqari", html)
        self.assertNotIn(">Mos<", html)

    def test_the_drawing_shows_evidenced_links_and_lists_them_and_the_png_is_a_png(self):
        svg = self.text(linked_pair(), "svg").decode("utf-8")
        self.assertIn("Bog‘lanishlar:", svg)
        self.assertIn("Tasdiqlangan fizik", svg)
        self.assertIn("&lt;script&gt;ghost&lt;/script&gt;", svg)
        self.assertNotIn("<script>", svg)
        self.assertTrue(self.text(linked_pair(), "png").startswith(b"\x89PNG"))
        plain = self.text(report_snapshot([device("a", "10.1.0.2")]), "svg").decode("utf-8")
        self.assertNotIn("Bog‘lanishlar:", plain)
        self.assertIn("topilmagan va chizilmagan", plain)

    def test_the_russian_report_and_drawing_translate_the_link_texts_without_a_miss(self):
        previous = i18n.STRICT
        i18n.STRICT = True  # a missing entry for Uzbek prose fails here instead of showing Uzbek by accident
        try:
            html = self.text(linked_pair(), reportLanguage="ru")
            svg = self.text(linked_pair(), "svg", reportLanguage="ru").decode("utf-8")
            png = self.text(linked_pair(), "png", reportLanguage="ru")
            matrix = report_snapshot([device("s", "10.2.0.5", checks=[net09("10.2.0.5", open_ports=[3389], answered=[445])])], scope="10.2.0.0/24", policy={"segmentation": ZONES},
                                     localHost={"interfaces": [{"name": "eth0", "addresses": [{"address": "10.1.0.7", "netmask": "255.255.255.0"}]}]})
            matrix_html = self.text(matrix, reportLanguage="ru")
        finally:
            i18n.STRICT = previous
        self.assertIn(i18n.tr(BASIS_TEXT["lldp_cdp_reciprocal"], "ru"), html)
        self.assertNotIn(BASIS_TEXT["lldp_cdp_reciprocal"], html)
        self.assertIn(i18n.tr(BASIS_TEXT["neighbor_unresolved"], "ru"), svg)
        self.assertTrue(png.startswith(b"\x89PNG"))
        self.assertIn("Зонная матрица", matrix_html) if "Зонная матрица" in matrix_html else self.assertIn("матриц", matrix_html.lower())
        self.assertEqual(endpoint_label({"nodes": [], "unresolved": [{"id": "u", "kind": "unresolved", "name": "x"}]}, "u", lambda value: i18n.tr(value, "ru")), "x (нет в аудите)")


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app(self.tmp.name, allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(lambda: self.client.__exit__(None, None, None))

    def login(self):
        csrf = self.client.get("/api/bootstrap").json()["csrf"]
        response = self.client.post("/api/setup", json={"username": "admin", "password": "Test-password-42!"}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 200, response.text)

    def save(self, devices, ident="audit-1", **extra):
        value = {"auditId": ident, "scope": "10.1.0.0/24", "source": "network", "complete": True, "resultStatus": "complete", "partial": False,
                 "finishedAt": "2026-01-01T00:00:00Z", "devices": devices, **extra}
        return self.app.state.arkon.store.save_run(value)

    def test_the_topology_needs_a_session_and_an_existing_audit(self):
        self.assertEqual(self.client.get("/api/audits/audit-1/topology").status_code, 401)
        self.login()
        self.assertEqual(self.client.get("/api/audits/missing/topology").status_code, 404)

    def test_the_stored_audit_gives_its_links_and_the_snapshot_stays_byte_identical(self):
        self.login()
        stored = self.save([device("a", "10.1.0.2", "sw-a", checks=[lldp("sw-b")]), device("b", "10.1.0.3", "sw-b", checks=[lldp("sw-a")])])
        before = json.dumps(self.app.state.arkon.store.get_run("audit-1"), sort_keys=True)
        response = self.client.get("/api/audits/audit-1/topology")
        self.assertEqual(response.status_code, 200, response.text)
        view = response.json()
        self.assertEqual((view["schema"], view["counts"]["links"]["physical"], view["auditId"]), ("arkon-topology-1", 1, "audit-1"))
        self.assertEqual(json.dumps(self.app.state.arkon.store.get_run("audit-1"), sort_keys=True), before)
        self.assertEqual(view["snapshotSha256"], stored.get("sha256"))

    def test_an_offline_configuration_snapshot_has_no_network_topology(self):
        from backend.arkon.configuration_evidence import PLATFORM_CONFIGURATION_FORMAT
        self.login()
        self.save([device("a", "10.1.0.2")], ident="audit-cfg", source="import", provenance={"format": PLATFORM_CONFIGURATION_FORMAT})
        response = self.client.get("/api/audits/audit-cfg/topology")
        self.assertEqual(response.status_code, 400)
        self.assertIn("topologiyasi shakllanmaydi", response.json()["detail"])

    def test_a_damaged_stored_result_is_a_clear_error_not_a_server_error(self):
        from unittest import mock
        self.login()
        self.save([device("a", "10.1.0.2")])
        for error in (TypeError("x"), AttributeError("x"), KeyError("x"), ValueError("x")):
            with mock.patch("backend.arkon.api.build_topology", side_effect=error):
                response = self.client.get("/api/audits/audit-1/topology")
            self.assertEqual(response.status_code, 400, response.text)
            self.assertIn("shikastlangan", response.json()["detail"])
        self.assertEqual(self.client.get("/api/audits/audit-1/topology").status_code, 200)

    def test_the_response_carries_no_credentials(self):
        self.login()
        secret = "S3cret-Passw0rd-xyz"
        self.save([device("a", "10.1.0.2", "sw-a", checks=[lldp("sw-b")])], configuration={"credentials": {"password": secret}})
        text = self.client.get("/api/audits/audit-1/topology").text
        self.assertNotIn(secret, text)


if __name__ == "__main__":
    unittest.main()
