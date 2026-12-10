"""LAN-08: recognised CSV exports (AD computers, DHCP leases), refused address-less MAC tables, and JSON links that reach the topology as estimates only.
Everything is a made-up local file; no DNS, no connection, no audit is started."""
from __future__ import annotations

import base64
import json
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.arkon.api import create_app
from backend.arkon.imports import MAX_IMPORT_LINKS, parse_import
from backend.arkon.topology import build_topology

NO_NETWORK = AssertionError("An offline import must not touch the network or DNS")


def load(name, text, scope=None):
    blob = text.encode("utf-8") if isinstance(text, str) else text
    with patch("socket.getaddrinfo", side_effect=NO_NETWORK), patch("socket.socket.connect", side_effect=NO_NETWORK), patch("socket.socket.sendto", side_effect=NO_NETWORK), patch("subprocess.Popen", side_effect=NO_NETWORK):
        return parse_import(name, blob, scope)


AD = ('Name,DNSHostName,IPv4Address,OperatingSystem,OperatingSystemVersion,DistinguishedName,Enabled\r\n'
      'DC01,dc01.corp.example,192.0.2.10,Windows Server 2022 Standard,10.0 (20348),"CN=DC01,OU=Domain Controllers,DC=corp,DC=example",True\r\n'
      'WS-07,ws-07.corp.example,192.0.2.47,Windows 11 Pro,10.0 (22631),"CN=WS-07,OU=Workstations,DC=corp,DC=example",True\r\n')
DHCP = ('IPAddress,ClientId,HostName,AddressState,LeaseExpiryTime,ScopeId\r\n'
        '192.0.2.50,00-11-22-33-44-55,printer-2,Active,2026-12-20T10:00:00,192.0.2.0\r\n'
        '192.0.2.51,aa-bb-cc-dd-ee-ff,phone-9,InactiveReservation,,192.0.2.0\r\n')


class AdComputersTests(unittest.TestCase):
    def test_a_get_adcomputer_export_is_recognised_and_stays_an_import(self):
        run = load("computers.csv", AD)
        self.assertEqual((run["importSummary"]["kind"], run["provenance"]["importKind"]), ("ad_computers", "ad_computers"))
        self.assertIn("Active Directory", run["importSummary"]["kindLabel"])
        names = {device["ip"]: device for device in run["devices"]}
        self.assertEqual(names["192.0.2.10"]["name"], "dc01.corp.example")
        self.assertEqual((names["192.0.2.10"]["os"], names["192.0.2.10"]["version"]), ("Windows Server 2022 Standard", "10.0 (20348)"))
        for device in run["devices"]:
            self.assertEqual((device["source"], device["provenance"]["verifiedByScanner"], device["provenance"]["importKind"]), ("import", False, "ad_computers"))
            self.assertEqual((device["status"], device["checks"]), ("limited", []))
        self.assertFalse(run["networkRequests"])
        self.assertTrue(any("hozir tarmoqda ekanini" in text for text in run["limitations"]))

    def test_without_an_address_column_nothing_is_resolved_and_nothing_is_imported(self):
        text = "Name,DNSHostName,OperatingSystem,DistinguishedName\r\nDC01,dc01.corp.example,Windows Server 2022,\"CN=DC01,DC=corp\"\r\n"
        with self.assertRaises(ValueError) as caught:
            load("computers.csv", text)
        self.assertIn("Yaroqli qurilma topilmadi", str(caught.exception))

    def test_a_row_with_a_bad_address_is_counted_invalid_and_the_good_rows_stay(self):
        run = load("computers.csv", AD + 'BAD,bad.corp.example,not-an-ip,Windows 10,10.0,"CN=BAD,DC=corp",True\r\n')
        self.assertEqual((run["importSummary"]["imported"], run["importSummary"]["invalid"]), (2, 1))

    def test_the_scope_filter_still_applies(self):
        run = load("computers.csv", AD, "192.0.2.0/28")
        self.assertEqual(([device["ip"] for device in run["devices"]], run["importSummary"]["outOfScope"]), (["192.0.2.10"], 1))


class DhcpLeaseTests(unittest.TestCase):
    def test_a_lease_export_gives_the_mac_and_says_a_lease_is_not_presence(self):
        run = load("leases.csv", DHCP)
        self.assertEqual(run["importSummary"]["kind"], "dhcp_leases")
        by_ip = {device["ip"]: device for device in run["devices"]}
        self.assertEqual(by_ip["192.0.2.50"]["mac"], "00:11:22:33:44:55")
        self.assertEqual(by_ip["192.0.2.50"]["name"], "printer-2")
        self.assertEqual({device["status"] for device in run["devices"]}, {"limited"}, "an inactive lease is not marked unreachable or reachable either")
        self.assertTrue(any("isbotlamaydi" in text for text in run["limitations"]))
        self.assertFalse(run["coverageComplete"])

    def test_a_client_id_that_is_not_a_mac_is_an_invalid_row_not_a_guess(self):
        run = load("leases.csv", DHCP + '192.0.2.52,01:02:xyz,odd,Active,2026-12-20T10:00:00,192.0.2.0\r\n')
        self.assertEqual((run["importSummary"]["imported"], run["importSummary"]["invalid"]), (2, 1))
        self.assertIn("MAC", run["importSummary"]["errors"][0]["reason"])


class OtherCsvTests(unittest.TestCase):
    def test_a_generic_csv_has_no_kind_and_is_unchanged(self):
        run = load("hosts.csv", "ip,hostname,mac\r\n192.0.2.20,host-a,02:00:00:00:00:01\r\n")
        self.assertNotIn("kind", run["importSummary"])
        self.assertNotIn("importKind", run["provenance"])
        self.assertNotIn("links", run["importSummary"])
        self.assertNotIn("links", run)

    def test_a_windows_neighbour_export_keeps_its_own_format(self):
        run = load("neighbors.csv", "IPAddress,LinkLayerAddress,State,InterfaceIndex\r\n192.0.2.7,02-10-20-30-40-50,Stale,8\r\n")
        self.assertEqual(run["provenance"]["format"], "windows_neighbor_csv")
        self.assertNotIn("kind", run["importSummary"])

    def test_a_ip_and_mac_arp_table_is_just_a_generic_csv(self):
        run = load("arp.csv", "IP Address,MAC Address,Interface\r\n192.0.2.31,02:00:00:00:00:31,Vlan10\r\n")
        self.assertEqual((run["importSummary"]["imported"], run["devices"][0]["mac"]), (1, "02:00:00:00:00:31"))

    def test_a_switch_mac_table_without_addresses_is_refused_with_the_reason(self):
        for text in ("MAC Address,VLAN,Port,Type\r\n0200.0000.0001,10,Gi0/1,DYNAMIC\r\n", "mac,vlan,interface\r\n02:00:00:00:00:01,10,Gi0/2\r\n"):
            with self.assertRaises(ValueError) as caught:
                load("mac-table.csv", text)
            self.assertIn("IP manzil yo‘q", str(caught.exception))
            self.assertIn("so‘rovi yuborilmaydi", str(caught.exception))

    def test_a_mac_table_that_also_has_an_ip_column_is_not_refused(self):
        run = load("mac-table.csv", "MAC Address,VLAN,Interface,IP Address\r\n02:00:00:00:00:01,10,Gi0/1,192.0.2.5\r\n")
        self.assertEqual(run["importSummary"]["imported"], 1)


DEVICES = [{"id": "sw-1", "ip": "192.0.2.1", "name": "sw-core", "type": "Switch"}, {"id": "sw-2", "ip": "192.0.2.2", "name": "sw-access", "type": "Switch"},
           {"id": "cam-1", "ip": "192.0.2.21", "name": "cam-lobby", "type": "IP kamera"}, {"ip": "192.0.2.30", "name": "nas"}]


def links_import(links, devices=DEVICES):
    return load("lab.json", json.dumps({"devices": devices, "links": links}))


class DeclaredLinkTests(unittest.TestCase):
    def test_links_resolve_by_address_or_by_declared_id_and_nothing_else(self):
        run = links_import([{"from": "192.0.2.1", "to": "192.0.2.2", "portA": "Gi0/24", "portB": "Gi0/1"}, {"from": "sw-2", "to": "cam-1"}, {"from": "192.0.2.30", "to": "sw-1", "portB": 7}])
        by_ip = {device["ip"]: device["id"] for device in run["devices"]}
        self.assertEqual(len(run["links"]), 3)
        first = run["links"][0]
        self.assertEqual((first["a"], first["b"], first["portA"], first["portB"], first["source"]), (by_ip["192.0.2.1"], by_ip["192.0.2.2"], "Gi0/24", "Gi0/1", "import"))
        self.assertEqual((run["links"][1]["a"], run["links"][1]["b"]), (by_ip["192.0.2.2"], by_ip["192.0.2.21"]))
        self.assertEqual(run["links"][2]["portB"], "7")
        self.assertEqual(run["importSummary"]["links"], {"declared": 3, "imported": 3, "unresolved": 0, "duplicates": 0, "truncated": False})
        self.assertEqual(len(run["devices"]), 4, "a link never creates a device")
        self.assertTrue(any("operator bayonoti" in text for text in run["limitations"]))

    def test_unknown_ambiguous_self_and_damaged_links_are_counted_and_dropped(self):
        devices = DEVICES + [{"ip": "192.0.2.40", "mac": "02:00:00:00:00:40", "name": "twin-a"}, {"ip": "192.0.2.40", "mac": "02:00:00:00:00:41", "name": "twin-b"}]
        run = links_import([{"from": "192.0.2.1", "to": "10.9.9.9"}, {"from": "192.0.2.1", "to": "192.0.2.1"}, {"from": "192.0.2.1", "to": "192.0.2.40"}, {"from": "nobody", "to": "sw-1"},
                            {"from": "sw-1"}, {"to": "sw-1"}, "x", None, 5, {"from": 7, "to": "sw-1"}, {"from": "192.0.2.1", "to": "sw-2"}, {"from": "sw-2", "to": "sw-1"}], devices)
        self.assertEqual(len(run["links"]), 1)
        self.assertEqual(run["importSummary"]["links"], {"declared": 12, "imported": 1, "unresolved": 10, "duplicates": 1, "truncated": False})

    def test_the_number_of_links_is_capped_and_says_so(self):
        devices = [{"ip": f"10.0.{i // 250}.{i % 250 + 1}", "name": f"h{i}"} for i in range(1200)]
        links = [{"from": devices[i]["ip"], "to": devices[i + 1]["ip"]} for i in range(MAX_IMPORT_LINKS + 20)]
        run = links_import(links, devices)
        self.assertEqual((len(run["links"]), run["importSummary"]["links"]["truncated"]), (MAX_IMPORT_LINKS, True))

    def test_links_that_are_not_a_list_are_refused(self):
        for bad in ("a-b", {"from": "a"}, 7):
            with self.assertRaises(ValueError):
                links_import(bad)

    def test_a_json_without_links_has_no_link_fields(self):
        run = load("lab.json", json.dumps({"devices": DEVICES}))
        self.assertNotIn("links", run)
        self.assertNotIn("links", run["importSummary"])

    def test_the_topology_shows_them_only_as_estimates_the_operator_declared(self):
        run = links_import([{"from": "192.0.2.1", "to": "192.0.2.2", "portA": "Gi0/24"}])
        view = build_topology(run)
        self.assertEqual([(link["kind"], link["basis"], link["source"]) for link in view["links"] if link["basis"] == "import_declared"], [("estimated", "import_declared", "import")])
        self.assertEqual([link["kind"] for link in view["links"]], ["estimated"], "no physical or confirmed link comes out of an import")
        self.assertEqual(view["counts"]["links"].get("physical", 0), 0)

    def test_a_link_to_a_device_missing_from_the_snapshot_is_not_drawn(self):
        run = links_import([{"from": "192.0.2.1", "to": "192.0.2.2"}])
        run["links"][0]["b"] = "asset-does-not-exist"
        self.assertEqual(build_topology(run)["links"], [])


class ImportApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app(self.tmp.name, allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(lambda: self.client.__exit__(None, None, None))
        csrf = self.client.get("/api/bootstrap").json()["csrf"]
        made = self.client.post("/api/setup", json={"username": "admin", "password": "Test-password-42!"}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(made.status_code, 200, made.text)
        self.csrf = made.json()["csrf"]

    def post_import(self, name, text):
        payload = {"filename": name, "contentBase64": base64.b64encode(text.encode("utf-8")).decode("ascii")}
        with patch.object(self.app.state.arkon.engine, "start", side_effect=AssertionError("An audit was started by a file import")):
            return self.client.post("/api/import", json=payload, headers={"X-CSRF-Token": self.csrf})

    def test_declared_links_survive_saving_and_reach_the_topology_as_estimates(self):
        reply = self.post_import("lab.json", json.dumps({"devices": DEVICES, "links": [{"from": "192.0.2.1", "to": "192.0.2.2", "portA": "Gi0/24"}, {"from": "192.0.2.1", "to": "10.9.9.9"}]}))
        self.assertEqual(reply.status_code, 200, reply.text)
        run = reply.json()
        self.assertEqual(len(run["links"]), 1)
        topology = self.client.get(f"/api/audits/{run['auditId']}/topology")
        self.assertEqual(topology.status_code, 200, topology.text)
        links = topology.json()["links"]
        self.assertEqual([(link["kind"], link["basis"]) for link in links], [("estimated", "import_declared")])
        self.assertEqual(self.client.get(f"/api/audits/{run['auditId']}").json()["links"], run["links"], "the stored snapshot keeps exactly what the import declared")

    def test_a_recognised_csv_kind_reaches_the_inventory_as_an_import_and_never_as_a_live_observation(self):
        reply = self.post_import("leases.csv", DHCP)
        self.assertEqual(reply.status_code, 200, reply.text)
        items = self.client.get("/api/inventory").json()["items"]
        self.assertEqual({item["ip"] for item in items}, {"192.0.2.50", "192.0.2.51"})
        self.assertEqual({item["source"] for item in items}, {"import"})
        changes = self.client.get("/api/inventory/changes").json()
        self.assertEqual((changes["audits"], changes["rows"]), ([], []), "an import is never compared as a live audit")


if __name__ == "__main__":
    unittest.main()
