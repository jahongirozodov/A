"""Offline Windows neighbor evidence and imported observation identity."""
import hashlib
import json
import unittest
from unittest.mock import patch

from arkon.imports import parse_import


class NeighborImportTests(unittest.TestCase):
    def test_windows_neighbor_csv_keeps_scoped_evidence_without_network_requests(self):
        blob = (
            '\ufeff#TYPE Microsoft.Management.Infrastructure.CimInstance#ROOT/StandardCimv2/MSFT_NetNeighbor\r\n'
            '"InterfaceIndex","IPAddress","LinkLayerAddress","State","Ports","Status"\r\n'
            '"17","192.0.2.14","02-00-5E-10-00-01","Stale","443","up"\r\n'
            '"20","2001:db8::8","02-00-5E-10-00-02","Reachable","80","up"\r\n'
            '"17","203.0.113.9","02-00-5E-10-00-03","Reachable","22","up"\r\n'
        ).encode("utf-8")
        network_attempt = AssertionError("An offline import must not request host information")
        with (
            patch("socket.getaddrinfo", side_effect=network_attempt),
            patch("socket.socket.connect", side_effect=network_attempt),
            patch("socket.socket.sendto", side_effect=network_attempt),
            patch("subprocess.Popen", side_effect=network_attempt),
        ):
            run = parse_import("neighbors.csv", blob, "192.0.2.0/24, 2001:db8::/64")

        digest = hashlib.sha256(blob).hexdigest()
        self.assertEqual(run["source"], "import")
        self.assertFalse(run["networkRequests"])
        self.assertFalse(run["coverageComplete"])
        self.assertEqual(run["coverage"]["checked"], 0)
        self.assertEqual(run["findings"], [])
        self.assertEqual(run["provenance"]["sha256"], digest)
        self.assertEqual(run["provenance"].get("format"), "windows_neighbor_csv")
        self.assertEqual(run["importSummary"]["outOfScope"], 1)
        self.assertEqual([device["ip"] for device in run["devices"]], ["192.0.2.14", "2001:db8::8"])
        for device, mac, state, interface, row in zip(
            run["devices"], ["02:00:5e:10:00:01", "02:00:5e:10:00:02"],
            ["Stale", "Reachable"], [17, 20], [1, 2], strict=True,
        ):
            self.assertEqual(device["mac"].lower(), mac)
            self.assertEqual(device["status"], "limited")
            self.assertEqual(device["services"], [])
            self.assertEqual(device["checks"], [])
            self.assertEqual(device["provenance"], {
                "filename": "neighbors.csv",
                "sha256": digest,
                "row": row,
                "verifiedByScanner": False,
                "format": "windows_neighbor_csv",
                "neighborState": state,
                "interfaceIndex": interface,
                "observations": [{"row": row, "neighborState": state, "interfaceIndex": interface}],
            })

    def test_neighbor_import_rejects_incomplete_and_ambiguous_addresses(self):
        blob = (
            "InterfaceIndex,IPAddress,LinkLayerAddress,State\n"
            "17,192.0.2.14,02-00-5E-10-00-01,Incomplete\n"
            "17,192.0.2.15,,Stale\n"
            "17,192.0.2.16,00-00-00-00-00-00,Stale\n"
            "17,192.0.2.17,broken,Stale\n"
            "17,192.0.2.18,FF-FF-FF-FF-FF-FF,Permanent\n"
            "17,192.0.2.19,01-00-5E-10-00-01,Permanent\n"
            "17,fe80::5,02-00-5E-10-00-01,Reachable\n"
            "17,2001:db8::5%17,02-00-5E-10-00-01,Reachable\n"
            "17,127.0.0.1,02-00-5E-10-00-01,Reachable\n"
            "17,::ffff:127.0.0.1,02-00-5E-10-00-01,Reachable\n"
            "17,224.0.0.12,02-00-5E-10-00-01,Permanent\n"
            "outside,192.0.2.20,02-00-5E-10-00-01,Unknown\n"
            "4294967296,192.0.2.21,02-00-5E-10-00-01,<script>\n"
        ).encode()
        run = parse_import("neighbors.csv", blob)

        self.assertEqual(run["importSummary"]["invalid"], 11)
        self.assertEqual([error["row"] for error in run["importSummary"]["errors"]], list(range(1, 12)))
        device, untrusted_metadata = run["devices"]
        self.assertEqual(device["ip"], "192.0.2.20")
        self.assertEqual(device["status"], "limited")
        self.assertEqual(device["provenance"].get("neighborState"), "Unknown")
        self.assertNotIn("interfaceIndex", device["provenance"])
        self.assertNotIn("neighborState", untrusted_metadata["provenance"])
        self.assertNotIn("interfaceIndex", untrusted_metadata["provenance"])

    def test_neighbor_import_keeps_same_ip_with_different_mac_addresses(self):
        blob = (
            "IPAddress,LinkLayerAddress,State\n"
            "192.0.2.14,02-00-5E-10-00-01,Reachable\n"
            "192.0.2.14,02:00:5e:10:00:01,Stale\n"
            "192.0.2.14,02-00-5E-10-00-02,Reachable\n"
        ).encode()
        run = parse_import("neighbors.csv", blob)
        self.assertEqual(len(run["devices"]), 2)
        self.assertEqual([device["mac"].lower() for device in run["devices"]],
                         ["02:00:5e:10:00:01", "02:00:5e:10:00:02"])
        self.assertEqual(len({device["id"] for device in run["devices"]}), 2)
        self.assertEqual(run["importSummary"]["duplicates"], 1)
        self.assertEqual([device["provenance"]["row"] for device in run["devices"]], [1, 3])
        self.assertEqual(run["coverage"]["planned"], 1)
        self.assertEqual(run["coverage"]["discovered"], 2)

    def test_neighbor_duplicate_provenance_preserves_bounded_observations(self):
        rows = ["IPAddress,LinkLayerAddress,State,InterfaceIndex"]
        rows.extend(
            f"192.0.2.14,02-00-5E-10-00-01,{'Stale' if index % 2 else 'Reachable'},{index}"
            for index in range(1, 35)
        )
        run = parse_import("neighbors.csv", "\n".join(rows).encode())
        device, = run["devices"]
        provenance = device["provenance"]
        self.assertEqual(run["importSummary"]["duplicates"], 33)
        self.assertEqual(provenance["neighborState"], "Stale")
        self.assertEqual(provenance["interfaceIndex"], 1)
        self.assertEqual(len(provenance.get("observations", [])), 32)
        self.assertEqual(provenance["observations"][1], {"row": 2, "neighborState": "Reachable", "interfaceIndex": 2})
        self.assertEqual(provenance["observations"][31], {"row": 32, "neighborState": "Reachable", "interfaceIndex": 32})
        self.assertTrue(provenance["observationsTruncated"])

    def test_general_import_keeps_services_and_findings_with_their_observation(self):
        blob = json.dumps({
            "devices": [
                {"ip": "192.0.2.14", "mac": "02-00-5E-10-00-01", "ports": [443],
                 "findings": [{"title": "Same finding"}]},
                {"ip": "192.0.2.14", "mac": "02:00:5e:10:00:01", "ports": [80],
                 "findings": [{"title": "Follow-up"}]},
                {"ip": "192.0.2.14", "mac": "02-00-5E-10-00-02", "ports": [22],
                 "findings": [{"title": "Same finding"}]},
                {"ip": "192.0.2.14", "ports": [53], "findings": [{"title": "MAC unavailable"}]},
                {"ip": "192.0.2.14", "mac": "bogus", "ports": [8080]},
                {"ip": "192.0.2.15", "ports": [2049]},
            ],
            "findings": [
                {"ip": "192.0.2.14", "title": "Ambiguous"},
                {"ip": "192.0.2.15", "title": "Unique"},
            ],
        }).encode()
        run = parse_import("inventory.json", blob, "192.0.2.0/24")

        self.assertEqual(len(run["devices"]), 4)
        first, second, provisional, unique = run["devices"]
        self.assertEqual(len({device["id"] for device in run["devices"]}), 4)
        self.assertEqual(provisional["id"], "asset-4edb6deb0e8311bfd8ee")
        self.assertIsNone(provisional["mac"])
        self.assertEqual(run["importSummary"]["duplicates"], 1)
        self.assertEqual(run["importSummary"]["invalid"], 1)
        self.assertEqual(run["importSummary"]["errors"][0]["row"], 5)
        for device, ports, titles in (
            (first, {443, 80}, ["Same finding", "Follow-up"]),
            (second, {22}, ["Same finding"]),
            (provisional, {53}, ["MAC unavailable"]),
            (unique, {2049}, ["Unique"]),
        ):
            self.assertEqual({service["port"] for service in device["services"]}, ports)
            self.assertEqual([finding["title"] for finding in device["findings"]], titles)
            self.assertTrue(all(finding["deviceId"] == device["id"] for finding in device["findings"]))
        self.assertEqual([finding["provenance"]["row"] for finding in first["findings"]], [1, 2])
        self.assertEqual(len({finding["id"] for finding in run["findings"]}), 5)

    def test_top_level_finding_matches_a_unique_canonical_address(self):
        blob = b'{"devices":[{"ip":"2001:db8::15"}],"findings":[{"ip":"2001:0db8:0::15","title":"Finding"}]}'
        run = parse_import("inventory.json", blob)
        self.assertEqual(len(run["findings"]), 1)
        self.assertEqual(run["findings"][0]["ip"], "2001:db8::15")
        self.assertEqual(run["findings"][0]["deviceId"], run["devices"][0]["id"])

    def test_explicit_finding_identity_cannot_fall_back_to_unrelated_same_ip(self):
        blob = json.dumps({
            "devices": [
                {"id": "export-a", "ip": "192.0.2.14", "mac": "02:00:5e:10:00:01"},
                {"id": "export-b", "ip": "203.0.113.14", "mac": "02:00:5e:10:00:02"},
            ],
            "findings": [
                {"ip": "192.0.2.14", "deviceId": "export-b", "title": "Filtered source"},
                {"ip": "192.0.2.14", "deviceId": "absent", "title": "Missing source"},
                {"ip": "192.0.2.14", "deviceMacAddress": "02-00-5E-10-00-02", "title": "Different MAC"},
                {"ip": "192.0.2.14", "deviceMacAddress": "bogus", "title": "Invalid MAC"},
                {"ip": "192.0.2.14", "mac": "02-00-5E-10-00-01",
                 "MAC Address": "02-00-5E-10-00-02", "title": "Contradictory MAC aliases"},
                {"ip": "192.0.2.14", "deviceId": "export-a", "title": "Original source"},
                {"ip": "192.0.2.14", "mac": "02-00-5E-10-00-01", "title": "Original MAC"},
                {"ip": "192.0.2.14", "title": "IP only"},
            ],
        }).encode()
        run = parse_import("inventory.json", blob, "192.0.2.0/24")
        self.assertEqual(run["importSummary"]["outOfScope"], 1)
        self.assertEqual([finding["title"] for finding in run["findings"]],
                         ["Original source", "Original MAC", "IP only"])

    def test_declared_source_id_takes_priority_over_generated_id_on_collision(self):
        generated_id = "asset-4edb6deb0e8311bfd8ee"
        for conflicting_row, error_count, filtered_count in (
            ({"ip": "192.0.2.14", "mac": "bogus"}, 1, 0),
            ({"ip": "203.0.113.14"}, 0, 1),
            ({"ip": "192.0.2.15"}, 0, 0),
        ):
            with self.subTest(conflicting_row=conflicting_row):
                blob = json.dumps({
                    "devices": [{"ip": "192.0.2.14"}, {**conflicting_row, "id": generated_id}],
                    "findings": [
                        {"ip": "192.0.2.14", "deviceId": generated_id, "title": "Claimed source"},
                        {"ip": "192.0.2.14", "title": "IP only"},
                    ],
                }).encode()
                run = parse_import("inventory.json", blob, "192.0.2.0/24")
                self.assertEqual(run["importSummary"]["invalid"], error_count)
                self.assertEqual(run["importSummary"]["outOfScope"], filtered_count)
                self.assertEqual(run["devices"][0]["id"], generated_id)
                self.assertEqual([finding["title"] for finding in run["findings"]], ["IP only"])

    def test_explicit_identity_disambiguates_shared_ips_and_child_cannot_retarget(self):
        run = parse_import("export.json", json.dumps({
            "devices": [
                {"id": "export-a", "ip": "192.0.2.14", "mac": "02:00:5e:10:00:01", "findings": [
                    {"ip": "203.0.113.14", "title": "Wrong IP"},
                    {"deviceId": "export-b", "title": "Wrong source"},
                    {"deviceMac": "02-00-5E-10-00-02", "title": "Wrong MAC"},
                    {"deviceId": "export-a", "title": "Matching child"},
                ]},
                {"id": "alias-a", "ip": "192.0.2.14", "mac": "02-00-5E-10-00-01"},
                {"id": "export-b", "ip": "192.0.2.14", "mac": "02:00:5e:10:00:02"},
            ],
            "findings": [
                {"ip": "192.0.2.14", "deviceId": "export-b", "title": "Source B"},
                {"deviceId": "alias-a", "title": "Second source ID for A"},
                {"ip": "192.0.2.14", "macAddress": "02-00-5E-10-00-02", "title": "MAC B"},
                {"ip": "192.0.2.14", "deviceId": "export-a",
                 "macAddress": "02-00-5E-10-00-02", "title": "Wrong combination"},
                {"ip": "192.0.2.14", "title": "Ambiguous IP only"},
            ],
        }).encode())
        first, second = run["devices"]
        self.assertEqual([finding["title"] for finding in first["findings"]],
                         ["Second source ID for A", "Matching child"])
        self.assertEqual([finding["title"] for finding in second["findings"]], ["Source B", "MAC B"])

        exported = json.dumps({"devices": [
            {**first, "id": "third-party-source-id", "findings": []}, {**second, "findings": []},
        ], "findings": [{"ip": first["ip"], "deviceId": first["id"], "title": "Canonical ID"}]}).encode()
        reimported = parse_import("export.json", exported)
        self.assertEqual([finding["title"] for finding in reimported["devices"][0]["findings"]], ["Canonical ID"])
