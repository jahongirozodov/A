"""Inventory history derived from saved audit observations."""
from __future__ import annotations

from hashlib import sha256
from tempfile import TemporaryDirectory
import unittest

from arkon.storage import Store


ADDRESS = "192.0.2.4"
MAC_A = "02:00:00:00:00:0a"
MAC_B = "02:00:00:00:00:0b"


def device(ip=ADDRESS, **details):
    return {"ip": ip, "status": "limited", **details}


class InventoryIdentityTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = Store(directory.name)
        self.addCleanup(self.store.close)

    def save(self, day, devices, **details):
        return self.store.save_run({
            "auditId": f"audit-{day}", "scope": "192.0.2.0/24", "source": "network",
            "complete": True, "resultStatus": "complete", "partial": False,
            "finishedAt": f"2026-01-{day:02}T00:00:00Z", "devices": devices, **details,
        })

    def test_same_ip_keeps_distinct_mac_histories_and_merges_format_variants(self):
        older = self.save(1, [device(id="snapshot-a-old", mac="02-00-00-00-00-0A", name="Original A")])
        self.save(2, [device(id="snapshot-b", mac=MAC_B, name="Device B")], source="import")
        self.save(3, [device(id="snapshot-a", mac=MAC_A, name="Device A")], source="import")

        assets = {row["mac"]: row for row in self.store.get_inventory()}
        self.assertEqual(set(assets), {MAC_A, MAC_B})
        first, second = assets[MAC_A], assets[MAC_B]
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(first["identityBasis"], "ip_mac")
        self.assertEqual(first["name"], "Device A")
        self.assertEqual(first.get("lastDeviceId"), "snapshot-a")
        self.assertEqual(first["firstSeen"], "2026-01-01T00:00:00Z")
        self.assertEqual(first["observationCount"], 2)
        self.assertEqual([event["auditId"] for event in first["history"]], ["audit-1", "audit-3"])
        self.assertEqual(second["name"], "Device B")
        self.assertEqual(second.get("lastDeviceId"), "snapshot-b")
        self.assertEqual(second["observationCount"], 1)
        self.assertEqual(second["history"][0]["source"], "import")
        self.assertEqual(self.store.get_run("audit-1"), older)

    def test_same_mac_at_different_ips_keeps_distinct_ids(self):
        self.save(1, [device(mac=MAC_A), device("192.0.2.5", mac=MAC_A)])
        assets = self.store.get_inventory()
        self.assertEqual([row["ip"] for row in assets], [ADDRESS, "192.0.2.5"])
        self.assertEqual([row.get("identityBasis") for row in assets], ["ip_mac", "ip_mac"])
        self.assertNotEqual(assets[0]["id"], assets[1]["id"])

    def test_missing_and_invalid_legacy_mac_observations_have_the_legacy_ip_id(self):
        self.save(1, [device(mac=MAC_A, name="MAC-backed observation")])
        self.save(2, [device(name="No MAC")])
        original = self.save(3, [device(mac="ff:ff:ff:ff:ff:ff", name="Invalid MAC")])

        assets = {row.get("identityBasis"): row for row in self.store.get_inventory()}
        self.assertEqual(set(assets), {"ip_only", "ip_mac"})
        provisional = assets["ip_only"]
        self.assertEqual(provisional["id"], "asset-" + sha256(ADDRESS.encode()).hexdigest()[:20])
        self.assertIsNone(provisional["mac"])
        self.assertEqual(provisional["observationCount"], 2)
        self.assertEqual(assets["ip_mac"]["name"], "MAC-backed observation")
        self.assertEqual(assets["ip_mac"]["lastAuditId"], "audit-1")
        self.assertEqual(assets["ip_mac"]["lifecycle"], "new")
        self.assertEqual(self.store.get_run("audit-3"), original)

    def test_complete_lookup_does_not_infer_absence_with_another_mac_at_same_ip(self):
        self.save(1, [device(mac=MAC_A)])
        self.save(2, [device(mac=MAC_B, responsive=True)])

        assets = {row["mac"]: row for row in self.store.get_inventory()}
        self.assertEqual({mac: row["lifecycle"] for mac, row in assets.items()}, {MAC_A: "new", MAC_B: "new"})

    def test_inconclusive_probe_does_not_create_observations_or_mark_absence(self):
        self.save(1, [device(mac=MAC_A)])
        self.save(2, [device(mac=MAC_A, responsive=False), device("192.0.2.5", responsive=False)])

        assets = self.store.get_inventory()
        self.assertEqual(len(assets), 1)
        asset = assets[0]
        self.assertEqual(asset["lifecycle"], "new")
        self.assertEqual(asset["observationCount"], 1)
        self.assertEqual(asset["lastAuditId"], "audit-1")

    def test_pinned_hostname_no_response_marks_absence_but_unrepresented_ip_stays_unknown(self):
        self.save(1, [device(mac=MAC_A), device("192.0.2.5", mac=MAC_B)])
        self.save(2, [device(status="unreachable", responsive=False)],
                  scope="saved.example, 192.0.2.5", configuration={"resolvedHostnames": {ADDRESS: "saved.example"}})

        assets = {row["ip"]: row for row in self.store.get_inventory()}
        self.assertEqual(assets[ADDRESS]["lifecycle"], "missing")
        self.assertEqual(assets["192.0.2.5"]["lifecycle"], "new")

    def test_numeric_cidr_does_not_mark_unscanned_network_address_missing(self):
        self.save(1, [device("192.0.2.0", mac=MAC_A)])
        self.save(2, [])

        asset, = self.store.get_inventory()
        self.assertEqual(asset["lifecycle"], "new")

    def test_import_partial_and_failed_runs_cannot_mark_absence(self):
        self.save(1, [device(mac=MAC_A)])
        no_response = [device(status="unreachable", responsive=False)]
        self.save(2, no_response, source="import")
        self.save(3, no_response, partial=True)
        self.save(4, no_response, resultStatus="failed")

        asset, = self.store.get_inventory()
        self.assertEqual(asset["lifecycle"], "new")
        self.assertEqual([event["auditId"] for event in asset["history"]], ["audit-1"])

    def test_passive_import_records_evidence_without_reappearing_until_network_response(self):
        self.save(1, [device(mac=MAC_A, responsive=True, source="network")])
        self.save(2, [device(status="unreachable", responsive=False)])
        missing, = self.store.get_inventory()
        self.assertEqual(missing["lifecycle"], "missing")

        self.save(3, [device(mac=MAC_A, source="import")], source="import")
        imported, = self.store.get_inventory()
        self.assertEqual(imported["lifecycle"], "missing")
        self.assertEqual(imported["observationNote"], missing["observationNote"])
        self.assertEqual(imported["lastSeen"], "2026-01-03T00:00:00Z")
        self.assertEqual(imported["lastAuditId"], "audit-3")
        self.assertEqual(imported["source"], "import")
        self.assertEqual(imported["observationCount"], 2)
        self.assertEqual(imported["history"][-1], {
            "auditId": "audit-3", "at": "2026-01-03T00:00:00Z", "state": "observed", "source": "import",
        })

        self.save(4, [device(mac=MAC_A, responsive=True, source="network")])
        reappeared, = self.store.get_inventory()
        self.assertEqual(reappeared["lifecycle"], "reappeared")
        self.assertNotIn("observationNote", reappeared)
        self.assertEqual(reappeared["history"][-1]["state"], "reappeared")
