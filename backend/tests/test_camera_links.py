"""CAM-08, CAM-10 and CAM-12: relations between the devices of one audit, derived from recorder-reported receivers."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from backend.arkon.analysis import enrich
from backend.arkon.camera_links import apply_camera_links
from backend.arkon.network import check, evidence
from backend.arkon.storage import Store
from backend.tests import onvif_fixtures as fx
from backend.tests.test_onvif_extended import collect

NVR_IP, CAMERA_IP = "10.0.0.2", "10.0.0.5"


def recorder_spec(*receivers):
    spec = fx.recorder(len(receivers))
    spec["receivers"] = [{"token": f"rx{index}", "uri": uri, "mode": "AlwaysConnect", "state": state} for index, (uri, state) in enumerate(receivers, 1)]
    return spec


def device(ip, spec, **fields):
    result, _state = collect(spec)
    return {"id": f"device-{ip}", "name": ip, "ip": ip, "checks": result["checks"], "findings": [], "responsive": True, "status": "checked",
            "category": "camera", "inventory": result["inventory"], **fields}


def snapshot(*devices, source="network", demo=False):
    return {"auditId": "AUD-TEST", "source": source, "demo": demo, "devices": list(devices), "findings": [], "coverage": {"planned": len(devices)}}


def by_id(item):
    return {control["id"]: control for control in item["checks"]}


class LinkTests(unittest.TestCase):
    def pair(self, state="Connected", uri=f"rtsp://{CAMERA_IP}:554/stream", **camera_fields):
        nvr = device(NVR_IP, recorder_spec((uri, state)))
        camera = device(CAMERA_IP, fx.device(), **camera_fields)
        result = snapshot(nvr, camera)
        apply_camera_links(result)
        return result, by_id(result["devices"][0]), by_id(result["devices"][1])

    def test_a_receiver_source_that_is_an_audited_camera_links_both_devices(self):
        result, nvr, camera = self.pair()
        self.assertEqual(nvr["CAM-08"]["outcome"], "observed")
        self.assertEqual(nvr["CAM-08"]["evidence"]["details"]["linkedAuditedAddresses"], [CAMERA_IP])
        self.assertEqual(camera["CAM-08"]["evidence"]["details"]["recorders"], [NVR_IP])
        self.assertEqual((camera["CAM-10"]["outcome"], result["findings"]), ("pass", []))
        self.assertEqual(camera["CAM-08"]["evidence"]["details"]["sources"][0]["checkId"], "ONVIF-RECEIVERS")

    def test_a_disconnected_receiver_of_a_responding_camera_is_a_tentative_low_finding(self):
        result, _nvr, camera = self.pair("NotConnected")
        self.assertEqual(camera["CAM-10"]["outcome"], "finding")
        record, = result["findings"]
        self.assertEqual((record["checkId"], record["severity"], record["confidence"], record["deviceId"]), ("CAM-10", "Past", "tentative", f"device-{CAMERA_IP}"))
        self.assertIn("bir tomonlama", camera["CAM-10"]["reason"])

    def test_both_sides_failing_is_a_medium_finding(self):
        result, _nvr, camera = self.pair("NotConnected", responsive=False, status="unreachable")
        self.assertEqual(camera["CAM-10"]["outcome"], "finding")
        self.assertEqual((result["findings"][0]["severity"], result["findings"][0]["confidence"]), ("O‘rta", "confirmed"))

    def test_conflicting_or_unclear_states_are_never_a_pass_or_a_finding(self):
        result, _nvr, camera = self.pair("Connected", responsive=False, status="unreachable")
        self.assertEqual((camera["CAM-10"]["outcome"], result["findings"]), ("observed", []))
        for state in ("Connecting", "Unknown", "Whatever"):
            result, _nvr, camera = self.pair(state)
            self.assertEqual((camera["CAM-10"]["outcome"], result["findings"]), ("not_checked", []), state)

    def test_sources_outside_the_audit_are_counted_and_never_resolved_or_contacted(self):
        nvr = device(NVR_IP, recorder_spec(("rtsp://10.9.9.9/a", "Connected"), ("rtsp://camera.example.invalid/b", "Connected"), (f"rtsp://{NVR_IP}/self", "Connected"), ("file:///etc/passwd", "Connected")))
        result = snapshot(nvr)
        apply_camera_links(result)
        details = by_id(result["devices"][0])["CAM-08"]["evidence"]["details"]
        self.assertEqual((details["linkedAuditedAddresses"], details["outsideAudit"], details["selfReferences"], details["unreadableSources"]), ([], 2, 1, 1))
        self.assertEqual(details["outsideAudit"] + details["selfReferences"] + details["unreadableSources"], details["channels"])

    def test_a_camera_nobody_listed_is_not_checked_not_unlinked(self):
        camera = device(CAMERA_IP, fx.device())
        result = snapshot(camera)
        apply_camera_links(result)
        self.assertIn("NVR yo‘q", by_id(result["devices"][0])["CAM-08"]["reason"])
        other = device(NVR_IP, recorder_spec(("rtsp://10.9.9.9/a", "Connected")))
        result = snapshot(device(CAMERA_IP, fx.device()), other)
        apply_camera_links(result)
        item = by_id(result["devices"][0])["CAM-08"]
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("hisoblanmadi", item["reason"])
        self.assertNotIn("CAM-10", by_id(result["devices"][0]))

    def test_it_is_idempotent_and_leaves_imported_demo_and_non_camera_snapshots_alone(self):
        result, *_ = self.pair()
        count = sum(len(item["checks"]) for item in result["devices"])
        apply_camera_links(result)
        self.assertEqual(sum(len(item["checks"]) for item in result["devices"]), count)
        for source, demo in (("import", False), ("network", True)):
            untouched = snapshot(device(NVR_IP, recorder_spec((f"rtsp://{CAMERA_IP}/s", "Connected"))), source=source, demo=demo)
            before = deepcopy(untouched)
            apply_camera_links(untouched)
            self.assertEqual(untouched, before)
        plain = snapshot({"id": "x", "ip": "10.0.0.9", "name": "x", "checks": [check("TCP-80", "TCP", "observed")], "findings": []})
        apply_camera_links(plain)
        self.assertEqual(plain["devices"][0]["checks"][0]["id"], "TCP-80")
        self.assertEqual(len(plain["devices"][0]["checks"]), 1)

    def test_an_incomplete_receiver_list_is_reported_as_incomplete(self):
        spec = recorder_spec((f"rtsp://{CAMERA_IP}/s", "Connected"))
        spec["drop"] = {"GetReceiverState"}
        nvr = device(NVR_IP, spec)
        result = snapshot(nvr, device(CAMERA_IP, fx.device()))
        apply_camera_links(result)
        details = by_id(result["devices"][0])["CAM-08"]["evidence"]["details"]
        self.assertFalse(details["complete"])
        self.assertEqual(by_id(result["devices"][1])["CAM-10"]["outcome"], "not_checked")

    def test_a_repeated_receiver_token_gives_no_state_and_no_finding_for_any_camera(self):
        spec = recorder_spec((f"rtsp://{CAMERA_IP}/a", "NotConnected"), ("rtsp://10.0.0.6/b", "Connected"))
        spec["receivers"][1]["token"] = spec["receivers"][0]["token"]
        result = snapshot(device(NVR_IP, spec), device(CAMERA_IP, fx.device()), device("10.0.0.6", fx.device()))
        apply_camera_links(result)
        self.assertEqual(result["findings"], [])
        for index in (1, 2):
            self.assertEqual(by_id(result["devices"][index])["CAM-10"]["outcome"], "not_checked")
        self.assertFalse(by_id(result["devices"][0])["CAM-08"]["evidence"]["details"]["complete"])

    def test_a_never_connect_receiver_that_is_not_connected_is_not_a_camera_fault(self):
        spec = recorder_spec((f"rtsp://{CAMERA_IP}/a", "NotConnected"))
        spec["receivers"][0]["mode"] = "NeverConnect"
        result = snapshot(device(NVR_IP, spec), device(CAMERA_IP, fx.device()))
        apply_camera_links(result)
        camera = by_id(result["devices"][1])
        self.assertEqual((camera["CAM-10"]["outcome"], result["findings"]), ("not_checked", []))
        self.assertIn("NeverConnect", camera["CAM-10"]["reason"])
        self.assertEqual(camera["CAM-08"]["outcome"], "observed")

    def test_a_connected_camera_stays_a_pass_when_another_recorder_keeps_it_as_never_connect(self):
        first = device(NVR_IP, recorder_spec((f"rtsp://{CAMERA_IP}/a", "Connected")))
        spare = recorder_spec((f"rtsp://{CAMERA_IP}/b", "NotConnected"))
        spare["receivers"][0]["mode"] = "NeverConnect"
        result = snapshot(first, device("10.0.0.3", spare), device(CAMERA_IP, fx.device()))
        apply_camera_links(result)
        self.assertEqual((by_id(result["devices"][2])["CAM-10"]["outcome"], result["findings"]), ("pass", []))

    def test_damaged_receiver_evidence_stops_nothing(self):
        nvr = device(NVR_IP, recorder_spec((f"rtsp://{CAMERA_IP}/s", "Connected")))
        next(item for item in nvr["checks"] if item["id"] == "ONVIF-RECEIVERS")["evidence"]["details"]["response"]["receivers"] = [None]
        result = snapshot(nvr, device(CAMERA_IP, fx.device()))
        apply_camera_links(result)
        self.assertNotIn("CAM-08", by_id(result["devices"][0]))
        self.assertEqual(by_id(result["devices"][1])["CAM-08"]["outcome"], "not_checked")

    def test_enrich_applies_the_links_on_a_copy_and_counts_them(self):
        stored = snapshot(device(NVR_IP, recorder_spec((f"rtsp://{CAMERA_IP}/s", "NotConnected"))), device(CAMERA_IP, fx.device()))
        before = deepcopy(stored)
        result = enrich(stored, {})
        self.assertEqual(stored, before)
        self.assertEqual(by_id(result["devices"][1])["CAM-10"]["outcome"], "finding")
        self.assertTrue(any(item["checkId"] == "CAM-10" and "contextRisk" in item for item in result["findings"]))
        self.assertGreaterEqual(result["checkMetrics"]["planned"], sum(len(item["checks"]) for item in stored["devices"]) + 3)


class SavedAuditTests(unittest.TestCase):
    """SEC-20 must not change what an audit means: a saved audit gives the same CAM-08/CAM-10 answer as the live one (the ONVIF ``token`` is an identifier, not a credential)."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.folder.name) / "data")
        self.addCleanup(self.folder.cleanup)
        self.addCleanup(self.store.close)

    def saved(self, *receivers, audit="AUD-TOKENS"):
        live = snapshot(device(NVR_IP, recorder_spec(*receivers)), device(CAMERA_IP, fx.device()))
        live["auditId"] = audit
        self.store.save_run(live, actor="test")
        return live, enrich(self.store.get_run(audit), {})

    def receiver_tokens(self, result):
        checks = by_id(result["devices"][0])
        return [row["token"] for row in checks["ONVIF-RECEIVERS"]["evidence"]["details"]["response"]["receivers"]]

    def test_a_disconnected_camera_stays_a_finding_after_the_audit_is_saved_and_read_again(self):
        live, loaded = self.saved((f"rtsp://{CAMERA_IP}:554/stream", "NotConnected"), ("rtsp://10.0.0.77:554/other", "Connected"))
        for result in (enrich(live, {}), loaded):
            camera = by_id(result["devices"][1])
            self.assertEqual(camera["CAM-10"]["outcome"], "finding")
            self.assertEqual([item["checkId"] for item in result["findings"] if item["checkId"] == "CAM-10"], ["CAM-10"])
        self.assertEqual(self.receiver_tokens(loaded), ["rx1", "rx2"], "the receiver ids are stored as they were read")
        self.assertEqual(by_id(loaded["devices"][0])["ONVIF-RECEIVERS"]["evidence"]["sha256"], by_id(live["devices"][0])["ONVIF-RECEIVERS"]["evidence"]["sha256"])

    def test_a_connected_camera_stays_a_pass_after_the_audit_is_saved_and_read_again(self):
        _live, loaded = self.saved((f"rtsp://{CAMERA_IP}:554/stream", "Connected"), ("rtsp://10.0.0.77:554/other", "NotConnected"), audit="AUD-TOKENS-OK")
        camera = by_id(loaded["devices"][1])
        self.assertEqual((camera["CAM-10"]["outcome"], [item for item in loaded["findings"] if item["checkId"] == "CAM-10"]), ("pass", []))
        self.assertEqual(by_id(loaded["devices"][0])["CAM-08"]["outcome"], "observed")

    def test_a_real_credential_in_the_same_record_is_still_removed(self):
        live = snapshot(device(NVR_IP, recorder_spec((f"rtsp://{CAMERA_IP}:554/stream", "Connected"))), device(CAMERA_IP, fx.device()))
        live["auditId"] = "AUD-TOKENS-SECRET"
        live["devices"][0]["connection"] = {"method": "onvif", "password": "Camera-Pw-4471", "token": "rx1", "accessToken": "Opaque-Access-4471"}
        live["devices"][0]["note"] = "Authorization: Bearer Opaque-Bearer-4471x"
        stored = json.dumps(self.store.save_run(live, actor="test"))
        for secret in ("Camera-Pw-4471", "Opaque-Access-4471", "Opaque-Bearer-4471x"):
            self.assertNotIn(secret, stored)
        self.assertEqual(self.store.get_run("AUD-TOKENS-SECRET")["devices"][0]["connection"]["token"], "rx1")


class SegmentationTests(unittest.TestCase):
    def net09(self, outcome, reason="fixture", **extra):
        item = check("NET-09", "Segmentatsiya", outcome, evidence("network_policy_facts", CAMERA_IP, {"ip": CAMERA_IP}), reason)
        item.update(extra)
        return item

    def test_cam12_follows_the_segmentation_control_of_a_camera_without_new_findings(self):
        for outcome in ("finding", "observed", "not_applicable", "not_checked"):
            camera = device(CAMERA_IP, fx.device())
            camera["checks"].append(self.net09(outcome, policyCriterion={"field": "segmentation"}))
            camera["findings"].append({"id": "f1", "checkId": "NET-09"})
            result = snapshot(camera)
            apply_camera_links(result)
            item = by_id(result["devices"][0])["CAM-12"]
            self.assertEqual(item["outcome"], outcome)
            self.assertEqual(item["evidence"]["details"]["relatedFindingIds"], ["f1"])
            self.assertEqual(result["findings"], [])
            self.assertIn("NET-09", item["reason"])

    def test_cam12_is_absent_for_devices_that_are_not_cameras_or_have_no_net09(self):
        plain = {"id": "x", "ip": "10.0.0.9", "name": "x", "checks": [self.net09("finding")], "findings": []}
        camera = device(CAMERA_IP, fx.device())
        result = snapshot(plain, camera)
        apply_camera_links(result)
        self.assertNotIn("CAM-12", by_id(result["devices"][0]))
        self.assertNotIn("CAM-12", by_id(result["devices"][1]))

    def test_cam12_never_exceeds_the_source_verdict(self):
        camera = device(CAMERA_IP, fx.device())
        camera["checks"].append(self.net09("surprise"))
        result = snapshot(camera)
        apply_camera_links(result)
        self.assertEqual(by_id(result["devices"][0])["CAM-12"]["outcome"], "not_checked")


if __name__ == "__main__":
    unittest.main()
