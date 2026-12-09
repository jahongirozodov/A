"""Camera and recorder controls inside a real audit run: collection, controls, signed knowledge, policy and snapshot."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import io
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.arkon import __version__
from backend.arkon.analysis import compliance_for, enrich, validate_policy
from backend.arkon.device_lifecycle import compile_lifecycle
from backend.arkon.engine import AuditEngine, _camera_firmware_observations
from backend.arkon.knowledge import KnowledgeStore
from backend.arkon.reports import render_report
from backend.arkon.storage import canonical
from backend.tests import onvif_fixtures as fx
from backend.tests.test_engine import authorized, until
from backend.tests.test_onvif_extended import collect

PRODUCT = "Loopback Manufacturer CAM-1"
ADVISORY = {"id": "CVE-2026-2001", "product": PRODUCT, "evidenceKind": "camera-firmware", "severity": "high", "cvss": 8.1, "versions": ["2.4.1"]}
OTHER_VERSION = {**ADVISORY, "id": "CVE-2026-2002", "versions": ["9.9.9"]}
WEB_BANNER = {**ADVISORY, "id": "CVE-2026-2003", "evidenceKind": "web-banner"}
LIFECYCLE = {"kind": "lifecycle", "onvifManufacturer": "Loopback Manufacturer", "onvifModel": "CAM-1", "vendor": "Loopback", "model": "CAM-1",
             "minimumFirmware": "2.5.0", "endOfSupport": "2025-12-31", "source": "Fixture bulletin CAM-2026-01"}


def bundle(signer, records, schema, sequence=1):
    advisory = canonical(records)
    manifest = canonical({"schemaVersion": "1.0", "dataSchemaVersion": schema, "minAppVersion": __version__, "maxAppVersion": __version__,
                          "sequence": sequence, "createdAt": "2026-01-01T00:00:00Z", "files": {"advisories.json": hashlib.sha256(advisory).hexdigest()}})
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", manifest)
        archive.writestr("manifest.sig", signer.sign(manifest))
        archive.writestr("advisories.json", advisory)
    return stream.getvalue()


class FlowBase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.signer = Ed25519PrivateKey.generate()  # test-only key
        public = self.signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.store = KnowledgeStore(self.directory.name, public)
        self.engines = []
        self.sequence = 0
        self.addCleanup(lambda: [engine.shutdown() for engine in self.engines])

    def install(self, records, schema):
        self.sequence += 1
        self.store.install_bundle(bundle(self.signer, records, schema, self.sequence))
        return self.store.pin()[1]

    def audit(self, spec=None, catalogue=None, **options):
        result, state = collect(spec or fx.device())
        engine = AuditEngine(credential_lookup=lambda _id: {"scope": ["127.0.0.1"], "protocol": "onvif"})
        self.engines.append(engine)
        with patch("backend.arkon.engine.collect_for_host", return_value=result):
            engine.start(authorized(ports=[65534], credentialIds=["cred"], concurrency=1),
                         knowledge_matcher=catalogue.match_inventory if catalogue else None,
                         camera_lifecycle_lookup=catalogue.onvif_lifecycle_for if catalogue else None, **options)
            snapshot = until(engine, timeout=10)
        return snapshot, snapshot["devices"][0], state


def by_id(device):
    return {item["id"]: item for item in device["checks"]}


class AuditFlowTests(FlowBase):
    def test_a_camera_audit_stores_the_controls_findings_and_type(self):
        snapshot, device, _state = self.audit(fx.device(streams={"p1": "rtsp://127.0.0.1/live"}))
        checks = by_id(device)
        for identifier in ("CAM-01", "CAM-02", "CAM-03", "CAM-04", "CAM-05", "CAM-06", "CAM-07", "CAM-09", "CAM-11", "CAM-13", "CAM-14", "CAM-15", "CAM-16",
                           "CAM-17", "CAM-19", "CAM-20", "CAM-21", "CAM-22", "CAM-23"):
            self.assertIn(identifier, checks, identifier)
        self.assertEqual((device["category"], device["type"], device["vendor"]), ("camera", "Kamera", "Loopback Manufacturer"))
        self.assertEqual(checks["CAM-07"]["outcome"], "finding")
        self.assertTrue(any(item["checkId"] == "CAM-07" and item["deviceId"] == device["id"] for item in snapshot["findings"]))
        self.assertEqual(snapshot["devices"][0]["inventory"]["deviceRole"], "camera")

    def test_a_recorder_audit_is_typed_and_has_channel_controls(self):
        _snapshot, device, _state = self.audit(fx.recorder(2))
        self.assertEqual((device["category"], device["type"]), ("camera", "NVR / DVR"))
        self.assertEqual(by_id(device)["CAM-09"]["outcome"], "pass")
        self.assertEqual(by_id(device)["CAM-02"]["outcome"], "observed")

    def test_without_onvif_evidence_no_camera_control_exists(self):
        engine = AuditEngine()
        self.engines.append(engine)
        engine.start(authorized(ports=[65534]))
        device = until(engine)["devices"][0]
        self.assertFalse([item for item in device["checks"] if item["id"].startswith("CAM-")])

    def test_the_audit_snapshot_holds_no_credential_text(self):
        snapshot, _device, state = self.audit(fx.recorder(2))
        text = repr(snapshot)
        for forbidden in ("ONVIF-LOCAL-PASSWORD", "do-not-export", "UsernameToken"):
            self.assertNotIn(forbidden, text)
        self.assertFalse(state["plaintextPasswordReceived"])


class SurfacingTests(FlowBase):
    """The generic compliance and report paths show camera controls without any camera-specific code."""

    def test_the_compliance_matrix_reads_camera_controls_by_their_check_id(self):
        snapshot, device, _state = self.audit(fx.device(streams={"p1": "rtsp://127.0.0.1/live"}))
        specification = {"version": 1, "requirements": [
            {"id": "R-STREAM", "title": "Video oqim himoyasi", "checkIds": ["CAM-07"], "deviceIds": [device["id"]]},
            {"id": "R-LIVE-LOG", "title": "Xavfsizlik jurnali", "checkIds": ["CAM-16"], "deviceIds": [device["id"]]},
            {"id": "R-ABSENT", "title": "Mavjud bo‘lmagan band", "checkIds": ["CAM-99"], "deviceIds": [device["id"]]}]}
        result = {item["id"]: item["status"] for item in compliance_for(enrich(snapshot, {}), specification)["requirements"]}
        self.assertEqual(result, {"R-STREAM": "finding", "R-LIVE-LOG": "not_checked", "R-ABSENT": "not_checked"})

    def test_reports_carry_camera_findings_and_unknown_controls_without_secrets(self):
        snapshot, _device, _state = self.audit(fx.device(streams={"p1": "rtsp://127.0.0.1/live"}))
        enriched = enrich(snapshot, {})
        for fmt in ("json", "html", "csv"):
            content, _mime, _name = render_report(enriched, fmt, {})
            text = content.decode("utf-8")
            self.assertIn("CAM-07", text, fmt)
            for forbidden in ("ONVIF-LOCAL-PASSWORD", "do-not-export", "UsernameToken"):
                self.assertNotIn(forbidden, text, fmt)
        metrics = enriched["checkMetrics"]
        self.assertGreater(metrics["unknown"], 0)
        self.assertLess(metrics["compliant"], metrics["planned"])


class FirmwareCveTests(FlowBase):
    def test_exact_firmware_match_is_a_candidate_never_a_finding_or_pass(self):
        catalogue = self.install([ADVISORY, OTHER_VERSION, WEB_BANNER], "1.1")
        snapshot, device, _state = self.audit(catalogue=catalogue)
        item = by_id(device)["CAM-05"]
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("1 ta CVE nomzodi", item["reason"])
        self.assertEqual(item["evidence"]["details"]["confirmedVulnerabilities"], 0)
        candidate, = device["advisories"]
        self.assertEqual((candidate["advisoryId"], candidate["evidenceKind"], candidate["matchStatus"], candidate["confidence"]),
                         ("CVE-2026-2001", "camera-firmware", "candidate", "tentative"))
        self.assertEqual((candidate["observedProduct"], candidate["observedVersion"]), (PRODUCT, "2.4.1"))
        self.assertTrue(candidate["manualValidationRequired"])
        self.assertIn("ONVIF", candidate["limitation"])
        self.assertEqual(candidate["evidence"]["details"]["inventoryCheckId"], "ONVIF-DEVICE")
        self.assertEqual(candidate["evidence"]["details"]["inventoryEvidenceSha256"], by_id(device)["ONVIF-DEVICE"]["evidence"]["sha256"])
        self.assertFalse([entry for entry in snapshot["findings"] if "CVE" in str(entry.get("checkId"))])

    def test_a_different_firmware_is_observed_without_candidates(self):
        catalogue = self.install([OTHER_VERSION], "1.1")
        _snapshot, device, _state = self.audit(catalogue=catalogue)
        item = by_id(device)["CAM-05"]
        self.assertEqual((item["outcome"], device["advisories"]), ("observed", []))
        self.assertIn("zaiflik yo‘qligini tasdiqlamaydi", item["reason"])

    def test_without_a_package_or_firmware_text_the_control_is_not_checked(self):
        _snapshot, device, _state = self.audit()
        self.assertEqual(by_id(device)["CAM-05"]["outcome"], "not_checked")
        catalogue = self.install([ADVISORY], "1.1")
        spec = fx.device()
        spec["info"]["FirmwareVersion"] = ""
        _snapshot, device, _state = self.audit(spec, catalogue)
        self.assertEqual((by_id(device)["CAM-05"]["outcome"], device["advisories"]), ("not_checked", []))

    def test_observations_need_all_three_plain_text_values_from_verified_evidence(self):
        result, _state = collect(fx.device())
        self.assertEqual([(item.product, item.version, item.kind) for item in _camera_firmware_observations(result["checks"])], [(PRODUCT, "2.4.1", "camera-firmware")])
        forged = deepcopy(result["checks"])
        next(item for item in forged if item["id"] == "ONVIF-DEVICE")["evidence"]["source"] = "import"
        self.assertEqual(_camera_firmware_observations(forged), [])
        for key, value in (("Model", ""), ("Manufacturer", "x�y"), ("FirmwareVersion", "9" * 200)):
            changed = deepcopy(result["checks"])
            next(item for item in changed if item["id"] == "ONVIF-DEVICE")["evidence"]["details"]["response"][key] = value
            self.assertEqual(_camera_firmware_observations(changed), [], key)

    def test_an_unknown_evidence_kind_is_still_refused(self):
        with self.assertRaises(ValueError):
            self.install([{**ADVISORY, "evidenceKind": "camera"}], "1.1")


class LifecycleFlowTests(FlowBase):
    def test_old_firmware_and_ended_support_are_findings_with_the_package_provenance(self):
        catalogue = self.install([LIFECYCLE], "1.4")
        snapshot, device, _state = self.audit(catalogue=catalogue)
        checks = by_id(device)
        self.assertEqual((checks["CAM-04"]["outcome"], checks["CAM-21"]["outcome"]), ("finding", "finding"))
        details = checks["CAM-04"]["evidence"]["details"]
        self.assertEqual((details["firmwareVersion"], details["minimumFirmware"], details["knowledgeSequence"]), ("2.4.1", "2.5.0", 1))
        self.assertEqual(checks["CAM-04"]["evidence"]["source"], "offline_knowledge")
        self.assertEqual({item["checkId"] for item in snapshot["findings"]} & {"CAM-04", "CAM-21"}, {"CAM-04", "CAM-21"})

    def test_current_firmware_and_supported_model_pass_with_a_limited_claim(self):
        catalogue = self.install([{**LIFECYCLE, "minimumFirmware": "2.4.1", "endOfSupport": "2099-01-01"}], "1.4")
        snapshot, device, _state = self.audit(catalogue=catalogue)
        checks = by_id(device)
        self.assertEqual((checks["CAM-04"]["outcome"], checks["CAM-21"]["outcome"]), ("pass", "pass"))
        self.assertIn("zaifliklar yo‘qligini bildirmaydi", checks["CAM-04"]["reason"])
        self.assertFalse([item for item in snapshot["findings"] if item["checkId"] in {"CAM-04", "CAM-21"}])

    def test_unknown_model_firmware_or_package_never_passes(self):
        catalogue = self.install([{**LIFECYCLE, "onvifModel": "OTHER-MODEL"}], "1.4")
        _snapshot, device, _state = self.audit(catalogue=catalogue)
        checks = by_id(device)
        self.assertEqual((checks["CAM-04"]["outcome"], checks["CAM-21"]["outcome"]), ("observed", "not_checked"))
        _snapshot, device, _state = self.audit()
        self.assertEqual((by_id(device)["CAM-04"]["outcome"], by_id(device)["CAM-21"]["outcome"]), ("observed", "not_checked"))
        catalogue = self.install([LIFECYCLE], "1.4")
        for firmware, expected in (("v2.4.1 build 220101", "finding"), ("2.4.1-beta", "observed"), ("2.4.1 and 2.9.0", "observed"), ("build 77", "observed"),
                                   ("", "not_checked"), ("2.4", "finding")):
            spec = fx.device()
            spec["info"]["FirmwareVersion"] = firmware
            _snapshot, device, _state = self.audit(spec, catalogue)
            self.assertEqual(by_id(device)["CAM-04"]["outcome"], expected, firmware)
        spec = fx.device()
        spec["info"]["FirmwareVersion"] = "v2.6.0 build 7"
        _snapshot, device, _state = self.audit(spec, catalogue)
        self.assertEqual(by_id(device)["CAM-04"]["outcome"], "pass")

    def test_the_model_is_matched_exactly_ignoring_case_and_spaces_only(self):
        catalogue = self.install([LIFECYCLE], "1.4")
        for manufacturer, model, found in (("loopback  manufacturer", "cam-1", True), ("Loopback Manufacturer", "CAM-1 ", True),
                                           ("Loopback", "CAM-1", False), ("Loopback Manufacturer", "CAM-10", False)):
            self.assertEqual(catalogue.onvif_lifecycle_for(manufacturer, model) is not None, found, (manufacturer, model))
        self.assertIsNone(catalogue.onvif_lifecycle_for(None, "CAM-1"))
        self.assertIsNone(catalogue.lifecycle_for("1.3.6.1.4.1.99999.1.7"))

    def test_a_lookup_failure_is_an_error_not_a_pass(self):
        def broken(_vendor, _model):
            raise RuntimeError("bundle unreadable")
        result, _state = collect(fx.device())
        from backend.arkon.camera_lifecycle import camera_lifecycle_checks
        results, findings = camera_lifecycle_checks("127.0.0.1", 443, result["checks"], broken)
        self.assertEqual({item["id"]: item["outcome"] for item in results}, {"CAM-04": "observed", "CAM-21": "error"})
        self.assertEqual(findings, [])


class LifecycleRecordTests(unittest.TestCase):
    def test_an_onvif_record_is_normalized_and_never_needs_a_marker(self):
        row = compile_lifecycle(LIFECYCLE)
        self.assertEqual((row["onvifManufacturer"], row["onvifModel"], row["sysObjectId"], row["minimumFirmware"]), ("Loopback Manufacturer", "CAM-1", None, "2.5.0"))

    def test_invalid_onvif_records_are_rejected(self):
        bad = [{**LIFECYCLE, "sysObjectId": "1.3.6.1.4.1.99999.1.7"}, {**LIFECYCLE, "firmwareMarker": "Firmware "}, {**LIFECYCLE, "onvifModel": ""},
               {**LIFECYCLE, "onvifModel": " x"}, {k: v for k, v in LIFECYCLE.items() if k != "onvifModel"}, {**LIFECYCLE, "minimumFirmware": "v2.5"},
               {k: v for k, v in LIFECYCLE.items() if k not in {"minimumFirmware", "endOfSupport"}}, {**LIFECYCLE, "extra": 1}]
        for record in bad:
            with self.subTest(record=record), self.assertRaises(ValueError):
                compile_lifecycle(record)

    def test_a_duplicate_model_is_rejected_when_the_package_is_installed(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        signer = Ed25519PrivateKey.generate()
        store = KnowledgeStore(directory.name, signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        with self.assertRaises(ValueError):
            store.install_bundle(bundle(signer, [LIFECYCLE, {**LIFECYCLE, "onvifModel": "cam-1", "source": "duplicate"}], "1.4"))


class PolicyTests(FlowBase):
    def enriched(self, snapshot, **thresholds):
        return enrich(deepcopy(snapshot), {"policy": validate_policy({"version": 3, "platformThresholds": thresholds})})

    def test_retention_threshold_judges_the_measured_span(self):
        snapshot, _device, _state = self.audit(fx.recorder(2))
        for limit, outcome in ((7, "pass"), (12, "finding"), (30, "finding")):
            result = self.enriched(snapshot, cameraRetentionMinDays=limit)
            device = result["devices"][0]
            control = by_id(device)["CAM-20"]
            self.assertEqual(control["outcome"], outcome, limit)
            self.assertEqual(control["policyCriterion"]["limit"], limit)
            self.assertEqual(any(item["checkId"] == "CAM-20" for item in result["findings"]), outcome == "finding")
        self.assertEqual(by_id(self.enriched(snapshot)["devices"][0])["CAM-20"]["outcome"], "observed")

    def test_administrator_threshold_judges_the_account_count(self):
        spec = fx.device(users=[("a", "Administrator"), ("b", "Administrator"), ("c", "User")])
        snapshot, _device, _state = self.audit(spec)
        self.assertEqual(by_id(self.enriched(snapshot, cameraAdminAccountsMax=2)["devices"][0])["CAM-22"]["outcome"], "pass")
        result = self.enriched(snapshot, cameraAdminAccountsMax=1)
        self.assertEqual(by_id(result["devices"][0])["CAM-22"]["outcome"], "finding")
        self.assertEqual([item["checkId"] for item in result["findings"] if item["checkId"] == "CAM-22"], ["CAM-22"])

    def test_the_administrator_limit_never_judges_accounts_that_were_not_read_in_full(self):
        cases = {"blank levels": [("a", ""), ("b", "")], "unknown level": [("a", "Weird")], "empty list": [],
                 "nameless account": [("", "")], "repeated name": [("a", "Administrator"), ("a", "Administrator")]}
        for name, users in cases.items():
            snapshot, _device, _state = self.audit(fx.device(users=users))
            self.assertEqual(by_id(snapshot["devices"][0])["CAM-22"]["outcome"], "not_checked", name)
            result = self.enriched(snapshot, cameraAdminAccountsMax=1)
            control = by_id(result["devices"][0])["CAM-22"]
            self.assertEqual(control["outcome"], "not_checked", name)
            self.assertNotIn("policyCriterion", control, name)
            self.assertFalse([item for item in result["findings"] if item["checkId"] == "CAM-22"], name)

    def test_the_retention_limit_never_judges_a_summary_that_is_contradictory_or_implausible(self):
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        cases = {"no recordings": {"number": 0}, "unreadable count": {"number": "many"}, "default start time": {"from": epoch},
                 "start in the future": {"from": datetime.now(timezone.utc) + timedelta(days=5), "until": datetime.now(timezone.utc) + timedelta(days=40)}}
        for name, change in cases.items():
            spec = fx.recorder(2)
            spec["summary"].update(change)
            snapshot, _device, _state = self.audit(spec)
            result = self.enriched(snapshot, cameraRetentionMinDays=30)
            control = by_id(result["devices"][0])["CAM-20"]
            self.assertIn(control["outcome"], {"observed", "not_checked"}, name)
            self.assertNotIn("measurement", control, name)
            self.assertNotIn("policyCriterion", control, name)
            self.assertFalse([item for item in result["findings"] if item["checkId"] == "CAM-20"], name)

    def test_thresholds_are_validated_and_do_not_change_the_stored_snapshot(self):
        for bad in ({"cameraRetentionMinDays": 0}, {"cameraRetentionMinDays": 3651}, {"cameraAdminAccountsMax": 0}, {"cameraAdminAccountsMax": True},
                    {"cameraAdminAccountsMax": "2"}):
            with self.assertRaises(ValueError):
                validate_policy({"platformThresholds": bad})
        snapshot, _device, _state = self.audit(fx.recorder(2))
        before = deepcopy(snapshot)
        self.enriched(snapshot, cameraRetentionMinDays=30)
        self.assertEqual(snapshot, before)

    def test_an_unmeasured_control_is_never_judged(self):
        spec = fx.recorder(2)
        spec["summary"]["until"] = spec["summary"]["from"] - timedelta(days=1)
        snapshot, _device, _state = self.audit(spec)
        control = by_id(self.enriched(snapshot, cameraRetentionMinDays=1)["devices"][0])["CAM-20"]
        self.assertEqual(control["outcome"], "not_checked")
        self.assertNotIn("measurement", control)
        self.assertNotIn("policyCriterion", control)

    def test_a_zero_span_is_a_measurement_and_is_judged(self):
        spec = fx.recorder(2)
        spec["summary"]["until"] = spec["summary"]["from"]
        snapshot, _device, _state = self.audit(spec)
        control = by_id(self.enriched(snapshot, cameraRetentionMinDays=1)["devices"][0])["CAM-20"]
        self.assertEqual((control["measurement"]["value"], control["outcome"]), (0, "finding"))


if __name__ == "__main__":
    unittest.main()
