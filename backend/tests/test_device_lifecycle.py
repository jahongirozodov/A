"""NET-02 and NET-14: signed lifecycle records, firmware reading, and the audit flow that uses them."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import hashlib
import io
import tempfile
import time
import unittest
import zipfile
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from arkon import __version__
from arkon.device_lifecycle import compile_lifecycle, lifecycle_checks, read_firmware
from arkon.engine import AuditEngine
from arkon.knowledge import KnowledgeStore
from arkon.network import check, evidence
from arkon.storage import canonical

OID = "1.3.6.1.4.1.99999.1.7"
RECORD = {"kind": "lifecycle", "sysObjectId": OID, "vendor": "Fixture Net", "model": "FX-24", "firmwareMarker": "Firmware ",
          "minimumFirmware": "2.4.1", "endOfSupport": "2027-06-30", "source": "Fixture bulletin FN-2026-01"}
TODAY = date(2026, 12, 8)


def system_check(description="FX-24 switch, Firmware 2.3.9, build 7", oid=OID, outcome="observed", method="snmpv3_authpriv_get"):
    values = {"sysDescr": description, "sysObjectID": oid, "sysName": "fx"}
    return check("SNMP-SYSTEM", "SNMP system inventari", outcome, evidence(method, "127.0.0.1:161", {"values": values}))


def by_id(checks):
    return {item["id"]: item for item in checks}


class Package:
    def __init__(self, test):
        self.signer = Ed25519PrivateKey.generate()  # Test-only key.
        public = self.signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.directory = tempfile.TemporaryDirectory()
        test.addCleanup(self.directory.cleanup)
        self.store = KnowledgeStore(self.directory.name, public)
        self.sequence = 0

    def bundle(self, records, schema="1.4", sequence=1):
        advisory = canonical(records)
        manifest = canonical({"schemaVersion": "1.0", "dataSchemaVersion": schema, "minAppVersion": __version__, "maxAppVersion": __version__,
                              "sequence": sequence, "createdAt": "2026-01-01T00:00:00Z", "files": {"advisories.json": hashlib.sha256(advisory).hexdigest()}})
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("manifest.json", manifest)
            archive.writestr("manifest.sig", self.signer.sign(manifest))
            archive.writestr("advisories.json", advisory)
        return stream.getvalue()

    def lookup(self, records, schema="1.4"):
        self.sequence += 1
        self.store.install_bundle(self.bundle(records, schema, self.sequence))
        return self.store.pin()[1].lifecycle_for


class RecordTests(unittest.TestCase):
    def test_valid_record_is_normalized(self):
        row = compile_lifecycle(RECORD)
        self.assertEqual((row["sysObjectId"], row["minimumFirmware"], row["endOfSupport"]), (OID, "2.4.1", "2027-06-30"))
        self.assertEqual(compile_lifecycle({k: v for k, v in RECORD.items() if k not in {"minimumFirmware", "firmwareMarker"}})["endOfSupport"], "2027-06-30")

    def test_invalid_records_are_rejected(self):
        bad = [{**RECORD, "sysObjectId": "1"}, {**RECORD, "sysObjectId": "not.an.oid"}, {**RECORD, "sysObjectId": OID + ".*"},
               {**RECORD, "endOfSupport": "2027-02-30"}, {**RECORD, "endOfSupport": "30.06.2027"}, {**RECORD, "minimumFirmware": "2"},
               {**RECORD, "minimumFirmware": "v2.4"}, {**RECORD, "extra": 1}, {**RECORD, "source": ""}, {**RECORD, "vendor": " x"},
               {k: v for k, v in RECORD.items() if k != "firmwareMarker"},
               {k: v for k, v in RECORD.items() if k not in {"minimumFirmware", "endOfSupport"}}]
        for record in bad:
            with self.subTest(record=record), self.assertRaises(ValueError):
                compile_lifecycle(record)


class FirmwareReadingTests(unittest.TestCase):
    def test_only_a_plain_unambiguous_version_is_read(self):
        for text, expected in (("Firmware 2.3.9, x", "2.3.9"), ("Firmware v2.3.9", "2.3.9"), ("Firmware 2.3.9", "2.3.9"),
                               ("A Firmware 2.3.9; B Firmware 2.3.9", "2.3.9"),
                               ("Firmware 2.3.9 and Firmware 2.4.0", None), ("Firmware 15.2(4)E", None), ("Firmware 2", None),
                               ("Firmware 2.3.9a", None), ("Firmware 2.3.9.", None), ("Firmware: 2.3.9", None), ("", None), (None, None),
                               ("firmware 2.3.9", None)):
            with self.subTest(text=text):
                self.assertEqual(read_firmware(text, "Firmware "), expected)
        self.assertIsNone(read_firmware("Firmware 2.3.9", ""))


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.package = Package(self)
        self.lookup = self.package.lookup([RECORD])

    def run_checks(self, checks, lookup="default", today=TODAY):
        return lifecycle_checks("127.0.0.1", checks, self.lookup if lookup == "default" else lookup, today)

    def test_old_firmware_and_supported_model(self):
        checks, findings = self.run_checks([system_check()])
        results = by_id(checks)
        self.assertEqual((results["NET-02"]["outcome"], results["NET-14"]["outcome"]), ("finding", "pass"))
        self.assertEqual([item["checkId"] for item in findings], ["NET-02"])
        details = results["NET-02"]["evidence"]["details"]
        self.assertEqual((details["firmwareVersion"], details["minimumFirmware"], details["knowledgeSequence"]), ("2.3.9", "2.4.1", 1))
        self.assertEqual(results["NET-02"]["evidence"]["source"], "offline_knowledge")
        self.assertEqual(len(details["knowledgeSha256"]), 64)

    def test_current_firmware_passes_with_a_limited_claim(self):
        checks, findings = self.run_checks([system_check("FX-24 Firmware 2.4.1")])
        self.assertEqual((by_id(checks)["NET-02"]["outcome"], findings), ("pass", []))
        self.assertIn("zaifliklar yo‘qligini bildirmaydi", by_id(checks)["NET-02"]["reason"])
        self.assertEqual(by_id(self.run_checks([system_check("FX-24 Firmware 2.10.0")])[0])["NET-02"]["outcome"], "pass")  # numeric order, not text
        self.assertEqual(by_id(self.run_checks([system_check("FX-24 Firmware 2.4.1.0")])[0])["NET-02"]["outcome"], "pass")

    def test_end_of_support_from_the_record_only(self):
        checks, findings = self.run_checks([system_check()], today=date(2027, 7, 1))
        self.assertEqual(by_id(checks)["NET-14"]["outcome"], "finding")
        self.assertIn("NET-14", [item["checkId"] for item in findings])
        self.assertEqual(by_id(self.run_checks([system_check()], today=date(2027, 6, 30))[0])["NET-14"]["outcome"], "pass")

    def test_unknown_firmware_never_passes(self):
        for description in ("FX-24 switch", "FX-24 Firmware 2.3.9 / Firmware 2.5.0", "FX-24 Firmware 2.4.1-beta"):
            checks, findings = self.run_checks([system_check(description)])
            self.assertEqual((by_id(checks)["NET-02"]["outcome"], [i["checkId"] for i in findings]), ("not_checked", []), description)
        # 2.4 is below 2.4.1 once zero-padded.
        self.assertEqual(by_id(self.run_checks([system_check("FX-24 Firmware 2.4")])[0])["NET-02"]["outcome"], "finding")

    def test_model_without_record_or_without_package_is_unknown_for_both(self):
        for lookup in (self.package.lookup([RECORD], "1.4"), None):
            other = system_check(oid="1.3.6.1.4.1.99999.1.8") if lookup else system_check()
            checks, findings = self.run_checks([other], lookup)
            self.assertEqual({item["outcome"] for item in checks}, {"not_checked"})
            self.assertEqual(findings, [])
        prefix = self.run_checks([system_check(oid="1.3.6.1.4.1.99999.1")])[0]
        self.assertEqual({item["outcome"] for item in prefix}, {"not_checked"})

    def test_missing_dates_or_versions_in_the_record_stay_unknown(self):
        only_support = self.package.lookup([{k: v for k, v in RECORD.items() if k not in {"minimumFirmware", "firmwareMarker"}}])
        results = by_id(self.run_checks([system_check()], only_support)[0])
        self.assertEqual((results["NET-02"]["outcome"], results["NET-14"]["outcome"]), ("not_checked", "pass"))
        only_version = self.package.lookup([{k: v for k, v in RECORD.items() if k != "endOfSupport"}])
        results = by_id(self.run_checks([system_check()], only_version)[0])
        self.assertEqual((results["NET-02"]["outcome"], results["NET-14"]["outcome"]), ("finding", "not_checked"))

    def test_unverified_or_forged_snmp_evidence_is_ignored(self):
        for checks in ([], [system_check(outcome="not_checked")], [system_check(), system_check()],
                       [system_check(method="tcp_connect")], [system_check(oid="1.3.6.1.4.1.99999.*")],
                       [{**system_check(), "evidence": None}]):
            with self.subTest(checks=len(checks)):
                self.assertEqual(self.run_checks(checks), ([], []))

    def test_lookup_failure_is_an_error_not_a_pass(self):
        def broken(_oid):
            raise RuntimeError("boom")
        checks, findings = self.run_checks([system_check()], broken)
        self.assertEqual({item["outcome"] for item in checks}, {"error"})
        self.assertEqual(findings, [])


class SignedPackageTests(unittest.TestCase):
    def test_schema_signature_and_uniqueness(self):
        package = Package(self)
        with self.assertRaises(ValueError):
            package.store.install_bundle(package.bundle([RECORD], schema="1.3"))
        with self.assertRaises(ValueError):
            package.store.install_bundle(package.bundle([RECORD, {**RECORD, "model": "other"}]))
        with self.assertRaises(ValueError):
            package.store.install_bundle(package.bundle([{**RECORD, "endOfSupport": "2027-13-01"}]))
        tampered = bytearray(package.bundle([RECORD]))
        tampered[-30:-20] = b"X" * 10
        with self.assertRaises(ValueError):
            package.store.install_bundle(bytes(tampered))
        self.assertIsNone(package.store.pin()[1])
        status = package.store.install_bundle(package.bundle([RECORD]))
        self.assertEqual((status["dataSchemaVersion"], status["advisoryCount"]), ("1.4", 0))

    def test_cve_matching_of_other_schemas_is_unchanged(self):
        package = Package(self)
        package.store.install_bundle(package.bundle([RECORD], "1.4"))
        _status, matcher = package.store.pin()
        self.assertIsNone(matcher.lifecycle_for("1.3.6.1.4.1.1"))
        self.assertEqual(matcher.lifecycle_for(OID)["knowledgeSequence"], 1)
        self.assertIsNone(matcher.lifecycle_for(None))


class EngineFlowTests(unittest.TestCase):
    def audit(self, lookup):
        collected = {"checks": [system_check()], "findings": [], "inventory": {}, "limitations": []}
        credential = {"scope": ["127.0.0.1"], "protocol": "snmp"}
        engine = AuditEngine(credential_lookup=lambda _id: credential)
        with patch("arkon.engine.collect_for_host", return_value=collected):
            engine.start({"scope": "127.0.0.1", "ports": [1], "timeoutMs": 200, "concurrency": 1, "credentialIds": ["cred"],
                          "authorization": {"confirmed": True, "expiresAt": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat()}},
                         lifecycle_lookup=lookup)
            deadline = time.monotonic() + 5
            while engine.snapshot()["resultStatus"] != "complete" and time.monotonic() < deadline:
                time.sleep(0.02)
        return engine.snapshot()

    def test_findings_and_checks_reach_the_snapshot(self):
        package = Package(self)
        run = self.audit(package.lookup([RECORD]))
        device = run["devices"][0]
        results = by_id(device["checks"])
        self.assertIn(results["NET-02"]["outcome"], {"finding"})
        self.assertIn(results["NET-14"]["outcome"], {"pass", "finding"})
        self.assertTrue(any(item["checkId"] == "NET-02" for item in run["findings"]))

    def test_without_a_package_the_controls_are_unknown(self):
        run = self.audit(None)
        results = by_id(run["devices"][0]["checks"])
        self.assertEqual((results["NET-02"]["outcome"], results["NET-14"]["outcome"]), ("not_checked", "not_checked"))
        self.assertFalse(any(item["checkId"] in {"NET-02", "NET-14"} for item in run["findings"]))


if __name__ == "__main__":
    unittest.main()
