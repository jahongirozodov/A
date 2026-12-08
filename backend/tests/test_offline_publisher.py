"""Publisher CLI tests with generated keys and synthetic records only."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


SCRIPT = Path(__file__).resolve().parents[2] / "tools" / "offline_admin.py"
CREATED = "2026-01-01T00:00:00Z"
ZIP_CLOCK = """
import runpy
import sys
from unittest.mock import patch

seconds = int(sys.argv.pop(1))
sys.argv.pop(0)
with patch("zipfile.time.time", return_value=seconds):
    runpy.run_path(sys.argv[0], run_name="__main__")
"""


class OfflinePublisherTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.private = self.root / "private.pem"
        self.public = self.root / "public.pem"
        key = Ed25519PrivateKey.generate()
        self.private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
        self.public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                             serialization.PublicFormat.SubjectPublicKeyInfo))
        self.records = self.root / "advisories.json"

    def run_command(self, *arguments, zip_clock=None):
        command = [sys.executable, "-B", "-X", "utf8"]
        if zip_clock is not None:
            command.extend(["-c", ZIP_CLOCK, str(zip_clock)])
        command.extend([str(SCRIPT), *map(str, arguments)])
        return subprocess.run(command, capture_output=True, encoding="utf-8", timeout=30)

    def build(self, output, *flags, zip_clock=None):
        return self.run_command("build-update", "--private-key", self.private, "--advisories", self.records,
                                "--created-at", CREATED, "--sequence", 7, "--output", output, *flags,
                                zip_clock=zip_clock)

    def verify(self, package):
        result = self.run_command("verify-update", "--public-key", self.public, "--input", package)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def write_records(self, records):
        self.records.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")

    @staticmethod
    def curated_record():
        return {"id": "CVE-2026-99999", "product": "fixture-tool", "evidenceKind": "linux-package",
                "affectedRanges": [{"minInclusive": "1.2.0", "maxExclusive": "1.3.0"}],
                "versions": ["1.3.4-2+fixture"], "excludedVersions": ["1.2.5"],
                "description": "Sinov uchun yozuv"}

    def test_explicit_1_1_schema_round_trips_with_independent_public_key_verification(self):
        record = self.curated_record()
        range_only = {**record, "id": "CVE-2026-99998", "product": "fixture-os", "evidenceKind": "operating-system"}
        del range_only["versions"]
        self.write_records([record, range_only])
        package = self.root / "curated.arkupd"
        built = self.build(package, "--data-schema-version", "1.1")
        self.assertEqual(built.returncode, 0, built.stderr)
        verified = self.verify(package)
        self.assertTrue(verified["signatureVerified"])
        self.assertEqual(verified["dataSchemaVersion"], "1.1")
        self.assertEqual(verified["sha256"], hashlib.sha256(package.read_bytes()).hexdigest())
        with zipfile.ZipFile(package) as archive:
            self.assertEqual(archive.namelist(), ["manifest.json", "manifest.sig", "advisories.json"])
            manifest = json.loads(archive.read("manifest.json"))
            advisory_bytes = archive.read("advisories.json")
            self.assertEqual(manifest["dataSchemaVersion"], "1.1")
            self.assertEqual(manifest["files"]["advisories.json"], hashlib.sha256(advisory_bytes).hexdigest())
            self.assertEqual(len(archive.read("manifest.sig")), 64)
            self.assertEqual(json.loads(advisory_bytes), [record, range_only])

    def test_default_1_0_package_is_reproducible_across_zip_creation_times(self):
        self.write_records([{"id": "legacy-advisory", "product": "fixture-tool", "versions": ["1.2.0"]}])
        first, second = self.root / "first.arkupd", self.root / "second.arkupd"
        for name, instant in [(first, 1_750_000_000), (second, 1_750_000_120)]:
            built = self.build(name, zip_clock=instant)
            self.assertEqual(built.returncode, 0, built.stderr)
        self.assertEqual(self.verify(first)["dataSchemaVersion"], "1.0")
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_invalid_curated_data_is_not_written_as_a_signed_package(self):
        record = self.curated_record()
        invalid = (
            {**record, "id": record["id"].lower()},
            {**record, "affectedRanges": [{"minInclusive": "01.2.0", "maxExclusive": "1.3.0"}]},
            {"vulnerabilities": [{"cve": {"id": "CVE-2026-99999", "configurations": []}}]},
        )
        for value in invalid:
            with self.subTest(value=value):
                self.write_records(value if "vulnerabilities" in value else [value])
                package = self.root / "invalid.arkupd"
                result = self.build(package, "--data-schema-version", "1.1")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("Xato:", result.stderr)
                self.assertFalse(package.exists())

    def test_local_distribution_fixes_are_collected_and_signed_as_schema_1_3(self):
        fixes = [
            {"kind": "ubuntu", "id": "CVE-2026-99997", "package": "fixture-src", "release": "noble",
             "fixedVersion": "1.2-3ubuntu0.24.04.1"},
            {"kind": "rpm", "id": "CVE-2026-99997", "package": "fixture", "release": "rhel-9",
             "fixedVersion": "1:1.2-4.el9_5"},
        ]
        source = self.root / "fixes.json"
        source.write_text(json.dumps(fixes), encoding="utf-8")
        collected = self.root / "collected.json"
        result = self.run_command("collect-cve", "--distribution-fixes", source, "--output", collected)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["dataSchemaVersion"], "1.3")
        self.assertEqual(json.loads(collected.read_text(encoding="utf-8")), fixes)

        self.records = collected
        package = self.root / "fixes.arkupd"
        rejected = self.build(package, "--data-schema-version", "1.2")
        self.assertEqual(rejected.returncode, 2, rejected.stderr)
        self.assertFalse(package.exists())
        built = self.build(package, "--data-schema-version", "1.3")
        self.assertEqual(built.returncode, 0, built.stderr)
        verified = self.verify(package)
        self.assertEqual((verified["dataSchemaVersion"], verified["advisoryCount"]), ("1.3", 2))

        for invalid in ([{**fixes[0], "kind": "debian"}], [{**fixes[1], "fixedVersion": "1:1.2-4.el8"}]):
            with self.subTest(invalid=invalid):
                source.write_text(json.dumps(invalid), encoding="utf-8")
                output = self.root / "invalid.json"
                result = self.run_command("collect-cve", "--distribution-fixes", source, "--output", output)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(output.exists())
