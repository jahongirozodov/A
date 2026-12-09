"""Signed Windows records of knowledge data schema 1.5: validation, installation, lookups and CVE bindings of programs (WIN-02, WIN-03, WIN-05, WIN-09)."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import io
import tempfile
import unittest
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.arkon import __version__
from backend.arkon.knowledge import KnowledgeStore
from backend.arkon.knowledge_catalog import InventoryVersion
from backend.arkon.storage import canonical
from backend.arkon.windows_knowledge import WindowsRecords, compile_security_product, compile_windows_lifecycle, compile_windows_updates

LIFECYCLE = {"kind": "windows-lifecycle", "windowsBuild": "10.0.19045", "captionContains": "Pro", "product": "Windows 10 22H2", "endOfSupport": "2025-10-14", "source": "Fixture lifecycle"}
UPDATES = {"kind": "windows-updates", "windowsBuild": "10.0.19045", "catalogueDate": "2026-12-01", "source": "Fixture catalogue",
           "updates": [{"kb": "KB5031356", "releasedOn": "2026-10-10", "minimumRevision": 3570}, {"kb": "KB5032189", "releasedOn": "2026-11-14"}]}
SERVICE = {"kind": "windows-service", "serviceName": "RemoteRegistry", "classification": "dangerous", "severity": "O‘rta",
           "rationale": "Reyestrni masofadan o‘qishga imkon beradi.", "source": "Fixture services"}
PRODUCT = {"kind": "security-product", "role": "edr", "product": "Fixture EDR", "vendor": "Fixture", "serviceNames": ["FixtureEdrAgent"],
           "securityCenterNames": ["Fixture EDR Sensor"], "source": "Fixture products"}
BINDING = {"kind": "binding", "evidenceKind": "windows-software", "product": "Fixture Reader", "cpe": "cpe:2.3:a:fixture:reader:*:*:*:*:*:*:*:*"}
ADVISORY = {"id": "CVE-2026-7001", "product": "Fixture Reader", "evidenceKind": "windows-software", "severity": "high", "cvss": 8.1, "versions": ["1.2.3"]}


class Package:
    def __init__(self, test):
        self.signer = Ed25519PrivateKey.generate()  # Test-only key.
        public = self.signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.directory = tempfile.TemporaryDirectory()
        test.addCleanup(self.directory.cleanup)
        self.store = KnowledgeStore(self.directory.name, public)
        self.sequence = 0

    def bundle(self, records, schema="1.5", sequence=1):
        advisory = canonical(records)
        manifest = canonical({"schemaVersion": "1.0", "dataSchemaVersion": schema, "minAppVersion": __version__, "maxAppVersion": __version__,
                              "sequence": sequence, "createdAt": "2026-01-01T00:00:00Z", "files": {"advisories.json": hashlib.sha256(advisory).hexdigest()}})
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("manifest.json", manifest)
            archive.writestr("manifest.sig", self.signer.sign(manifest))
            archive.writestr("advisories.json", advisory)
        return stream.getvalue()

    def install(self, records, schema="1.5"):
        self.sequence += 1
        status = self.store.install_bundle(self.bundle(records, schema, self.sequence))
        return status, self.store.pin()[1]


class RecordTests(unittest.TestCase):
    def test_valid_records_are_normalised(self):
        row = compile_windows_lifecycle(LIFECYCLE)
        self.assertEqual((row["windowsBuild"], row["captionContains"], row["endOfSupport"]), ("10.0.19045", "pro", "2025-10-14"))
        updates = compile_windows_updates(UPDATES)
        self.assertEqual([(item["kb"], item["minimumRevision"]) for item in updates["updates"]], [("KB5031356", 3570), ("KB5032189", None)])
        product = compile_security_product(PRODUCT)
        self.assertEqual((product["serviceNames"], product["securityCenterNames"]), (("fixtureedragent",), ("fixture edr sensor",)))

    def test_invalid_records_are_rejected(self):
        cases = [
            (compile_windows_lifecycle, {**LIFECYCLE, "windowsBuild": "10.0"}), (compile_windows_lifecycle, {**LIFECYCLE, "windowsBuild": "10.0.19045.1"}),
            (compile_windows_lifecycle, {**LIFECYCLE, "endOfSupport": "2025-02-30"}), (compile_windows_lifecycle, {**LIFECYCLE, "endOfSupport": "14.10.2025"}),
            (compile_windows_lifecycle, {**LIFECYCLE, "extra": 1}), (compile_windows_lifecycle, {**LIFECYCLE, "source": ""}), (compile_windows_lifecycle, {**LIFECYCLE, "product": " x"}),
            (compile_windows_lifecycle, {k: v for k, v in LIFECYCLE.items() if k != "endOfSupport"}),
            (compile_windows_updates, {**UPDATES, "updates": []}), (compile_windows_updates, {**UPDATES, "updates": [{"kb": "5031356", "releasedOn": "2026-10-10"}]}),
            (compile_windows_updates, {**UPDATES, "updates": [{"kb": "KB5031356", "releasedOn": "2026-12-02"}]}),
            (compile_windows_updates, {**UPDATES, "updates": [{"kb": "KB5031356", "releasedOn": "2026-10-10"}, {"kb": "KB5031356", "releasedOn": "2026-10-10"}]}),
            (compile_windows_updates, {**UPDATES, "updates": [{"kb": "KB5031356", "releasedOn": "2026-10-10", "minimumRevision": -1}]}),
            (compile_windows_updates, {**UPDATES, "updates": [{"kb": "KB5031356", "releasedOn": "2026-10-10", "minimumRevision": True}]}),
            (compile_windows_updates, {**UPDATES, "updates": [{"kb": "KB5031356", "releasedOn": "2026-10-10", "note": "x"}]}),
            (compile_windows_updates, {**UPDATES, "catalogueDate": "soon"}),
            (compile_security_product, {**PRODUCT, "role": "firewall"}), (compile_security_product, {**PRODUCT, "serviceNames": [], "securityCenterNames": []}),
            (compile_security_product, {**PRODUCT, "serviceNames": ["A", "a"]}), (compile_security_product, {**PRODUCT, "serviceNames": "A"}),
            (compile_security_product, {**PRODUCT, "serviceNames": ["A"] * 21}), (compile_security_product, {**PRODUCT, "vendor": ""}), (compile_security_product, {**PRODUCT, "x": 1}),
        ]
        for function, record in cases:
            with self.subTest(function=function.__name__, record=record), self.assertRaises(ValueError):
                function(record)

    def test_lookups_and_duplicates(self):
        records = WindowsRecords()
        self.assertFalse(records)
        for record in (LIFECYCLE, {**LIFECYCLE, "captionContains": "Enterprise", "endOfSupport": "2027-01-12"}, UPDATES, PRODUCT):
            records.add(deepcopy(record))
        self.assertTrue(records)
        self.assertEqual(records.lifecycle_for("10.0.19045", "Microsoft Windows 10 Pro")["endOfSupport"], "2025-10-14")
        self.assertEqual(records.lifecycle_for("10.0.19045", "Microsoft Windows 10  ENTERPRISE")["endOfSupport"], "2027-01-12")
        self.assertIsNone(records.lifecycle_for("10.0.19045", "Microsoft Windows 10 Home"))
        self.assertIsNone(records.lifecycle_for("10.0.19046", "Pro"))
        self.assertIsNone(records.lifecycle_for(None, "Pro"))
        self.assertEqual(records.updates_for("10.0.19045")["catalogueDate"], "2026-12-01")
        self.assertIsNone(records.updates_for("10.0.22631"))
        self.assertEqual(records.product_for_service(" FixtureEdrAgent ")["product"], "Fixture EDR")
        self.assertEqual(records.product_for_center("fixture edr  sensor")["product"], "Fixture EDR")
        self.assertIsNone(records.product_for_service("Spooler"))
        self.assertIsNone(records.product_for_service(None))
        for record in (LIFECYCLE, UPDATES, PRODUCT, {**PRODUCT, "product": "Other", "serviceNames": ["fixtureedragent"]}):
            with self.subTest(record=record["kind"]), self.assertRaises(ValueError):
                records.add(deepcopy(record))

    def test_two_generic_or_two_equal_specific_records_are_ambiguous_and_refused(self):
        records = WindowsRecords()
        records.add({**LIFECYCLE, "captionContains": None, "source": "A"})
        records.add({**LIFECYCLE, "captionContains": "Pro", "endOfSupport": "2027-01-12"})
        with self.assertRaises(ValueError):
            records.add({**LIFECYCLE, "captionContains": None})
        self.assertEqual(records.lifecycle_for("10.0.19045", "Windows 10 Pro")["endOfSupport"], "2027-01-12")
        self.assertEqual(records.lifecycle_for("10.0.19045", "Windows 10 Home")["endOfSupport"], "2025-10-14")


class SignedPackageTests(unittest.TestCase):
    def test_a_schema_1_5_package_gives_the_pinned_audit_its_windows_records(self):
        package = Package(self)
        status, pinned = package.install([LIFECYCLE, UPDATES, PRODUCT, BINDING, ADVISORY])
        self.assertEqual((status["dataSchemaVersion"], status["advisoryCount"]), ("1.5", 1))
        lifecycle = pinned.windows_lifecycle_for("10.0.19045", "Windows 10 Pro")
        self.assertEqual((lifecycle["endOfSupport"], lifecycle["knowledgeSequence"], lifecycle["dataSchemaVersion"]), ("2025-10-14", 1, "1.5"))
        self.assertEqual(len(lifecycle["knowledgeSha256"]), 64)
        self.assertEqual(pinned.windows_updates_for("10.0.19045")["knowledgeSequence"], 1)
        records, provenance = pinned.security_products()
        self.assertEqual(records.product_for_service("FixtureEdrAgent")["role"], "edr")
        self.assertEqual(provenance["dataSchemaVersion"], "1.5")
        self.assertIsNone(pinned.windows_lifecycle_for("10.0.19045", "Windows 10 Home"))
        self.assertIsNone(pinned.windows_updates_for("10.0.1"))
        self.assertIsNone(pinned.windows_updates_for(None))

    def test_windows_records_are_refused_in_older_schemas_and_cannot_be_mixed_up(self):
        package = Package(self)
        for schema in ("1.2", "1.3", "1.4"):
            for record in (LIFECYCLE, UPDATES, PRODUCT, SERVICE):
                with self.subTest(schema=schema, kind=record["kind"]), self.assertRaises(ValueError):
                    package.store.install_bundle(package.bundle([record], schema))
        self.assertIsNone(package.store.pin()[1])

    def test_a_signed_service_rule_reaches_the_pinned_audit_with_its_provenance(self):
        package = Package(self)
        status, pinned = package.install([SERVICE, {**SERVICE, "serviceName": "Fax", "classification": "unnecessary", "severity": "Past"}, ADVISORY, BINDING])
        records, provenance = pinned.security_products()
        self.assertEqual((status["dataSchemaVersion"], len(records.service_rules), provenance["knowledgeSequence"]), ("1.5", 2, 1))
        self.assertEqual(records.service_for("remoteregistry")["severity"], "O‘rta")
        self.assertIsNone(records.service_for("Spooler"))
        self.assertEqual(pinned.windows_lifecycle_for("10.0.19045", "Windows 10 Pro"), None)

    def test_a_damaged_or_duplicated_record_rejects_the_whole_package(self):
        package = Package(self)
        for records in ([SERVICE, deepcopy(SERVICE)], [{**SERVICE, "severity": "Kritik"}], [{**SERVICE, "serviceName": "A B C" * 50}], [{**SERVICE, "unexpected": 1}],
                        [LIFECYCLE, {**LIFECYCLE, "source": "other"}], [UPDATES, deepcopy(UPDATES)], [{**LIFECYCLE, "endOfSupport": "2025-13-01"}],
                        [{**PRODUCT, "role": "x"}], [PRODUCT, {**PRODUCT, "serviceNames": ["FIXTUREEDRAGENT"], "securityCenterNames": ["z"], "product": "Other"}]):
            with self.subTest(records=records), self.assertRaises(ValueError):
                package.store.install_bundle(package.bundle(records))
        self.assertIsNone(package.store.pin()[1])

    def test_a_package_without_windows_records_gives_none(self):
        package = Package(self)
        _status, pinned = package.install([ADVISORY, BINDING])
        self.assertIsNone(pinned.windows_lifecycle_for("10.0.19045", "Windows 10 Pro"))
        self.assertIsNone(pinned.windows_updates_for("10.0.19045"))
        self.assertEqual(pinned.security_products()[0], None)
        older = Package(self)
        _status, legacy = older.install([{"kind": "lifecycle", "sysObjectId": "1.3.6.1.4.1.99999.1.7", "vendor": "A", "model": "B", "endOfSupport": "2027-06-30", "source": "S"}], "1.4")
        self.assertIsNone(legacy.windows_updates_for("10.0.19045"))
        self.assertIsNone(legacy.security_products()[0])

    def test_a_program_version_matches_only_through_a_windows_software_advisory(self):
        package = Package(self)
        _status, pinned = package.install([ADVISORY, BINDING])
        matches = pinned("Fixture Reader", "1.2.3", "windows-software")
        self.assertEqual([item["id"] for item in matches], ["CVE-2026-7001"])
        self.assertEqual((matches[0]["matchStatus"], matches[0]["manualValidationRequired"]), ("candidate", True))
        self.assertEqual(pinned("Fixture Reader", "1.2.4", "windows-software"), [])
        self.assertEqual(pinned("Fixture Reader", "1.2.3", "web-banner"), [])
        self.assertEqual(pinned("Fixture Reader", "1.2.3", None), [])
        result = pinned.match_inventory([InventoryVersion("Fixture Reader", "1.2.3", "windows-software", "WIN-SOFTWARE", "a" * 64),
                                         InventoryVersion("Unknown Tool", "9.9.9", "windows-software", "WIN-SOFTWARE", "a" * 64)])
        self.assertEqual(sorted(result.candidates), [0])
        self.assertNotIn(1, result.checked)


if __name__ == "__main__":
    unittest.main()
