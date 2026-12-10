"""Signed 1.6 knowledge packages: CVSS/KEV/EPSS datasets, vendor advisory ids, delta updates, backup and rollback (VUL-03..10).

Every record is synthetic (CVE-2026-99xxx, example.invalid) and every key is generated for the test.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import tempfile
from pathlib import Path
import unittest
import warnings
import zipfile
import io

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from arkon.knowledge import KnowledgeStore, package_metadata
from arkon.knowledge_catalog import InventoryVersion
from arkon.knowledge_scores import STALE_AFTER_DAYS
from arkon.storage import canonical

from backend.tests.package_fixtures import (V31_CRITICAL, V31_MEDIUM, V40_HIGH, advisory, build_package, catalogue_document, catalogue_row,
                                            cvss_document, day, epss_document, iso, kev_document, manifest_sources, metric,
                                            nuclei_files, public_bytes, source, template_yaml)

SCORES = {"kev.json": kev_document, "epss.json": epss_document, "cvss.json": cvss_document}


def score_files(**overrides):
    return {name: overrides.get(name, factory()) for name, factory in SCORES.items()}


class PackageCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.signer = Ed25519PrivateKey.generate()  # test-only key
        self.store = KnowledgeStore(self.directory.name, public_bytes(self.signer))

    def package(self, **kwargs):
        return build_package(self.signer, **kwargs)

    def install(self, **kwargs):
        return self.store.install_bundle(self.package(**kwargs))

    def rejects(self, blob, message=None):
        before = self.store.status()
        with self.assertRaises(ValueError) as caught:
            self.store.install_bundle(blob)
        if message:
            self.assertIn(message, str(caught.exception))
        after = self.store.status()
        self.assertEqual(before.get("sha256"), after.get("sha256"), "a refused package must not replace the installed one")
        return str(caught.exception)


class ScoreDatasetTests(PackageCase):
    def test_valid_package_reports_each_dataset_with_source_date_and_count(self):
        status = self.install(files=score_files())
        self.assertEqual(status["dataSchemaVersion"], "1.6")
        self.assertEqual(status["updateType"], "full")
        datasets = status["datasets"]
        self.assertEqual({key: datasets[key]["records"] for key in ("cvss", "kev", "epss")}, {"cvss": 2, "kev": 1, "epss": 2})
        self.assertEqual(datasets["kev"]["source"], "CISA KEV (test fixture)")
        self.assertEqual(datasets["epss"]["modelVersion"], "v2026.01.01")
        self.assertFalse(any(item["stale"] for item in datasets.values()))
        self.assertEqual(status["sources"][0]["redistribution"], "approved")

    def test_cve_view_keeps_cvss_31_and_40_separate_and_dated(self):
        self.install(files=score_files())
        _, pinned = self.store.pin()
        view = pinned.scores_for("CVE-2026-99001")
        self.assertEqual(view["cvss"]["state"], "scored")
        self.assertEqual((view["cvss"]["v31"]["baseScore"], view["cvss"]["v31"]["severity"]), (9.8, "critical"))
        self.assertEqual((view["cvss"]["v40"]["baseScore"], view["cvss"]["v40"]["vector"]), (8.8, V40_HIGH))
        self.assertTrue(view["cvss"]["v31"]["scoreMatchesVector"])
        self.assertIsNone(view["cvss"]["v40"]["scoreMatchesVector"], "a 4.0 score cannot be recomputed here and is never invented")
        self.assertEqual(view["kev"]["state"], "listed")
        self.assertEqual(view["kev"]["knownRansomwareCampaignUse"], "Known")
        self.assertEqual((view["epss"]["score"], view["epss"]["percentile"]), (0.5, 0.97))
        self.assertEqual(view["epss"]["modelDate"][:4], iso(1)[:4])

    def test_cve_missing_from_a_loaded_dataset_is_absent_never_zero_or_clean(self):
        self.install(files=score_files())
        _, pinned = self.store.pin()
        view = pinned.scores_for("CVE-2026-99777")
        self.assertEqual(view["cvss"]["state"], "absent")
        self.assertIsNone(view["cvss"]["v31"])
        self.assertEqual(view["kev"]["state"], "not_listed")
        self.assertEqual(view["epss"]["state"], "not_scored")
        self.assertNotIn("score", view["epss"])

    def test_dataset_the_package_does_not_carry_is_unknown(self):
        self.install(files={"kev.json": kev_document()})
        _, pinned = self.store.pin()
        view = pinned.scores_for("CVE-2026-99001")
        self.assertEqual(view["kev"]["state"], "listed")
        self.assertEqual(view["epss"], {"state": "unknown"})
        self.assertEqual(view["cvss"], {"state": "unknown"})
        status = self.store.status()
        self.assertIsNone(status["datasets"]["epss"])
        self.assertIsNone(status["datasets"]["cvss"])

    def test_package_without_any_dataset_gives_no_score_view(self):
        self.install()
        status, pinned = self.store.pin()
        self.assertNotIn("datasets", status)
        self.assertIsNone(pinned.scores_for("CVE-2026-99001"))

    def test_older_schema_package_keeps_candidates_without_scores(self):
        self.install(schema="1.2", advisories=[advisory()])
        _, pinned = self.store.pin()
        found = pinned("fixture-tool", "1.2.5", "linux-package")
        self.assertEqual(found[0]["matchStatus"], "candidate")
        self.assertNotIn("scores", found[0])

    def test_epss_and_kev_age_beyond_30_days_is_marked_stale_not_dropped(self):
        old = {"cveID": "CVE-2026-99001", "dateAdded": day(90), "dueDate": day(70), "knownRansomwareCampaignUse": "Unknown"}
        self.install(files={"kev.json": kev_document([old], released=45), "epss.json": epss_document(model_age=31)})
        status = self.store.status()
        self.assertTrue(status["datasets"]["epss"]["stale"])
        self.assertTrue(status["datasets"]["kev"]["stale"])
        self.assertEqual(STALE_AFTER_DAYS, 30)
        _, pinned = self.store.pin()
        view = pinned.scores_for("CVE-2026-99001")
        self.assertTrue(view["epss"]["stale"])
        self.assertEqual(view["epss"]["score"], 0.5, "the value stays visible; staleness is reported next to it")

    def test_candidate_carries_scores_pinned_at_audit_start(self):
        self.install(files=score_files())
        _, pinned = self.store.pin()
        result = pinned.match_inventory([InventoryVersion("fixture-tool", "1.2.5", "linux-package", "LIN-PACKAGES", "a" * 64)])
        candidate, = result.candidates[0]
        self.assertEqual(candidate["matchStatus"], "candidate")
        self.assertTrue(candidate["manualValidationRequired"])
        self.assertEqual(candidate["scores"]["kev"]["state"], "listed")
        self.assertEqual(candidate["scores"]["epss"]["state"], "scored")

    def test_cvss_vector_that_contradicts_its_score_is_flagged_not_recomputed(self):
        wrong = metric(V31_CRITICAL, 5.0)
        self.install(files={"cvss.json": cvss_document([{"id": "CVE-2026-99001", "metrics": [wrong]}])})
        _, pinned = self.store.pin()
        stored = pinned.scores_for("CVE-2026-99001")["cvss"]["v31"]
        self.assertEqual(stored["baseScore"], 5.0)
        self.assertIs(stored["scoreMatchesVector"], False)

    def test_invalid_score_files_are_refused_as_a_whole(self):
        good_kev = kev_document()["records"][0]
        cases = {
            "duplicate KEV CVE": {"kev.json": kev_document([good_kev, dict(good_kev)])},
            "KEV due before added": {"kev.json": kev_document([{**good_kev, "dueDate": day(40)}])},
            "KEV bad ransomware flag": {"kev.json": kev_document([{**good_kev, "knownRansomwareCampaignUse": "Maybe"}])},
            "KEV extra field": {"kev.json": kev_document([{**good_kev, "exploit": "http://example.invalid"}])},
            "KEV bad date": {"kev.json": kev_document([{**good_kev, "dateAdded": "2026-02-30"}])},
            "KEV bad CVE": {"kev.json": kev_document([{**good_kev, "cveID": "cve-2026-1"}])},
            "KEV released in the future": {"kev.json": kev_document(released=-30)},
            "EPSS above one": {"epss.json": epss_document([["CVE-2026-99001", 1.5, 0.5]])},
            "EPSS negative": {"epss.json": epss_document([["CVE-2026-99001", -0.1, 0.5]])},
            "EPSS boolean": {"epss.json": epss_document([["CVE-2026-99001", True, 0.5]])},
            "EPSS string": {"epss.json": epss_document([["CVE-2026-99001", "0.5", 0.5]])},
            "EPSS duplicate": {"epss.json": epss_document([["CVE-2026-99001", 0.1, 0.1], ["CVE-2026-99001", 0.2, 0.2]])},
            "EPSS bad model": {"epss.json": epss_document(modelVersion="latest")},
            "EPSS future model": {"epss.json": epss_document(model_age=-30)},
            "CVSS invalid vector": {"cvss.json": cvss_document([{"id": "CVE-2026-99001", "metrics": [metric("CVSS:3.1/AV:N", 9.8)]}])},
            "CVSS unknown metric": {"cvss.json": cvss_document([{"id": "CVE-2026-99001", "metrics": [
                metric(V31_CRITICAL + "/ZZ:Q", 9.8)]}])},
            "CVSS duplicate metric": {"cvss.json": cvss_document([{"id": "CVE-2026-99001", "metrics": [
                metric(V31_CRITICAL + "/AV:N", 9.8)]}])},
            "CVSS version mismatch": {"cvss.json": cvss_document([{"id": "CVE-2026-99001", "metrics": [metric(V40_HIGH, 8.8, "3.1")]}])},
            "CVSS 2.0 not read": {"cvss.json": cvss_document([{"id": "CVE-2026-99001", "metrics": [
                metric("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5, "2.0")]}])},
            "CVSS score above ten": {"cvss.json": cvss_document([{"id": "CVE-2026-99001", "metrics": [metric(V31_CRITICAL, 10.5)]}])},
            "CVSS score missing": {"cvss.json": cvss_document([{"id": "CVE-2026-99001", "metrics": [
                {k: v for k, v in metric().items() if k != "baseScore"}]}])},
            "CVSS duplicate CVE": {"cvss.json": cvss_document([{"id": "CVE-2026-99001", "metrics": [metric()]},
                                                                {"id": "CVE-2026-99001", "metrics": [metric(V31_MEDIUM, 5.4)]}])},
            "CVSS same source twice": {"cvss.json": cvss_document([{"id": "CVE-2026-99001", "metrics": [
                metric(), metric(V31_MEDIUM, 5.4)]}])},
            "CVSS no metrics": {"cvss.json": cvss_document([{"id": "CVE-2026-99001", "metrics": []}])},
            "wrong schema": {"kev.json": kev_document(schema="2.0")},
            "extra top-level field": {"epss.json": epss_document(unexpected=True)},
            "plain http source": {"kev.json": kev_document(source={**source(), "url": "http://example.invalid/kev"})},
            "credentials in source url": {"kev.json": kev_document(source={**source(), "url": "https://user:pw@example.invalid/kev"})},
        }
        for label, files in cases.items():
            with self.subTest(label):
                self.rejects(self.package(files=files, sequence=1))

    def test_score_file_outside_the_signed_names_or_in_an_older_schema_is_refused(self):
        self.rejects(self.package(files={"kev.json": kev_document()}, schema="1.5"))
        self.rejects(self.package(files={"extra.json": {"x": 1}}))
        self.rejects(self.package(files={"kev.json": kev_document()}, extra_members=[("undeclared.json", b"{}")]))
        self.rejects(self.package(files={"kev.json": kev_document()}, omit=("kev.json",)))

    def test_tampered_or_unsigned_score_file_is_refused(self):
        self.rejects(self.package(files={"kev.json": kev_document()}, tamper=("kev.json",)))
        other = Ed25519PrivateKey.generate()
        self.rejects(build_package(other, files={"kev.json": kev_document()}))

    def test_manifest_fields_of_a_16_package_are_checked(self):
        for label, kwargs in {
            "no sources": {"sources": None},
            "empty sources": {"sources": []},
            "http source": {"sources": [{**manifest_sources()[0], "url": "http://example.invalid/x"}]},
            "bad redistribution": {"sources": [{**manifest_sources()[0], "redistribution": "maybe"}]},
            "missing licence": {"sources": [{k: v for k, v in manifest_sources()[0].items() if k != "license"}]},
            "duplicate source names": {"sources": manifest_sources() * 2},
            "future retrieved": {"sources": [{**manifest_sources()[0], "retrievedAt": iso(-30)}]},
            "unknown manifest field": {"manifest_extra": {"downloadUrl": "https://example.invalid/x"}},
            "bad update type": {"manifest_extra": {"updateType": "patch"}},
            "full with base": {"manifest_extra": {"baseSequence": 1, "baseSha256": "a" * 64}},
            "delta without base": {"update_type": "delta"},
            "delta base not lower": {"update_type": "delta", "base": (5, "a" * 64), "sequence": 5},
            "delta base bad digest": {"update_type": "delta", "base": (1, "xyz"), "sequence": 2},
        }.items():
            with self.subTest(label):
                kwargs.setdefault("sequence", 1)
                self.rejects(self.package(**kwargs))
        with self.assertRaises(ValueError):
            package_metadata({"sequence": 2, "files": {}, "sources": manifest_sources(), "updateType": "delta"})

    def test_hash_of_advisories_is_still_checked(self):
        self.rejects(self.package(tamper=("advisories.json",)))


class VendorAdvisoryTests(PackageCase):
    UBUNTU = {"kind": "ubuntu", "id": "CVE-2026-99010", "package": "fixture-src", "release": "noble",
              "fixedVersion": "2.0-1ubuntu0.24.04.2"}
    DEBIAN = {"kind": "debian", "id": "CVE-2026-99011", "package": "fixture-src", "release": "bookworm",
              "fixedVersion": "2.0-1+deb12u2"}
    RPM = {"kind": "rpm", "id": "CVE-2026-99012", "package": "fixture", "release": "rhel-9", "fixedVersion": "1:2.3.4-5.el9_4"}

    def observed(self, **kwargs):
        base = InventoryVersion("fixture-bin", "1.0", "linux-package", "LIN-PACKAGES", "a" * 64, package_manager="dpkg",
                                distro_id="ubuntu", distro_release="noble", distro_evidence_sha256="b" * 64,
                                source_package="fixture-src", source_version="2.0-1ubuntu0.24.04.1")
        return replace(base, **kwargs)

    def test_advisory_ids_are_accepted_for_the_owning_vendor_and_shown_on_candidates(self):
        records = [{**self.UBUNTU, "advisory": "USN-9999-1"}, {**self.DEBIAN, "advisory": "DSA-9999-2"},
                   {**self.RPM, "advisory": "RHSA-2026:9999"}]
        self.install(advisories=records)
        _, pinned = self.store.pin()
        ubuntu = pinned.match_inventory([self.observed()]).candidates[0][0]
        self.assertEqual((ubuntu["matchBasis"], ubuntu["vendorAdvisory"]), ("ubuntu_package_version", "USN-9999-1"))
        debian = self.observed(distro_id="debian", distro_release="bookworm", source_version="2.0-1+deb12u1")
        self.assertEqual(pinned.match_inventory([debian]).candidates[0][0]["vendorAdvisory"], "DSA-9999-2")
        rpm = self.observed(package_manager="rpm", distro_id="rhel", distro_release=None, distro_version="9.4", source_package="fixture",
                            source_version="1:2.3.4-4.el9")
        self.assertEqual(pinned.match_inventory([rpm]).candidates[0][0]["vendorAdvisory"], "RHSA-2026:9999")

    def test_fixed_installed_version_is_a_threshold_not_a_candidate_whatever_the_advisory_says(self):
        self.install(advisories=[{**self.UBUNTU, "advisory": "USN-9999-1"}])
        _, pinned = self.store.pin()
        result = pinned.match_inventory([self.observed(source_version="2.0-1ubuntu0.24.04.3")])
        self.assertEqual(result.candidates, {})
        self.assertEqual(result.backports[0]["vendorAdvisory"], "USN-9999-1")
        self.assertEqual(result.backports[0]["fixedVersion"], "2.0-1ubuntu0.24.04.2")

    def test_record_without_advisory_id_still_works_in_16(self):
        self.install(advisories=[self.UBUNTU])
        _, pinned = self.store.pin()
        candidate = pinned.match_inventory([self.observed()]).candidates[0][0]
        self.assertNotIn("vendorAdvisory", candidate)

    def test_advisory_id_of_another_vendor_or_bad_shape_is_refused(self):
        wrong = [
            {**self.UBUNTU, "advisory": "DSA-9999-1"}, {**self.UBUNTU, "advisory": "USN-9999"}, {**self.UBUNTU, "advisory": "usn-9999-1"},
            {**self.DEBIAN, "advisory": "USN-9999-1"}, {**self.DEBIAN, "advisory": "DSA-1-1; rm -rf"}, {**self.DEBIAN, "advisory": 7},
            {**self.RPM, "advisory": "DSA-9999-1"}, {**self.RPM, "advisory": "RLSA-2026:9999"},
            {**self.RPM, "release": "rocky-9", "advisory": "RHSA-2026:9999"},
            {**self.RPM, "advisory": "RHSA-2026:99"}, {**self.RPM, "advisory": ""},
        ]
        for record in wrong:
            with self.subTest(record=record):
                self.rejects(self.package(advisories=[record]))

    def test_dla_and_other_rpm_vendor_ids_are_accepted_for_their_own_release(self):
        self.install(advisories=[{**self.DEBIAN, "advisory": "DLA-4000-1"},
                                 {**self.RPM, "id": "CVE-2026-99013", "release": "rocky-9", "advisory": "RLSA-2026:9999"},
                                 {**self.RPM, "id": "CVE-2026-99014", "release": "almalinux-9", "advisory": "ALSA-2026:9999"}])
        self.assertEqual(self.store.status()["advisoryCount"], 3)

    def test_advisory_field_needs_the_16_schema(self):
        self.rejects(self.package(advisories=[{**self.UBUNTU, "advisory": "USN-9999-1"}], schema="1.3"))
        self.rejects(self.package(advisories=[{**self.DEBIAN, "advisory": "DSA-9999-1"}], schema="1.2"))

    def test_module_stream_package_is_reported_unsupported_and_never_counted_as_fixed(self):
        self.install(advisories=[{**self.RPM, "advisory": "RHSA-2026:9999"}])
        _, pinned = self.store.pin()
        modular = InventoryVersion("fixture", "2.0", "linux-package", "LIN-PACKAGES", "c" * 64, package_manager="rpm", distro_id="rhel",
                                   distro_version="9.4", distro_evidence_sha256="d" * 64, source_package="fixture",
                                   source_version="1:2.3.4-9.module+el9.4.0+1234+abcdef")
        result = pinned.match_inventory([modular])
        self.assertEqual(result.candidates, {})
        self.assertEqual(result.backports, [], "an unsupported comparison is not a pass")
        self.assertEqual(result.checked, set(), "the package is not marked as checked")
        row, = result.unsupported
        self.assertEqual((row["reason"], row["id"]), ("module_stream", "CVE-2026-99012"))
        self.assertEqual(row["inventoryEvidenceSha256"], "c" * 64)
        self.assertEqual(row["knowledgeSequence"], 1)

    def test_release_mismatch_and_invalid_versions_are_reported_unsupported(self):
        self.install(advisories=[self.UBUNTU])
        _, pinned = self.store.pin()
        for version, reason in (("2.0-1ubuntu0.22.04.1", "release_mismatch"), ("not a version", "invalid_version")):
            with self.subTest(version=version):
                result = pinned.match_inventory([self.observed(source_version=version)])
                self.assertEqual(result.candidates, {})
                self.assertEqual([row["reason"] for row in result.unsupported], [reason])


class NucleiCatalogueInPackageTests(PackageCase):
    def test_signed_reviewed_catalogue_is_installed_and_listed(self):
        status = self.install(files=nuclei_files())
        self.assertEqual(status["nucleiTemplates"], 1)
        catalogue, provenance = self.store.pin()[1].nuclei_catalogue()
        row, = catalogue.listing()
        self.assertEqual((row["id"], row["reviewer"], row["file"]), ("fixture-version-page", "Sinov ko‘rib chiquvchisi", "templates/fixture-version-page.yaml"))
        self.assertEqual(provenance["knowledgeSha256"], status["sha256"])

    def test_package_without_a_catalogue_has_none(self):
        self.install()
        catalogue, _ = self.store.pin()[1].nuclei_catalogue()
        self.assertIsNone(catalogue)
        self.assertNotIn("nucleiTemplates", self.store.status())

    def test_template_hash_that_differs_from_the_catalogue_is_refused(self):
        files = nuclei_files()
        files["templates/fixture-version-page.yaml"] = template_yaml(words="Other-Server/9")
        self.rejects(self.package(files=files))

    def test_template_changed_after_signing_is_refused(self):
        self.rejects(self.package(files=nuclei_files(), tamper=("templates/fixture-version-page.yaml",)))

    def test_catalogue_signed_by_an_unknown_key_is_refused(self):
        self.rejects(build_package(Ed25519PrivateKey.generate(), files=nuclei_files()))

    def test_forbidden_or_unreviewed_tags_are_refused(self):
        for tags, allowed in (("tech,intrusive", ("tech", "intrusive")), ("tech,fixture,dos", ("tech", "fixture", "dos")),
                              ("tech,fixture,extra", ("tech", "fixture"))):
            with self.subTest(tags=tags):
                self.rejects(self.package(files=nuclei_files(template_yaml(tags=tags), allowed=allowed)))

    def test_unsafe_template_content_is_refused_even_when_reviewed_and_signed(self):
        for label, body in {"post": template_yaml(method="POST"), "workflow": template_yaml(extra_top="workflows:\n  - template: a.yaml\n"),
                            "raw": template_yaml(extra_request="    raw:\n      - |\n        GET / HTTP/1.1\n"),
                            "code": template_yaml(extra_top="code:\n  - engine: [sh]\n")}.items():
            with self.subTest(label):
                self.rejects(self.package(files=nuclei_files(body)))

    def test_a_template_whose_path_leaves_the_target_is_refused_even_when_reviewed_and_signed(self):
        for path in ("{{BaseURL}}@192.168.1.5/x", "{{BaseURL}}@evil.example", "{{RootURL}}@10.0.0.1/", "{{BaseURL}}:81/x",
                     "{{BaseURL}}.evil.example/x", "{{BaseURL}}{{Hostname}}"):
            with self.subTest(path=path):
                self.rejects(self.package(files=nuclei_files(template_yaml(path=path))), "dan keyin faqat")
        self.assertFalse(self.store.status()["installed"], "nothing was installed by the refused packages")
        # the same package with an ordinary path under the target installs
        status = self.install(files=nuclei_files(template_yaml(path="{{BaseURL}}/fixture-version?a=1")))
        self.assertEqual(status["nucleiTemplates"], 1)

    def test_catalogue_and_template_files_must_belong_together(self):
        files = nuclei_files()
        self.rejects(self.package(files={"nuclei-catalogue.json": files["nuclei-catalogue.json"]}))
        self.rejects(self.package(files={"templates/fixture-version-page.yaml": files["templates/fixture-version-page.yaml"]}))
        stray = template_yaml("stray-template")
        self.rejects(self.package(files={**files, "templates/stray-template.yaml": stray}))
        self.rejects(self.package(files={**files, "templates/Bad Name.yaml": stray}))
        self.rejects(self.package(files=nuclei_files(), schema="1.5"))

    def test_catalogue_without_review_data_is_refused(self):
        body = template_yaml()
        row = catalogue_row(body)
        for broken in ({**row, "reviewer": ""}, {k: v for k, v in row.items() if k not in ("reviewedAt",)},
                       {k: v for k, v in row.items() if k != "allowedTags"}, {**row, "reviewedAt": "2999-01-01"}):
            with self.subTest(row=sorted(broken)):
                files = {"templates/fixture-version-page.yaml": body, "nuclei-catalogue.json": catalogue_document([broken])}
                self.rejects(self.package(files=files))


class DeltaAndRollbackTests(PackageCase):
    def archive_names(self, path):
        with zipfile.ZipFile(path) as archive:
            return archive.namelist()

    def test_delta_carries_only_changed_files_and_is_stored_as_a_full_verifiable_package(self):
        first = self.install(files=score_files())
        delta = self.package(sequence=2, files=score_files(**{"kev.json": kev_document([
            {"cveID": "CVE-2026-99002", "dateAdded": day(3), "dueDate": day(-18), "knownRansomwareCampaignUse": "Unknown"}])}),
            update_type="delta", base=(1, first["contentSha256"]), omit=("advisories.json", "epss.json", "cvss.json"))
        self.assertLess(len(delta), len(self.package(files=score_files())))
        status = self.store.install_bundle(delta)
        self.assertEqual((status["sequence"], status["updateType"], status["baseSequence"]), (2, "delta", 1))
        self.assertTrue(status["hasPrevious"])
        stored = Path(self.directory.name) / "current.arkkb"
        self.assertEqual(self.archive_names(stored), ["manifest.json", "manifest.sig", "advisories.json", "cvss.json", "epss.json", "kev.json"])
        _, pinned = self.store.pin()
        view = pinned.scores_for("CVE-2026-99002")
        self.assertEqual(view["kev"]["state"], "listed")
        self.assertEqual(pinned.scores_for("CVE-2026-99001")["kev"]["state"], "not_listed", "the delta replaced the KEV file")
        self.assertEqual(pinned.scores_for("CVE-2026-99001")["epss"]["state"], "scored", "unchanged files come from the base")
        # The stored result verifies on its own, with a fresh store that never saw the base.
        with tempfile.TemporaryDirectory() as other:
            self.assertEqual(KnowledgeStore(other, public_bytes(self.signer)).install_bundle(stored.read_bytes())["sequence"], 2)

    def issuer_packages(self, count):
        """What an issuer ships for sequences 1..count: a full package and a delta (from its own full package of the previous sequence) each.

        Every sequence changes the KEV file only; the full package of a sequence is built from the same inputs as its delta.
        """
        fulls, deltas = {}, {}
        for sequence in range(1, count + 1):
            kev = kev_document([{"cveID": f"CVE-2026-9{9000 + sequence}", "dateAdded": day(3), "dueDate": day(-18),
                                 "knownRansomwareCampaignUse": "Unknown"}])
            files = score_files(**{"kev.json": kev})
            fulls[sequence] = self.package(sequence=sequence, files=files)
            if sequence > 1:
                base = KnowledgeStore(tempfile.mkdtemp(dir=self.directory.name), public_bytes(self.signer)).install_bundle(fulls[sequence - 1])
                deltas[sequence] = self.package(sequence=sequence, files=files, update_type="delta", base=(sequence - 1, base["contentSha256"]),
                                                omit=("advisories.json", "epss.json", "cvss.json"))
        return fulls, deltas

    def test_the_delta_identity_does_not_depend_on_the_archive_bytes(self):
        fulls, deltas = self.issuer_packages(2)
        results = {}
        for label, blob in (("full", fulls[2]), ("delta", deltas[2])):
            directory = tempfile.mkdtemp(dir=self.directory.name)
            store = KnowledgeStore(directory, public_bytes(self.signer))
            store.install_bundle(fulls[1])
            results[label] = (store.install_bundle(blob), (Path(directory) / "current.arkkb").read_bytes())
        self.assertEqual(results["full"][0]["contentSha256"], results["delta"][0]["contentSha256"],
                         "the full package and the delta of one sequence are the same content")
        self.assertNotEqual(results["full"][1], results["delta"][1], "the stored archive bytes differ, so they cannot be the identity")
        self.assertNotEqual(results["full"][0]["sha256"], results["delta"][0]["sha256"])

    def test_a_chain_of_deltas_applies_in_order_and_rolls_back(self):
        fulls, deltas = self.issuer_packages(4)
        self.store.install_bundle(fulls[1])
        for sequence in (2, 3, 4):
            status = self.store.install_bundle(deltas[sequence])
            self.assertEqual((status["sequence"], status["updateType"], status["baseSequence"]), (sequence, "delta", sequence - 1))
            _, pinned = self.store.pin()
            self.assertEqual(pinned.scores_for(f"CVE-2026-9{9000 + sequence}")["kev"]["state"], "listed")
            self.assertEqual(pinned.scores_for("CVE-2026-99001")["epss"]["state"], "scored", "unchanged files still come from the chain")
        # the stored package carries the same content as the issuer's full package of that sequence
        with tempfile.TemporaryDirectory() as other:
            reference = KnowledgeStore(other, public_bytes(self.signer)).install_bundle(fulls[4])
        self.assertEqual(self.store.status()["contentSha256"], reference["contentSha256"])
        # a delta made for another sequence of the chain, or a replay, does not apply
        self.assertIn("mos kelmaydi", self.rejects(deltas[3]))
        self.assertIn("mos kelmaydi", self.rejects(deltas[4]))
        rolled = self.store.rollback()
        self.assertEqual(rolled["sequence"], 3)
        self.assertEqual(self.store.install_bundle(deltas[4])["sequence"], 4, "the chain continues after a rollback")

    def test_delta_for_another_base_is_refused(self):
        first = self.install(files=score_files())
        wrong_hash = self.package(sequence=2, files=score_files(), update_type="delta", base=(1, "0" * 64), omit=("advisories.json",))
        self.assertIn("mos kelmaydi", self.rejects(wrong_hash))
        wrong_sequence = self.package(sequence=3, files=score_files(), update_type="delta", base=(2, first["contentSha256"]), omit=("advisories.json",))
        self.assertIn("mos kelmaydi", self.rejects(wrong_sequence))

    def test_delta_without_an_installed_base_is_refused(self):
        blob = self.package(sequence=2, files=score_files(), update_type="delta", base=(1, "a" * 64), omit=("advisories.json",))
        self.assertIn("mos kelmaydi", self.rejects(blob))

    def test_delta_whose_unchanged_file_does_not_match_the_signed_hash_is_refused(self):
        first = self.install(files={"kev.json": kev_document()})
        changed_advisories = [advisory(), advisory("CVE-2026-99003")]
        blob = self.package(sequence=2, advisories=changed_advisories, files={"kev.json": kev_document()}, update_type="delta",
                            base=(1, first["contentSha256"]), omit=("advisories.json", "kev.json"))
        self.assertIn("topa olmadi", self.rejects(blob))

    def test_tampered_delta_file_is_refused(self):
        first = self.install(files=score_files())
        blob = self.package(sequence=2, files=score_files(), update_type="delta", base=(1, first["contentSha256"]),
                            omit=("advisories.json", "epss.json", "cvss.json"), tamper=("kev.json",))
        self.rejects(blob)

    def test_unsigned_delta_is_refused(self):
        first = self.install(files=score_files())
        blob = build_package(Ed25519PrivateKey.generate(), sequence=2, files=score_files(), update_type="delta",
                             base=(1, first["contentSha256"]), omit=("advisories.json", "epss.json", "cvss.json"))
        self.rejects(blob)

    def test_replayed_or_older_package_is_refused(self):
        self.install(sequence=5)
        self.assertIn("yangiroq emas", self.rejects(self.package(sequence=5)))
        self.assertIn("yangiroq emas", self.rejects(self.package(sequence=4)))

    def test_install_keeps_previous_package_and_rollback_swaps_back(self):
        one = self.install(sequence=1, files={"kev.json": kev_document()})
        self.assertFalse(one["hasPrevious"])
        two = self.install(sequence=2, files=score_files())
        self.assertTrue(two["hasPrevious"])
        self.assertIsNotNone(self.store.pin()[1].scores_for("CVE-2026-99001")["epss"].get("score"))
        back = self.store.rollback()
        self.assertEqual((back["sequence"], back["sha256"]), (1, one["sha256"]))
        self.assertEqual(self.store.pin()[1].scores_for("CVE-2026-99001")["epss"], {"state": "unknown"})
        forward = self.store.rollback()
        self.assertEqual((forward["sequence"], forward["sha256"]), (2, two["sha256"]))
        # A fresh store reads the same installed state from disk.
        self.assertEqual(KnowledgeStore(self.directory.name, public_bytes(self.signer)).status()["sequence"], 2)

    def test_rollback_without_a_backup_or_with_a_damaged_one_changes_nothing(self):
        with self.assertRaises(ValueError):
            self.store.rollback()
        self.install(sequence=1)
        with self.assertRaises(ValueError):
            self.store.rollback()
        two = self.install(sequence=2)
        previous = Path(self.directory.name) / "previous.arkkb"
        previous.write_bytes(previous.read_bytes()[:-40])  # truncated backup
        with self.assertRaises(ValueError):
            self.store.rollback()
        self.assertEqual(self.store.status()["sha256"], two["sha256"])

    def test_rollback_does_not_accept_a_backup_signed_by_another_key(self):
        self.install(sequence=1)
        two = self.install(sequence=2)
        foreign = build_package(Ed25519PrivateKey.generate(), sequence=1)
        (Path(self.directory.name) / "previous.arkkb").write_bytes(foreign)
        with self.assertRaises(ValueError):
            self.store.rollback()
        self.assertEqual(self.store.status()["sha256"], two["sha256"])

    def test_refused_install_neither_replaces_current_nor_overwrites_the_backup(self):
        one = self.install(sequence=1)
        two = self.install(sequence=2)
        previous = (Path(self.directory.name) / "previous.arkkb").read_bytes()
        self.rejects(self.package(sequence=3, files={"kev.json": kev_document([{"cveID": "bad"}])}))
        self.assertEqual(self.store.status()["sha256"], two["sha256"])
        self.assertEqual((Path(self.directory.name) / "previous.arkkb").read_bytes(), previous)
        self.assertEqual(hashlib.sha256(previous).hexdigest(), one["sha256"])
        leftovers = [item.name for item in Path(self.directory.name).iterdir() if item.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])

    def test_full_install_of_the_same_content_is_deterministic(self):
        first = self.package(sequence=1, files=score_files(), created_at="2026-12-01T00:00:00Z")
        second = self.package(sequence=1, files=score_files(), created_at="2026-12-01T00:00:00Z")
        self.assertEqual(hashlib.sha256(first).hexdigest(), hashlib.sha256(second).hexdigest())

    def test_archive_with_extra_or_missing_members_is_refused(self):
        blob = self.package(files={"kev.json": kev_document()})
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            members = [(name, archive.read(name)) for name in archive.namelist()]
        from arkon.knowledge import build_archive
        self.rejects(build_archive(members[:-1]))
        self.rejects(build_archive([*members, ("../escape.json", b"{}")]))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)  # zipfile warns about the duplicate name this test builds on purpose
            duplicated = build_archive([*members, members[0]])
        self.rejects(duplicated)


if __name__ == "__main__":
    unittest.main()
