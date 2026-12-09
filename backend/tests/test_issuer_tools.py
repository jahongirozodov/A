"""Issuer tooling for the 1.6 package (VUL-03..08): reviewed Nuclei catalogue builder and the offline_admin commands end to end.

Real command lines run as subprocesses with generated test keys; inputs are synthetic and nothing is fetched.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from arkon.knowledge import KnowledgeStore
from backend.tests.package_fixtures import advisory, day, template_yaml
from backend.tests.test_score_feeds import RETRIEVED, epss_bytes, kev_bytes, nvd_entry, nvd_page, v31, v40
from tools.nuclei_catalogue import build_catalogue

SCRIPT = Path(__file__).resolve().parents[2] / "tools" / "offline_admin.py"
DSA = ("[20 Feb 2026] DSA-5999-1 fixture-tool - security update\n\t{CVE-2026-99001}\n"
       "\t[bookworm] - fixture-tool 1.3.4-2+deb12u1\n")
SOURCE = {"name": "Fixture feeds (test data)", "url": "https://example.invalid/feeds", "retrievedAt": "2026-12-01T00:00:00Z",
          "license": "Sinov ma’lumoti", "redistribution": "approved", "records": 1}


def reviews_document(*files, source=None):
    return {"source": source or {"name": "Fixture templates (test data)", "url": "https://example.invalid/templates",
                                 "retrievedAt": "2026-12-01T00:00:00Z"},
            "reviews": [{"file": name, "reviewer": "Sinov ko‘rib chiquvchisi", "reviewedAt": day(2), "allowedTags": ["tech", "fixture"]}
                        for name in files]}


class CatalogueBuilderTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.templates = self.root / "templates-src"
        self.templates.mkdir()
        self.reviews = self.root / "reviews.json"

    def put(self, name="a.yaml", body=None):
        (self.templates / name).write_bytes(body if body is not None else template_yaml())

    def review(self, *files, **kwargs):
        self.reviews.write_text(json.dumps(reviews_document(*files, **kwargs)), encoding="utf-8")

    def build(self):
        return build_catalogue(self.templates, self.reviews)

    def test_reviewed_templates_become_a_catalogue_with_matching_hashes(self):
        self.put("a.yaml")
        self.put("b.yaml", template_yaml("fixture-second-page", tags="tech", path="{{BaseURL}}/second"))
        self.put("unreviewed.yaml", template_yaml("fixture-unreviewed"))
        self.review("a.yaml", "b.yaml")
        files, report = self.build()
        self.assertEqual(sorted(files), ["nuclei-catalogue.json", "templates/fixture-second-page.yaml", "templates/fixture-version-page.yaml"])
        self.assertEqual((report["templates"], report["unreviewedIgnored"], report["unreviewedExamples"]), (2, 1, ["unreviewed.yaml"]))
        catalogue = json.loads(files["nuclei-catalogue.json"])
        for row in catalogue["templates"]:
            self.assertEqual(row["sha256"], hashlib.sha256(files[row["file"]]).hexdigest())
            self.assertEqual(row["reviewer"], "Sinov ko‘rib chiquvchisi")
        self.assertEqual([row["id"] for row in catalogue["templates"]], sorted(row["id"] for row in catalogue["templates"]))

    def test_the_same_inputs_give_identical_bytes(self):
        self.put()
        self.review("a.yaml")
        self.assertEqual(self.build()[0], self.build()[0])

    def test_templates_the_application_gate_refuses_are_never_catalogued(self):
        cases = {"forbidden tag": template_yaml(tags="tech,intrusive"), "post": template_yaml(method="POST"),
                 "workflow": template_yaml(extra_top="workflows:\n  - template: x.yaml\n"), "outside path": template_yaml(path="/admin"),
                 "not yaml": b"id: [unterminated\n", "empty": b""}
        for label, body in cases.items():
            with self.subTest(label):
                self.put("a.yaml", body)
                self.review("a.yaml")
                with self.assertRaisesRegex(ValueError, "a.yaml"):
                    self.build()

    def test_review_file_problems_are_refused(self):
        self.put()
        valid = reviews_document("a.yaml")
        row = valid["reviews"][0]
        cases = {
            "no reviews": {"source": valid["source"], "reviews": []},
            "extra key": {**valid, "x": 1},
            "missing reviewer": {**valid, "reviews": [{key: row[key] for key in row if key != "reviewer"}]},
            "unknown file": {**valid, "reviews": [{**row, "file": "missing.yaml"}]},
            "path traversal": {**valid, "reviews": [{**row, "file": "../a.yaml"}]},
            "hidden file": {**valid, "reviews": [{**row, "file": ".a.yaml"}]},
            "wrong suffix": {**valid, "reviews": [{**row, "file": "a.yml"}]},
            "twice reviewed": {**valid, "reviews": [row, row]},
            "bad date": {**valid, "reviews": [{**row, "reviewedAt": "yesterday"}]},
            "future date": {**valid, "reviews": [{**row, "reviewedAt": day(-30)}]},
            "empty reviewer": {**valid, "reviews": [{**row, "reviewer": " "}]},
            "forbidden allowed tag": {**valid, "reviews": [{**row, "allowedTags": ["tech", "exploit"]}]},
            "no allowed tags": {**valid, "reviews": [{**row, "allowedTags": []}]},
            "tag not allowed by review": {**valid, "reviews": [{**row, "allowedTags": ["other"]}]},
            "no source": {"reviews": valid["reviews"]},
        }
        for label, document in cases.items():
            with self.subTest(label):
                self.reviews.write_text(json.dumps(document), encoding="utf-8")
                with self.assertRaises(ValueError):
                    self.build()
        self.reviews.write_text("[]", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.build()

    def test_duplicate_template_ids_in_different_files_are_refused(self):
        self.put("a.yaml")
        self.put("copy.yaml")
        self.review("a.yaml", "copy.yaml")
        with self.assertRaisesRegex(ValueError, "takrorlangan"):
            self.build()

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_symlinks_and_oversize_templates_are_refused(self):
        self.put("real.yaml")
        (self.templates / "link.yaml").symlink_to(self.templates / "real.yaml")
        self.review("link.yaml")
        with self.assertRaises(ValueError):
            self.build()
        link_dir = self.root / "dir-link"
        link_dir.symlink_to(self.templates)
        self.review("real.yaml")
        with self.assertRaises(ValueError):
            build_catalogue(link_dir, self.reviews)
        self.put("big.yaml", template_yaml() + b"# " + b"x" * 70000 + b"\n")
        self.review("big.yaml")
        with self.assertRaises(ValueError):
            self.build()

    def test_missing_inputs_are_refused(self):
        with self.assertRaises(ValueError):
            build_catalogue(self.root / "nope", self.reviews)
        self.put()
        with self.assertRaises(ValueError):
            build_catalogue(self.templates, self.root / "nope.json")


class OfflineAdminScoringTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.private, self.public = self.root / "private.pem", self.root / "public.pem"
        key = Ed25519PrivateKey.generate()
        self.private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.advisories = self.write("advisories.json", [advisory("CVE-2026-99001"), advisory("CVE-2026-99002")])
        self.sources = self.write("sources.json", [SOURCE])

    def write(self, name, value):
        path = self.root / name
        path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode("utf-8"))
        return path

    def run_command(self, *arguments):
        command = [sys.executable, "-B", "-X", "utf8", str(SCRIPT), *map(str, arguments)]
        return subprocess.run(command, capture_output=True, encoding="utf-8", timeout=60)

    def ok(self, *arguments):
        result = self.run_command(*arguments)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def refused(self, *arguments):
        result = self.run_command(*arguments)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("Xato:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result.stderr

    def collect_all(self):
        outputs = {name: self.root / f"{name}.json" for name in ("kev", "epss", "cvss", "vendor")}
        kev = self.ok("collect-kev", "--input", self.write("kev-source.json", kev_bytes()), "--retrieved-at", RETRIEVED, "--output", outputs["kev"])
        epss = self.ok("collect-epss", "--input", self.write("epss-source.csv", epss_bytes()), "--retrieved-at", RETRIEVED,
                       "--advisories", self.advisories, "--output", outputs["epss"])
        nvd = self.write("nvd.json", nvd_page([nvd_entry("CVE-2026-99001", cvssMetricV31=[v31()], cvssMetricV40=[v40()])]))
        cvss = self.ok("collect-cvss", "--nvd-response", nvd, "--retrieved-at", RETRIEVED, "--output", outputs["cvss"])
        vendor = self.ok("collect-vendor", "--debian-list", self.write("dsa.txt", DSA.encode("utf-8")), "--output", outputs["vendor"])
        return outputs, {"kev": kev, "epss": epss, "cvss": cvss, "vendor": vendor}

    def catalogue(self):
        source = self.root / "templates-src"
        source.mkdir(exist_ok=True)
        (source / "a.yaml").write_bytes(template_yaml())
        reviews = self.write("reviews.json", reviews_document("a.yaml"))
        output = self.root / "nuclei-out"
        result = self.ok("catalogue-nuclei", "--templates-dir", source, "--reviews", reviews, "--output-dir", output)
        return output, result

    def build(self, output, *flags, sequence=7, advisories=None):
        return self.run_command("build-update", "--private-key", self.private, "--advisories", advisories or self.advisories,
                                "--data-schema-version", "1.6", "--sequence", sequence, "--sources", self.sources, "--output", output, *flags)

    def verify(self, package):
        return self.ok("verify-update", "--public-key", self.public, "--input", package)

    def test_collectors_report_counts_and_write_files_that_the_builder_accepts(self):
        outputs, reports = self.collect_all()
        self.assertEqual(reports["kev"]["records"], 2)
        self.assertEqual(reports["epss"]["records"], 2)
        self.assertTrue(reports["epss"]["restrictedToAdvisories"])
        self.assertEqual(reports["cvss"]["records"], 1)
        self.assertEqual(reports["vendor"]["records"], 1)
        self.assertEqual(reports["vendor"]["reports"]["debian"]["records"], 1)
        for name, result in reports.items():
            self.assertEqual(result["sha256"], hashlib.sha256(outputs[name].read_bytes()).hexdigest())
        nuclei_dir, nuclei = self.catalogue()
        self.assertEqual(nuclei["templates"], 1)
        package = self.root / "full.arkupd"
        built = self.build(package, "--kev", outputs["kev"], "--epss", outputs["epss"], "--cvss", outputs["cvss"], "--nuclei-dir", nuclei_dir,
                           "--advisories", outputs["vendor"])
        self.assertEqual(built.returncode, 0, built.stderr)
        verified = self.verify(package)
        self.assertTrue(verified["signatureVerified"])
        self.assertEqual(verified["dataSchemaVersion"], "1.6")
        with zipfile.ZipFile(package) as archive:
            names = archive.namelist()
            manifest = json.loads(archive.read("manifest.json"))
            advisory_rows = json.loads(archive.read("advisories.json"))
        for expected in ("cvss.json", "kev.json", "epss.json", "nuclei-catalogue.json", "templates/fixture-version-page.yaml"):
            self.assertIn(expected, names)
            self.assertIn(expected, manifest["files"])
        self.assertEqual(manifest["sources"][0]["redistribution"], "approved")
        self.assertEqual(manifest["updateType"] if "updateType" in manifest else "full", "full")
        self.assertIn("DSA-5999-1", {row.get("advisory") for row in advisory_rows})

    def test_collectors_refuse_damaged_inputs_without_writing_output(self):
        output = self.root / "out.json"
        cases = [("collect-kev", "--input", self.write("bad.json", kev_bytes()[:-20])),
                 ("collect-epss", "--input", self.write("bad.csv", b"cve,epss\n")),
                 ("collect-cvss", "--nvd-response", self.write("bad-nvd.json", b"{}")),
                 ("collect-vendor", "--debian-list", self.write("bad.txt", b"hello\nworld\n")),
                 ("collect-vendor", "--oval", self.write("bad-oval.xml", b"<x/>"), "--oval-kind", "rpm", "--oval-release", "rhel-9"),
                 ("collect-kev", "--input", self.root / "missing.json")]
        for case in cases:
            with self.subTest(case[0]):
                self.refused(*case, "--output", output)
                self.assertFalse(output.exists())

    def test_collectors_do_not_overwrite_existing_output(self):
        output = self.root / "kev.json"
        output.write_bytes(b"keep")
        self.refused("collect-kev", "--input", self.write("kev-source.json", kev_bytes()), "--output", output)
        self.assertEqual(output.read_bytes(), b"keep")

    def test_collect_vendor_needs_a_source_and_complete_oval_options(self):
        output = self.root / "vendor.json"
        self.refused("collect-vendor", "--output", output)
        self.refused("collect-vendor", "--oval", self.write("o.xml", b"<x/>"), "--output", output)
        self.refused("collect-vendor", "--debian-list", self.write("dsa.txt", DSA.encode("utf-8")), "--oval-kind", "rpm", "--output", output)
        # a file in which nothing could be read as a fix produces no package input
        empty = DSA.replace("fixture-tool 1.3.4-2+deb12u1", "fixture-tool <not-affected>")
        self.refused("collect-vendor", "--debian-list", self.write("empty.txt", empty.encode("utf-8")), "--output", output)
        self.assertFalse(output.exists())

    def test_collect_cvss_without_any_cvss_metric_is_refused(self):
        nvd = self.write("nvd.json", nvd_page([nvd_entry("CVE-2026-99001")]))
        self.refused("collect-cvss", "--nvd-response", nvd, "--output", self.root / "cvss.json")

    def test_catalogue_command_refuses_unsafe_input_and_existing_output(self):
        source = self.root / "templates-src"
        source.mkdir()
        (source / "a.yaml").write_bytes(template_yaml(tags="tech,exploit"))
        reviews = self.write("reviews.json", reviews_document("a.yaml"))
        output = self.root / "nuclei-out"
        self.refused("catalogue-nuclei", "--templates-dir", source, "--reviews", reviews, "--output-dir", output)
        self.assertFalse(output.exists())
        (source / "a.yaml").write_bytes(template_yaml())
        output.mkdir()
        self.refused("catalogue-nuclei", "--templates-dir", source, "--reviews", reviews, "--output-dir", output)
        self.assertEqual(list(output.iterdir()), [])

    def test_a_tampered_template_after_cataloguing_is_refused_by_the_builder(self):
        nuclei_dir, _ = self.catalogue()
        template = nuclei_dir / "templates" / "fixture-version-page.yaml"
        template.write_bytes(template.read_bytes() + b"# edited after review\n")
        package = self.root / "tampered.arkupd"
        built = self.build(package, "--nuclei-dir", nuclei_dir)
        self.assertEqual(built.returncode, 2, built.stdout)
        self.assertIn("Xato:", built.stderr)
        self.assertFalse(package.exists())

    def test_a_forbidden_tag_written_into_the_catalogue_by_hand_is_refused(self):
        nuclei_dir, _ = self.catalogue()
        catalogue = nuclei_dir / "nuclei-catalogue.json"
        document = json.loads(catalogue.read_text(encoding="utf-8"))
        document["templates"][0]["allowedTags"].append("dos")
        catalogue.write_text(json.dumps(document), encoding="utf-8")
        built = self.build(self.root / "forbidden.arkupd", "--nuclei-dir", nuclei_dir)
        self.assertEqual(built.returncode, 2, built.stdout)
        self.assertFalse((self.root / "forbidden.arkupd").exists())

    def test_nuclei_directory_needs_a_templates_folder_and_safe_names(self):
        nuclei_dir, _ = self.catalogue()
        (nuclei_dir / "templates" / "Bad Name.yaml").write_bytes(b"id: x\n")
        built = self.build(self.root / "badname.arkupd", "--nuclei-dir", nuclei_dir)
        self.assertEqual(built.returncode, 2)
        self.assertFalse((self.root / "badname.arkupd").exists())
        lonely = self.root / "lonely"
        lonely.mkdir()
        (lonely / "nuclei-catalogue.json").write_bytes((nuclei_dir / "nuclei-catalogue.json").read_bytes())
        built = self.build(self.root / "lonely.arkupd", "--nuclei-dir", lonely)
        self.assertEqual(built.returncode, 2)

    def test_scoring_options_need_the_1_6_schema(self):
        outputs, _ = self.collect_all()
        for flags in (("--kev", outputs["kev"]), ("--epss", outputs["epss"]), ("--cvss", outputs["cvss"]), ("--sources", self.sources),
                      ("--update-type", "delta")):
            with self.subTest(flags=flags[0]):
                package = self.root / "old.arkupd"
                result = self.run_command("build-update", "--private-key", self.private, "--advisories", self.advisories,
                                          "--data-schema-version", "1.5", "--sequence", 3, "--output", package, *flags)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("1.6", result.stderr)
                self.assertFalse(package.exists())

    def test_sources_are_required_and_unapproved_redistribution_needs_internal_only(self):
        package = self.root / "nosources.arkupd"
        result = self.run_command("build-update", "--private-key", self.private, "--advisories", self.advisories,
                                  "--data-schema-version", "1.6", "--sequence", 3, "--output", package)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--sources", result.stderr)
        for state in ("pending", "not_approved"):
            with self.subTest(state=state):
                path = self.write("sources-unapproved.json", [{**SOURCE, "redistribution": state}])
                package = self.root / f"{state}.arkupd"
                blocked = self.run_command("build-update", "--private-key", self.private, "--advisories", self.advisories,
                                           "--data-schema-version", "1.6", "--sequence", 3, "--sources", path, "--output", package)
                self.assertEqual(blocked.returncode, 2)
                self.assertIn("--internal-only", blocked.stderr)
                self.assertFalse(package.exists())
                allowed = self.run_command("build-update", "--private-key", self.private, "--advisories", self.advisories,
                                           "--data-schema-version", "1.6", "--sequence", 3, "--sources", path, "--internal-only", "--output", package)
                self.assertEqual(allowed.returncode, 0, allowed.stderr)
                with zipfile.ZipFile(package) as archive:
                    self.assertEqual(json.loads(archive.read("manifest.json"))["sources"][0]["redistribution"], state)
        bad = self.write("sources-bad.json", [{**SOURCE, "redistribution": "yes"}])
        result = self.run_command("build-update", "--private-key", self.private, "--advisories", self.advisories, "--data-schema-version", "1.6",
                                  "--sequence", 3, "--sources", bad, "--internal-only", "--output", self.root / "bad.arkupd")
        self.assertEqual(result.returncode, 2)

    def test_delta_carries_only_changed_files_and_installs_on_its_base(self):
        outputs, _ = self.collect_all()
        base = self.root / "base.arkupd"
        built = self.build(base, "--kev", outputs["kev"], "--epss", outputs["epss"], "--cvss", outputs["cvss"], sequence=7)
        self.assertEqual(built.returncode, 0, built.stderr)
        newer_epss = self.root / "epss-new.json"
        self.ok("collect-epss", "--input", self.write("epss2.csv", epss_bytes(["CVE-2026-99001,0.9,0.99", "CVE-2026-99002,0.2,0.5"],
                                                                         header="#model_version:v2026.12.02,score_date:2026-12-02T12:55:00Z")),
                "--retrieved-at", RETRIEVED, "--advisories", self.advisories, "--output", newer_epss)
        delta = self.root / "delta.arkupd"
        result = self.build(delta, "--kev", outputs["kev"], "--epss", newer_epss, "--cvss", outputs["cvss"], "--update-type", "delta",
                            "--base-package", base, sequence=8)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["omittedUnchangedFiles"], ["advisories.json", "cvss.json", "kev.json"])
        with zipfile.ZipFile(delta) as archive:
            self.assertEqual(sorted(archive.namelist()), ["epss.json", "manifest.json", "manifest.sig"])
            manifest = json.loads(archive.read("manifest.json"))
        self.assertEqual((manifest["updateType"], manifest["baseSequence"]), ("delta", 7))
        with tempfile.TemporaryDirectory() as store_dir:
            base_status = KnowledgeStore(store_dir, self.public.read_bytes()).install_bundle(base.read_bytes())
        self.assertEqual(manifest["baseSha256"], base_status["contentSha256"], "the base is named by its content, not by its archive bytes")
        self.assertLess(delta.stat().st_size, base.stat().st_size)
        # on its own a delta has no base and is refused; with the base installed it applies
        standalone = self.run_command("verify-update", "--public-key", self.public, "--input", delta)
        self.assertEqual(standalone.returncode, 2, standalone.stdout)
        with tempfile.TemporaryDirectory() as store_dir:
            store = KnowledgeStore(store_dir, self.public.read_bytes())
            store.install_bundle(base.read_bytes())
            status = store.install_bundle(delta.read_bytes())
            self.assertEqual(status["sequence"], 8)
            self.assertEqual(status["datasets"]["epss"]["modelVersion"], "v2026.12.02")

    def test_a_delta_chain_is_built_from_the_full_packages_of_the_issuer(self):
        outputs, _ = self.collect_all()
        full = {7: self.root / "full-7.arkupd", 8: self.root / "full-8.arkupd"}
        self.assertEqual(self.build(full[7], "--kev", outputs["kev"], "--epss", outputs["epss"], sequence=7).returncode, 0)
        newer_epss = self.root / "epss-new.json"
        self.ok("collect-epss", "--input", self.write("epss2.csv", epss_bytes(["CVE-2026-99001,0.9,0.99"],
                                                                         header="#model_version:v2026.12.02,score_date:2026-12-02T12:55:00Z")),
                "--retrieved-at", RETRIEVED, "--advisories", self.advisories, "--output", newer_epss)
        delta = {8: self.root / "delta-8.arkupd", 9: self.root / "delta-9.arkupd"}
        self.assertEqual(self.build(delta[8], "--kev", outputs["kev"], "--epss", newer_epss, "--update-type", "delta",
                                    "--base-package", full[7], sequence=8).returncode, 0)
        # the issuer also keeps the full package of sequence 8 (same inputs) and builds the next delta from it
        self.assertEqual(self.build(full[8], "--kev", outputs["kev"], "--epss", newer_epss, sequence=8).returncode, 0)
        result = self.build(delta[9], "--kev", outputs["kev"], "--epss", outputs["epss"], "--update-type", "delta", "--base-package", full[8],
                            sequence=9)
        self.assertEqual(result.returncode, 0, result.stderr)
        with tempfile.TemporaryDirectory() as store_dir:
            store = KnowledgeStore(store_dir, self.public.read_bytes())
            store.install_bundle(full[7].read_bytes())
            self.assertEqual(store.install_bundle(delta[8].read_bytes())["sequence"], 8)
            status = store.install_bundle(delta[9].read_bytes())
            self.assertEqual((status["sequence"], status["datasets"]["epss"]["modelVersion"]), (9, "v2026.12.01"))
            self.assertEqual(store.rollback()["sequence"], 8)
        # a delta cannot be the base: the issuer is told to keep the full package of that sequence
        refused = self.root / "delta-on-delta.arkupd"
        result = self.build(refused, "--kev", outputs["kev"], "--update-type", "delta", "--base-package", delta[8], sequence=10)
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("to‘liq paket", result.stderr)
        self.assertFalse(refused.exists())

    def test_delta_refusals(self):
        outputs, _ = self.collect_all()
        base = self.root / "base.arkupd"
        self.assertEqual(self.build(base, "--kev", outputs["kev"], sequence=7).returncode, 0)
        cases = {
            "no base": (9, ("--update-type", "delta")),
            "base on full": (9, ("--base-package", base)),
            "sequence not above base": (7, ("--update-type", "delta", "--base-package", base)),
            "missing base file": (9, ("--update-type", "delta", "--base-package", self.root / "none.arkupd")),
        }
        for label, (sequence, flags) in cases.items():
            with self.subTest(label):
                package = self.root / "delta-refused.arkupd"
                result = self.build(package, *flags, sequence=sequence)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertFalse(package.exists())
        # a base signed by another issuer is not trusted
        other = self.root / "other.pem"
        other.write_bytes(Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                        serialization.NoEncryption()))
        foreign = self.root / "foreign.arkupd"
        result = self.run_command("build-update", "--private-key", other, "--advisories", self.advisories, "--data-schema-version", "1.6",
                                  "--sequence", 5, "--sources", self.sources, "--output", foreign)
        self.assertEqual(result.returncode, 0, result.stderr)
        package = self.root / "delta-foreign.arkupd"
        result = self.build(package, "--update-type", "delta", "--base-package", foreign, sequence=9)
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertFalse(package.exists())

    def test_build_does_not_overwrite_an_existing_package(self):
        package = self.root / "exists.arkupd"
        package.write_bytes(b"keep")
        self.assertEqual(self.build(package).returncode, 2)
        self.assertEqual(package.read_bytes(), b"keep")


if __name__ == "__main__":
    unittest.main()
