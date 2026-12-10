"""WEB-08: CVE candidates for the product and version a web server announced, from the signed offline package."""
from __future__ import annotations

import hashlib
import io
import tempfile
import unittest
import zipfile
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.arkon import __version__, network
from backend.arkon.engine import AuditEngine, _candidates_cut, _product_rows, _web_banner_observations
from backend.arkon.knowledge_catalog import InventoryVersion
from backend.arkon.retest import evaluate
from backend.arkon.vuln_records import build_records
from backend.arkon.knowledge import KnowledgeStore
from backend.arkon.storage import canonical
from backend.tests.test_engine import authorized, until
from backend.tests.test_web_controls import GOOD_HEADERS, HTML, checks, inspect_http, inspect_https, one
from backend.tests.web_fixtures import response, web_server

RANGE = {"id": "CVE-2026-1001", "product": "nginx", "evidenceKind": "web-banner", "severity": "high", "cvss": 7.5,
         "affectedRanges": [{"minInclusive": "1.0.0", "maxExclusive": "1.20.0"}]}
EXACT = {"id": "CVE-2026-1002", "product": "Apache", "evidenceKind": "web-banner", "severity": "critical", "cvss": 9.8,
         "versions": ["2.4.49"]}
UNRELATED = {"id": "CVE-2026-1003", "product": "nginx", "evidenceKind": "linux-package", "severity": "high", "cvss": 7.5,
             "affectedRanges": [{"minInclusive": "1.0.0", "maxExclusive": "9.0.0"}]}


def bundle(signer, records, schema="1.1", sequence=1):
    advisory = canonical(records)
    manifest = canonical({"schemaVersion": "1.0", "dataSchemaVersion": schema, "minAppVersion": __version__, "maxAppVersion": __version__,
                          "sequence": sequence, "createdAt": "2026-01-01T00:00:00Z",
                          "files": {"advisories.json": hashlib.sha256(advisory).hexdigest()}})
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", manifest)
        archive.writestr("manifest.sig", signer.sign(manifest))
        archive.writestr("advisories.json", advisory)
    return stream.getvalue()


class KnowledgeBase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.signer = Ed25519PrivateKey.generate()  # test-only key
        public = self.signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.store = KnowledgeStore(self.directory.name, public)
        self.engines = []
        self.addCleanup(lambda: [engine.shutdown() for engine in self.engines])

    def install(self, records, schema="1.1"):
        status = self.store.install_bundle(bundle(self.signer, records, schema))
        return status, self.store.pin()[1]

    def audit(self, reply, matcher=None, **options):
        with web_server(reply) as (port, _received):
            with patch.object(network, "HTTP_PORTS", {port}):
                engine = AuditEngine()
                self.engines.append(engine)
                engine.start(authorized(ports=[port], timeoutMs=1000, **options),
                             knowledge_matcher=matcher.match_inventory if matcher else None)
                return until(engine, timeout=10), port


class PackageSchemaTests(KnowledgeBase):
    def test_web_banner_is_an_accepted_evidence_kind_and_unknown_kinds_are_not(self):
        status, matcher = self.install([RANGE, EXACT])
        self.assertEqual(status["advisoryCount"], 2)
        found = matcher("NGINX", "1.18.0", "web-banner")
        self.assertEqual([item["id"] for item in found], ["CVE-2026-1001"])
        self.assertEqual(found[0]["matchBasis"], "numeric_version_range")
        self.assertTrue(found[0]["manualValidationRequired"])
        self.assertEqual(matcher("apache", "2.4.49", "web-banner")[0]["matchBasis"], "exact_product_version")
        for version in ("1.20.0", "0.9.9", "1.18.0-1ubuntu1", "1.18"):
            self.assertEqual(matcher("nginx", version, "web-banner"), [], version)
        self.assertEqual(matcher("nginx", "1.18.0", "operating-system"), [])
        with self.assertRaises(ValueError):
            self.store.install_bundle(bundle(self.signer, [{**RANGE, "evidenceKind": "http-banner"}], sequence=2))

    def test_a_banner_record_never_matches_package_inventory_and_vice_versa(self):
        _status, matcher = self.install([RANGE, UNRELATED])
        self.assertEqual([item["id"] for item in matcher("nginx", "1.18.0", "web-banner")], ["CVE-2026-1001"])
        self.assertEqual([item["id"] for item in matcher("nginx", "1.18.0", "linux-package")], ["CVE-2026-1003"])

    def test_cpe_binding_for_web_banners_in_the_published_schema(self):
        nvd = {"kind": "nvd", "id": "CVE-2099-9101", "configurations": [{"operator": "OR", "nodes": [
            {"operator": "OR", "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"}]}]}]}
        binding = {"kind": "binding", "evidenceKind": "web-banner", "product": "nginx", "cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}
        _status, matcher = self.install([nvd, binding], schema="1.2")
        from backend.arkon.knowledge_catalog import InventoryVersion
        observed = [InventoryVersion("nginx", "1.18.0", "web-banner", "WEB-02", "a" * 64),
                    InventoryVersion("nginx", "1.18.1", "web-banner", "WEB-02", "a" * 64),
                    InventoryVersion("nginx", "1.18.0", "linux-package", "LIN-PACKAGES", "b" * 64)]
        result = matcher.match_inventory(observed)
        self.assertEqual(result.candidates[0][0]["matchBasis"], "cpe_configuration")
        self.assertEqual(result.candidates[0][0]["contextEvidenceSha256"], ["a" * 64])
        self.assertNotIn(1, result.candidates)
        self.assertNotIn(2, result.candidates)
        with self.assertRaises(ValueError):
            self.store.install_bundle(bundle(self.signer, [{**binding, "evidenceKind": "web-page"}], "1.2", sequence=2))


class ObservationTests(unittest.TestCase):
    def check(self, outcome="observed", products=None, method="web_response_analysis", source="network", basis="response_header"):
        proof = network.evidence(method, "127.0.0.1:80", {"basis": basis, "products": products if products is not None else []}, source=source)
        return network.check("WEB-02", "Veb-server turi va versiyasi", outcome, proof)

    def test_only_numeric_versions_of_observed_banners_are_compared(self):
        item = self.check(products=[{"product": "nginx", "version": "1.18.0", "numeric": True},
                                    {"product": "OpenSSL", "version": "1.1.1f", "numeric": False},
                                    {"product": "lighttpd", "version": None, "numeric": False},
                                    {"product": "Apache", "version": "2.4.49", "numeric": True},
                                    {"product": "", "version": "1.0", "numeric": True},
                                    {"product": "x�y", "version": "1.0", "numeric": True}])
        observed = _web_banner_observations([item])
        self.assertEqual([(entry.product, entry.version, entry.kind, entry.check_id) for entry in observed],
                         [("nginx", "1.18.0", "web-banner", "WEB-02"), ("Apache", "2.4.49", "web-banner", "WEB-02")])
        self.assertEqual({entry.sha256 for entry in observed}, {item["evidence"]["sha256"]})

    def test_ambiguous_foreign_or_derived_evidence_is_ignored(self):
        products = [{"product": "nginx", "version": "1.18.0", "numeric": True}]
        for label, item in (("not observed", self.check("not_checked", products)), ("wrong method", self.check(method="http_head", products=products)),
                            ("imported", self.check(source="import", products=products)), ("wrong basis", self.check(basis="body", products=products)),
                            ("not a list", self.check(products="nginx"))):
            with self.subTest(label=label):
                self.assertEqual(_web_banner_observations([item]), [])
        other = deepcopy(self.check(products=products))
        other["id"] = "WEB-09"
        self.assertEqual(_web_banner_observations([other]), [])

    def test_the_same_product_and_version_on_two_ports_is_compared_once(self):
        products = [{"product": "nginx", "version": "1.18.0", "numeric": True}]
        self.assertEqual(len(_web_banner_observations([self.check(products=products), self.check(products=products)])), 1)


class EndToEndTests(KnowledgeBase):
    def serve(self, banner, matcher):
        headers = [HTML, *([("Server", banner)] if banner else [])]
        return self.audit(response("200 OK", headers), matcher)

    def test_range_match_is_a_candidate_with_provenance_not_a_finding(self):
        status, matcher = self.install([RANGE, EXACT])
        snapshot, port = self.serve("nginx/1.18.0", matcher)
        device = snapshot["devices"][0]
        item = one(device, "WEB-08")
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("1 ta CVE nomzodi", item["reason"])
        self.assertIn("zaiflik tasdig‘i emas", item["reason"])
        self.assertEqual(item["evidence"]["details"]["confirmedVulnerabilities"], 0)
        self.assertEqual(item["evidence"]["details"]["evidenceKind"], "web-banner")
        candidate, = device["advisories"]
        self.assertEqual((candidate["advisoryId"], candidate["evidenceKind"], candidate["matchStatus"]),
                         ("CVE-2026-1001", "web-banner", "candidate"))
        self.assertEqual([entry["id"] for entry in snapshot["advisories"]], [candidate["id"]])
        self.assertTrue(candidate["manualValidationRequired"])
        self.assertEqual((candidate["observedProduct"], candidate["observedVersion"]), ("nginx", "1.18.0"))
        self.assertEqual(candidate["matchedRange"], {"minInclusive": "1.0.0", "maxExclusive": "1.20.0"})
        self.assertEqual(candidate["knowledgeSha256"], status["sha256"])
        self.assertIn("soxtalashtirilgan", candidate["limitation"])
        banner = one(device, "WEB-02")
        self.assertEqual(candidate["evidence"]["details"]["inventoryEvidenceSha256"], banner["evidence"]["sha256"])
        self.assertEqual(candidate["evidence"]["details"]["inventoryCheckId"], "WEB-02")
        self.assertFalse([entry for entry in snapshot["findings"] if "CVE" in str(entry.get("checkId"))])
        self.assertEqual(candidate["evidence"]["source"], "offline_knowledge")

    def test_exact_version_record_matches_exactly(self):
        _status, matcher = self.install([RANGE, EXACT])
        snapshot, _port = self.serve("Apache/2.4.49 (Ubuntu)", matcher)
        candidate, = snapshot["devices"][0]["advisories"]
        self.assertEqual((candidate["advisoryId"], candidate["matchBasis"]), ("CVE-2026-1002", "exact_product_version"))

    def test_version_outside_every_range_is_observed_with_no_candidates_and_no_assurance(self):
        _status, matcher = self.install([RANGE, EXACT])
        snapshot, _port = self.serve("nginx/1.24.0", matcher)
        device = snapshot["devices"][0]
        item = one(device, "WEB-08")
        self.assertEqual(item["outcome"], "observed")
        self.assertEqual(device["advisories"], [])
        self.assertIn("zaiflik yo‘qligini tasdiqlamaydi", item["reason"])
        self.assertEqual(item["evidence"]["details"]["candidateCount"], 0)

    def test_product_the_flat_package_has_no_record_for_is_observed_without_assurance(self):
        _status, matcher = self.install([RANGE, EXACT])  # data schema 1.1 has no coverage declaration per product
        snapshot, _port = self.serve("lighttpd/1.4.55", matcher)
        device = snapshot["devices"][0]
        item = one(device, "WEB-08")
        self.assertEqual(item["outcome"], "observed")
        self.assertEqual(device["advisories"], [])
        self.assertIn("zaiflik yo‘qligini tasdiqlamaydi", item["reason"])

    def test_product_outside_the_published_catalogue_is_not_checked(self):
        _status, matcher = self.install([RANGE], schema="1.2")
        snapshot, _port = self.serve("lighttpd/1.4.55", matcher)
        item = one(snapshot["devices"][0], "WEB-08")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("qoida yo‘q", item["reason"])

    def test_banner_without_a_usable_version_is_not_compared(self):
        _status, matcher = self.install([RANGE, EXACT])
        for banner in ("nginx", "Apache/2.4.49-rc1", None):
            with self.subTest(banner=banner):
                snapshot, _port = self.serve(banner, matcher)
                device = snapshot["devices"][0]
                self.assertEqual(one(device, "WEB-08")["outcome"], "not_checked")
                self.assertEqual(device["advisories"], [])

    def test_ambiguous_duplicate_server_header_is_not_compared(self):
        _status, matcher = self.install([RANGE, EXACT])
        snapshot, _port = self.audit(response("200 OK", [HTML, ("Server", "nginx/1.18.0"), ("Server", "nginx/1.24.0")]), matcher)
        device = snapshot["devices"][0]
        self.assertEqual(one(device, "WEB-08")["outcome"], "not_checked")
        self.assertEqual(device["advisories"], [])

    def test_without_an_installed_package_the_control_says_so(self):
        snapshot, _port = self.serve("nginx/1.18.0", None)
        item = one(snapshot["devices"][0], "WEB-08")
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("oflayn bilim bazasi mavjud emas", item["reason"])
        self.assertEqual(snapshot["devices"][0]["advisories"], [])

    def test_a_matcher_failure_is_an_error_not_a_pass(self):
        matcher = SimpleNamespace(match_inventory=MagicMock(side_effect=RuntimeError("boom")))
        snapshot, _port = self.serve("nginx/1.18.0", matcher)
        item = one(snapshot["devices"][0], "WEB-08")
        self.assertEqual(item["outcome"], "error")
        self.assertNotIn("boom", item["reason"])

    def test_host_without_a_web_service_gets_no_web_cve_check(self):
        _status, matcher = self.install([RANGE])
        engine = AuditEngine()
        self.engines.append(engine)
        engine.start(authorized(ports=[65534]), knowledge_matcher=matcher.match_inventory)
        snapshot = until(engine)
        self.assertEqual(checks(snapshot["devices"][0], "WEB-08"), [])

    def test_stopped_audit_adds_no_web_cve_result(self):
        engine = AuditEngine()
        self.engines.append(engine)
        matcher = MagicMock()
        proof = network.evidence("web_response_analysis", "127.0.0.1:80", {"basis": "response_header",
                                 "products": [{"product": "nginx", "version": "1.18.0", "numeric": True}]})
        device = {"id": "d", "ip": "127.0.0.1", "advisories": [], "limitations": [],
                  "checks": [network.check("WEB-02", "Veb-server turi va versiyasi", "observed", proof)]}
        with patch.object(AuditEngine, "_gate", return_value=False):
            engine._match_web_banners(SimpleNamespace(knowledge_matcher=matcher), device)
        matcher.assert_not_called()
        self.assertEqual(checks(device, "WEB-08"), [])
        self.assertEqual(device["advisories"], [])

    def test_https_service_banner_is_compared_too(self):
        _status, matcher = self.install([RANGE])
        device, _received, _port = inspect_https(response("200 OK", [*GOOD_HEADERS[:-1], ("Server", "nginx/1.18.0")]))
        engine = AuditEngine()
        self.engines.append(engine)
        run = SimpleNamespace(knowledge_matcher=matcher.match_inventory)
        device.update(advisories=[], limitations=[])
        with patch.object(AuditEngine, "_gate", return_value=True):
            engine._match_web_banners(run, device)
        self.assertEqual(one(device, "WEB-08")["outcome"], "observed")
        self.assertEqual(len(device["advisories"]), 1)


class ProductRowTests(unittest.TestCase):
    """The per-product ``checked`` flag a retest relies on: true only when the base compared the product and left nothing open for it."""

    def test_a_product_is_checked_only_when_the_base_compared_it_and_nothing_was_left_open(self):
        products = [InventoryVersion("alpha", "1.0", "linux-package", "LIN-PACKAGES", "a" * 64, source_package="alpha-src", source_version="1.0-1"),
                    InventoryVersion("beta", "2.0", "linux-package", "LIN-PACKAGES", "a" * 64, source_package="beta-src", source_version="2.0-1"),
                    InventoryVersion("Gamma", "3.0", "linux-package", "LIN-PACKAGES", "a" * 64, source_package="gamma-src", source_version="3.0-1"),
                    InventoryVersion("delta", "4.0", "linux-package", "LIN-PACKAGES", "a" * 64, source_package="delta-src", source_version="4.0-1")]
        matched = SimpleNamespace(checked={0, 1, 2},
                                  unsupported=[{"id": "DSA-1", "sourcePackage": "beta-src", "installedSourceVersion": "2.0-1", "inventoryEvidenceSha256": "a" * 64}],
                                  ambiguous=[{"reason": "ambiguous_binding", "observedProduct": "gamma", "observedVersion": "3.0", "evidenceKind": "linux-package"}])
        rows = _product_rows(products, matched, 200)
        self.assertEqual([(row["product"], row["checked"]) for row in rows], [("alpha", True), ("beta", False), ("Gamma", False), ("delta", False)])
        self.assertEqual(rows[0], {"product": "alpha", "version": "1.0", "kind": "linux-package", "checked": True})

    def test_an_unsupported_row_of_another_package_does_not_uncheck_a_product(self):
        item = InventoryVersion("alpha", "1.0", "linux-package", "LIN-PACKAGES", "a" * 64, source_package="alpha-src", source_version="1.0-1")
        matched = SimpleNamespace(checked={0}, unsupported=[{"sourcePackage": "other-src", "installedSourceVersion": "1.0-1", "inventoryEvidenceSha256": "a" * 64}], ambiguous=[])
        self.assertTrue(_product_rows([item], matched, 200)[0]["checked"])

    def test_the_list_is_cut_at_the_limit_and_a_matcher_without_open_rows_is_accepted(self):
        items = [InventoryVersion(f"p{index}", "1.0", "web-banner", "WEB-02", None) for index in range(5)]
        rows = _product_rows(items, SimpleNamespace(checked={0, 4}), 3)
        self.assertEqual([(row["product"], row["checked"]) for row in rows], [("p0", True), ("p1", False), ("p2", False)])

    def test_candidate_cut_is_read_from_the_device_limitations(self):
        self.assertFalse(_candidates_cut({"limitations": ["Boshqa cheklov."]}))
        self.assertFalse(_candidates_cut({}))
        self.assertTrue(_candidates_cut({"limitations": ["Advisory nomzodlari 500 yozuv chegarasiga yetdi; qolgan mosliklar ko‘rsatilmagan."]}))


class RetestEvidenceTests(KnowledgeBase):
    """The evidence the engine really writes is what ``retest.evaluate`` can close on: end to end, with the real matcher."""

    def serve(self, banner, matcher):
        return self.audit(response("200 OK", [HTML, *([("Server", banner)] if banner else [])]), matcher)

    def test_banner_rows_carry_the_checked_flag_and_the_cut_flags(self):
        _status, matcher = self.install([RANGE, EXACT])
        snapshot, _port = self.serve("nginx/1.18.0", matcher)
        details = one(snapshot["devices"][0], "WEB-08")["evidence"]["details"]
        self.assertEqual(details["products"], [{"product": "nginx", "version": "1.18.0", "kind": "web-banner", "checked": True}])
        self.assertEqual((details["productsTruncated"], details["candidatesTruncated"]), (False, False))

    def test_a_new_banner_version_the_base_compared_closes_the_candidate_and_anything_else_does_not(self):
        _status, matcher = self.install([RANGE, EXACT])
        before, _port = self.serve("nginx/1.18.0", matcher)
        record = next(item for item in build_records(before) if item["candidateIds"])
        outcomes = {}
        for banner in ("nginx/1.24.0", "nginx/1.18.0", "nginx/1.24.0b", None):
            fresh, _port = self.serve(banner, matcher)
            outcomes[banner] = evaluate(record, before, fresh)["outcome"]
        self.assertEqual(outcomes, {"nginx/1.24.0": "closed", "nginx/1.18.0": "present", "nginx/1.24.0b": "insufficient", None: "insufficient"})


if __name__ == "__main__":
    unittest.main()
