"""VUL-01 search of the installed base and VUL-02 product normalisation, version-range edge cases and ambiguity reasons.

Records are synthetic (CVE-2026-99xxx) and every key is generated for the test.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import threading
import unittest
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from arkon.analysis import DEFAULT_POLICY, risk_for
from arkon.api import create_app
from arkon.candidate_risk import candidate_risk, summarize
from arkon.cpe import compile_configurations, index_observations
from arkon.engine import AuditEngine
from arkon.knowledge import KnowledgeStore
from arkon.knowledge_catalog import MAX_AMBIGUOUS_PER_OBSERVATION, InventoryVersion, normalise_product
from arkon.knowledge_search import MAX_QUERY, clean_query
from backend.tests.package_fixtures import build_package, cvss_document, epss_document, kev_document, public_bytes

CPE = "cpe:2.3:a:fixture:agent:*:*:*:*:*:*:*:*"
BINDING = {"kind": "binding", "evidenceKind": "linux-package", "product": "fixture-agent", "cpe": CPE}


def nvd(cve="CVE-2026-99010", start="1.2.0", end="1.3.0", criteria=CPE, extra_nodes=(), operator="OR", **bounds):
    match = {"vulnerable": True, "criteria": criteria}
    if start:
        match["versionStartIncluding"] = start
    if end:
        match["versionEndExcluding"] = end
    match.update(bounds)
    nodes = [{"operator": "OR", "cpeMatch": [match]}, *extra_nodes]
    return {"kind": "nvd", "id": cve, "configurations": [{"operator": operator, "nodes": nodes}]}


def observed(version="1.2.5", product="fixture-agent", kind="linux-package"):
    return InventoryVersion(product, version, kind, "LIN-PACKAGES", "a" * 64)


class Base(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.signer = Ed25519PrivateKey.generate()  # test-only key
        self.store = KnowledgeStore(self.directory.name, public_bytes(self.signer))
        self.sequence = 0

    def install(self, records, **kwargs):
        self.sequence += 1
        return self.store.install_bundle(build_package(self.signer, sequence=self.sequence, advisories=records, **kwargs))

    def matcher(self):
        return self.store.pin()[1]

    def match(self, *items):
        return self.matcher().match_inventory(list(items))


class ProductNormalisationTests(Base):
    def test_the_key_folds_case_width_and_white_space_only(self):
        self.assertEqual(normalise_product("  Fixture   AGENT\t"), "fixture agent")
        self.assertEqual(normalise_product("ＦＩＸＴＵＲＥ"), "fixture")  # full-width letters (NFKC)
        for different in ("fixture-agent x64", "fixture_agent", "fixture.agent", "fixtureagent", "fixture agent 2"):
            self.assertNotEqual(normalise_product(different), normalise_product("fixture-agent"), different)

    def test_a_binding_matches_its_exact_name_in_any_case_and_spacing_and_nothing_fuzzier(self):
        spaced = {**BINDING, "product": "Fixture  Agent"}
        self.install([spaced, nvd()])
        for name in ("Fixture Agent", "fixture   agent", " FIXTURE AGENT "):
            with self.subTest(name=name):
                found = self.match(observed(product=name)).candidates
                self.assertEqual(found[0][0]["matchBasis"], "cpe_configuration", name)
        for name in ("fixture-agent", "Fixture Agent Pro", "fixture agent x64", "agent"):
            with self.subTest(name=name):
                self.assertEqual(self.match(observed(product=name)).candidates, {}, name)

    def test_a_binding_for_another_evidence_kind_does_not_apply(self):
        self.install([BINDING, nvd()])
        self.assertEqual(self.match(observed(kind="windows-software")).candidates, {})
        self.assertIn(0, self.match(observed()).candidates)

    def test_two_bindings_to_different_products_are_ambiguous_and_never_claimed(self):
        other = {**BINDING, "cpe": "cpe:2.3:a:other:agent:*:*:*:*:*:*:*:*"}
        self.install([BINDING, other, nvd(), nvd("CVE-2026-99011", criteria="cpe:2.3:a:other:agent:*:*:*:*:*:*:*:*")])
        result = self.match(observed())
        self.assertEqual((result.candidates, result.checked), ({}, set()))
        row, = result.ambiguous
        self.assertEqual((row["reason"], row["observedProduct"], row["evidenceKind"]), ("ambiguous_binding", "fixture-agent", "linux-package"))
        self.assertEqual(row["alternatives"], sorted(["cpe:2.3:a:fixture:agent:1.2.5:*:*:*:*:*:*:*", "cpe:2.3:a:other:agent:1.2.5:*:*:*:*:*:*:*"]))
        self.assertEqual(row["knowledgeSha256"], self.store.status()["sha256"])

    def test_bindings_for_one_product_with_a_version_prefix_choose_without_ambiguity(self):
        first = {**BINDING, "versionPrefix": "1.2.5"}
        second = {**BINDING, "cpe": "cpe:2.3:a:other:agent:*:*:*:*:*:*:*:*", "versionPrefix": "2.0.0"}
        self.install([first, second, nvd()])
        result = self.match(observed("1.2.5"))
        self.assertEqual(result.candidates[0][0]["matchBasis"], "cpe_configuration")
        self.assertEqual(result.ambiguous, [])


class VersionRangeEdgeTests(Base):
    def undecided(self, record, version, **kwargs):
        self.install([BINDING, record], **kwargs)
        return self.match(observed(version))

    def test_a_decided_version_is_a_plain_match_or_nothing(self):
        result = self.undecided(nvd(), "1.2.5")
        self.assertEqual([(row["matchBasis"], "ambiguity" in row) for row in result.candidates[0]], [("cpe_configuration", False)])
        for version in ("1.3.0", "1.1.9", "1.4.0", "0.0.1"):
            with self.subTest(version=version):
                outside = self.match(observed(version))
                self.assertEqual((outside.candidates, outside.ambiguous), ({}, []))

    def test_bounds_are_inclusive_or_exclusive_as_written(self):
        record = nvd(start="1.2.0", end=None, versionEndIncluding="1.3.0")
        self.install([BINDING, record])
        for version, expected in (("1.2.0", True), ("1.3.0", True), ("1.3.1", False), ("1.1.9", False)):
            with self.subTest(version=version):
                self.assertEqual(0 in self.match(observed(version)).candidates, expected)

    def test_each_obstacle_gives_a_candidate_with_a_stable_reason(self):
        cases = {
            "range_bound_not_numeric": (nvd(end="1.3.0a"), "1.2.5"),
            "range_bounds_differ_in_length": (nvd(start="1.2", end="1.3.0"), "1.2.5"),
            "version_not_numeric": (nvd(), "1.2.5-rc1"),
            "component_count_differs": (nvd(), "1.2.5.1"),
        }
        for reason, (record, version) in cases.items():
            with self.subTest(reason=reason):
                self.install([BINDING, record])
                result = self.match(observed(version))
                candidate, = result.candidates[0]
                self.assertEqual(candidate["matchBasis"], "cpe_range_undecided")
                self.assertEqual(candidate["ambiguity"]["reason"], reason)
                self.assertTrue(candidate["ambiguity"]["text"].strip())
                self.assertEqual((candidate["matchStatus"], candidate["manualValidationRequired"]), ("candidate", True))
                self.assertEqual(candidate["providers"], ["NVD"])

    def test_an_unsettled_platform_condition_is_not_hidden_behind_a_version_reason(self):
        platform = {"operator": "OR", "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:fixture:os:11:*:*:*:*:*:*:*"}]}
        record = nvd(end="1.3.0a", extra_nodes=[platform], operator="AND")
        self.install([BINDING, record])
        self.assertEqual(self.match(observed("1.2.5")).candidates, {}, "the platform was not observed, so nothing is claimed")

    def test_negation_never_turns_an_unknown_into_a_candidate(self):
        record = nvd(end="1.3.0a")
        record["configurations"][0]["negate"] = True
        self.install([BINDING, record])
        self.assertEqual(self.match(observed("1.2.5")).candidates, {})

    def test_a_patterned_or_exact_criterion_is_never_reported_as_undecided(self):
        self.install([BINDING, nvd(criteria="cpe:2.3:a:fixture:agent:1.2.5:*:*:*:*:*:*:*", start=None, end=None)])
        self.assertEqual(self.match(observed("1.2.6")).candidates, {})
        self.assertEqual(self.match(observed("1.2.5")).candidates[0][0]["matchBasis"], "cpe_configuration")

    def test_a_decided_match_wins_over_an_undecided_one_for_the_same_cve(self):
        both = {"kind": "nvd", "id": "CVE-2026-99010", "configurations": [
            {"operator": "OR", "nodes": [{"operator": "OR", "cpeMatch": [
                {"vulnerable": True, "criteria": CPE, "versionStartIncluding": "1.2.0", "versionEndExcluding": "1.3.0"},
                {"vulnerable": True, "criteria": CPE, "versionStartIncluding": "1.0.0", "versionEndExcluding": "1.9.0a"}]}]}]}
        self.install([BINDING, both])
        candidates = self.match(observed("1.2.5")).candidates[0]
        self.assertEqual([(row["id"], row["matchBasis"]) for row in candidates], [("CVE-2026-99010", "cpe_configuration")])

    def test_undecided_candidates_are_capped_per_observation_and_the_rest_is_counted(self):
        total = MAX_AMBIGUOUS_PER_OBSERVATION + 5
        records = [BINDING, *(nvd(f"CVE-2026-{99100 + number}", end="1.3.0a") for number in range(total))]
        self.install(records)
        result = self.match(observed("1.2.5"))
        self.assertEqual(len(result.candidates[0]), MAX_AMBIGUOUS_PER_OBSERVATION)
        self.assertEqual([row["id"] for row in result.candidates[0]], sorted(row["id"] for row in result.candidates[0]))
        omitted, = [row for row in result.ambiguous if row["reason"] == "undecided_omitted"]
        self.assertEqual(omitted["omitted"], 5)

    def test_match_index_semantics_are_unchanged_by_the_detail_view(self):
        configurations = compile_configurations(nvd(end="1.3.0a")["configurations"])
        inventory = index_observations([(0, "cpe:2.3:a:fixture:agent:1.2.5:*:*:*:*:*:*:*")])
        self.assertEqual(configurations.match_index(inventory), set())
        self.assertEqual(configurations.match_detail(inventory), (set(), {0: "range_bound_not_numeric"}))


class AmbiguityEvidenceTests(unittest.TestCase):
    """The reason travels from the matcher into the candidate, its priority explanation and the audit evidence."""

    AMBIGUITY = {"reason": "version_not_numeric", "text": "O‘rnatilgan versiya sof raqamli emas."}

    def test_candidate_risk_adds_a_match_factor_without_changing_the_priority_inputs(self):
        plain = {"id": "c1", "advisoryId": "CVE-2026-99010", "deviceId": "h", "severity": "high"}
        unsure = {**plain, "ambiguity": self.AMBIGUITY}
        first = candidate_risk(plain, {"id": "h"}, DEFAULT_POLICY, risk_for)
        second = candidate_risk(unsure, {"id": "h"}, DEFAULT_POLICY, risk_for)
        self.assertNotIn("match", {factor["id"] for factor in first["factors"]})
        factor, = [item for item in second["factors"] if item["id"] == "match"]
        self.assertEqual((factor["state"], factor["reason"]), ("ambiguous", "version_not_numeric"))
        self.assertEqual((first["priority"], first["level"]), (second["priority"], second["level"]))
        self.assertTrue(any("noaniq" in reason for reason in second["reasons"]))
        self.assertFalse(second["confirmed"])
        counted = summarize([{"candidateRisk": first}, {"candidateRisk": second}])
        self.assertEqual((counted["total"], counted["versionUndecided"], counted["confirmed"]), (2, 1, 0))

    def test_the_engine_keeps_the_reason_on_the_candidate_and_never_confirms_it(self):
        engine = AuditEngine()
        self.addCleanup(engine.shutdown)
        run = SimpleNamespace(stop_event=threading.Event(), resume_event=threading.Event(), expiry=datetime.now(timezone.utc) + timedelta(hours=1))
        run.resume_event.set()
        device = {"id": "dev-1", "ip": "127.0.0.1", "advisories": [], "limitations": [], "checks": []}
        seen = InventoryVersion("fixture-agent", "1.2.5-rc1", "linux-package", "LIN-PACKAGES", "a" * 64)
        matches = SimpleNamespace(candidates={0: [{"id": "CVE-2026-99010", "provider": "NVD", "matchBasis": "cpe_range_undecided",
                                                     "ambiguity": self.AMBIGUITY, "knowledgeSequence": 1, "knowledgeSha256": "b" * 64}]})
        self.assertTrue(engine._add_candidates(run, device, [seen], matches, set()))
        candidate, = device["advisories"]
        self.assertEqual(candidate["ambiguity"]["reason"], "version_not_numeric")
        self.assertEqual((candidate["matchStatus"], candidate["confidence"], candidate["manualValidationRequired"]), ("candidate", "tentative", True))
        self.assertEqual(candidate["evidence"]["details"]["matchBasis"], "cpe_range_undecided")


SEARCH_RECORDS = [
    BINDING,
    {**BINDING, "evidenceKind": "operating-system", "product": "Fixture OS", "cpe": "cpe:2.3:o:fixture:os:*:*:*:*:*:*:*:*"},
    nvd("CVE-2026-99010"),
    nvd("CVE-2026-99012", criteria="cpe:2.3:a:fixture:other:*:*:*:*:*:*:*:*"),
    {"kind": "debian", "id": "CVE-2026-99010", "package": "fixture-agent-src", "release": "bookworm", "fixedVersion": "1.2.9-1+deb12u1",
     "advisory": "DSA-5999-1"},
    {"kind": "ubuntu", "id": "CVE-2026-99013", "package": "fixture-agent-src", "release": "jammy", "fixedVersion": "1.2.9-1ubuntu0.22.04.1",
     "advisory": "USN-9999-1"},
    {"kind": "msrc", "id": "CVE-2026-99014", "documentId": "2026-Dec", "products": [{"name": "Fixture Windows, x64 Edition", "productId": "1"}]},
    {"id": "CVE-2026-99015", "product": "Legacy Tool", "evidenceKind": "linux-package", "versions": ["1.0.0"], "severity": "high"},
]


class SearchTests(Base):
    def setUp(self):
        super().setUp()
        self.install(SEARCH_RECORDS, files={"kev.json": kev_document(), "epss.json": epss_document(), "cvss.json": cvss_document()})

    def search(self, query, **kwargs):
        return self.store.search(query, **kwargs)

    def test_a_cve_id_is_found_with_every_source_fix_and_score_dataset(self):
        result = self.search("cve-2026-99010")
        self.assertEqual((result["kind"], result["total"], result["truncated"]), ("cve", 1, False))
        row, = result["matches"]
        self.assertEqual(row["id"], "CVE-2026-99010")
        self.assertEqual(row["sources"], ["Debian", "NVD"])
        self.assertIn("fixture:agent", row["products"])
        self.assertEqual(row["fixes"], [{"provider": "Debian", "release": "bookworm", "package": "fixture-agent-src",
                                         "fixedVersion": "1.2.9-1+deb12u1", "vendorAdvisory": "DSA-5999-1"}])
        self.assertEqual(set(row["scores"]), {"cvss", "kev", "epss"})
        self.assertEqual(row["scores"]["cvss"]["state"], "absent", "a CVE the CVSS dataset does not list is absent, never zero")
        self.assertEqual(result["base"]["sequence"], 1)
        self.assertEqual(result["base"]["dataSchemaVersion"], "1.6")
        self.assertIn("createdAt", result["base"])
        self.assertIn("zaiflik yo‘qligini bildirmaydi", result["note"])

    def test_scores_of_a_listed_cve_are_shown_with_their_state(self):
        result = self.search("CVE-2026-99001")
        self.assertEqual((result["total"], result["matches"]), (0, []), "the score datasets alone do not make a CVE part of the base")

    def test_a_product_name_matches_substrings_in_every_record_family_and_lists_the_binding(self):
        result = self.search("Fixture-Agent")
        self.assertEqual([row["id"] for row in result["matches"]], ["CVE-2026-99010", "CVE-2026-99013"])
        self.assertEqual(result["kind"], "product")
        binding, = result["bindings"]
        self.assertEqual((binding["product"], binding["cpe"]), ("fixture-agent", CPE))
        legacy = self.search("legacy tool")
        self.assertEqual([row["id"] for row in legacy["matches"]], ["CVE-2026-99015"])
        windows = self.search("fixture windows")
        self.assertEqual([(row["id"], row["sources"]) for row in windows["matches"]], [("CVE-2026-99014", ["MSRC"])])
        self.assertEqual(self.search("no such product")["matches"], [])

    def test_a_cpe_name_finds_the_cves_of_that_product_only(self):
        result = self.search("cpe:2.3:a:fixture:agent:1.2.5:*:*:*:*:*:*:*")
        self.assertEqual((result["kind"], [row["id"] for row in result["matches"]]), ("cpe", ["CVE-2026-99010"]))
        self.assertEqual([binding["product"] for binding in result["bindings"]], ["fixture-agent"])
        other = self.search("cpe:2.3:a:fixture:other:*:*:*:*:*:*:*:*")
        self.assertEqual([row["id"] for row in other["matches"]], ["CVE-2026-99012"])

    def test_invalid_queries_are_refused_not_guessed(self):
        for label, query in {"empty": "", "one char": "a", "spaces only": "   ", "too long": "x" * (MAX_QUERY + 1), "control": "ab\x00cd",
                             "wildcard cpe": "cpe:2.3:a:*:agent:*:*:*:*:*:*:*:*", "broken cpe": "cpe:2.3:a:fixture", "not text": 5}.items():
            with self.subTest(label), self.assertRaises(ValueError):
                self.search(query)
        self.assertEqual(clean_query("  a   b  "), "a b")

    def test_the_limit_truncates_and_reports_the_true_total(self):
        records = [BINDING, *(nvd(f"CVE-2026-{99200 + number}") for number in range(7))]
        self.install(records)
        result = self.search("fixture:agent", limit=3)
        self.assertEqual((result["total"], result["returned"], result["truncated"]), (7, 3, True))
        self.assertEqual([row["id"] for row in result["matches"]], ["CVE-2026-99200", "CVE-2026-99201", "CVE-2026-99202"])
        self.assertEqual(self.search("fixture:agent", limit=0)["returned"], 1)
        self.assertLessEqual(self.search("fixture:agent", limit=10**6)["returned"], 7)

    def test_without_an_installed_base_the_answer_says_so(self):
        empty = KnowledgeStore(tempfile.mkdtemp(dir=self.directory.name), public_bytes(self.signer))
        result = empty.search("CVE-2026-99010")
        self.assertEqual((result["total"], result["matches"], result["base"]["installed"]), (0, [], False))
        self.assertIn("o‘rnatilmagan", result["note"])
        unconfigured = KnowledgeStore(tempfile.mkdtemp(dir=self.directory.name), None)
        self.assertEqual(unconfigured.search("CVE-2026-99010")["base"]["configured"], False)

    def test_an_unsearchable_query_is_refused_the_same_way_with_or_without_a_base(self):
        empty = KnowledgeStore(tempfile.mkdtemp(dir=self.directory.name), public_bytes(self.signer))
        for query in ("a", "", " ", "x" * 500, "cpe:2.3:a:vendor", "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*", "bad\x00query", None, 5):
            with self.subTest(query=query):
                with self.assertRaises(ValueError):
                    empty.search(query)
                with self.assertRaises(ValueError):
                    self.store.search(query)
        self.assertEqual(empty.search("  cve-2026-99010 ")["query"], "cve-2026-99010", "the answer echoes the cleaned query only")


class SearchApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / "root"
        (root / "trust").mkdir(parents=True)
        (root / "index.html").write_text("<!doctype html><html lang=\"uz\"><head></head><body></body></html>", encoding="utf-8")
        self.signer = Ed25519PrivateKey.generate()  # test-only key
        (root / "trust" / "knowledge-public.pem").write_bytes(self.signer.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.client = TestClient(create_app(Path(self.tmp.name) / "data", root, allow_test_host=True))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)

    def login(self):
        csrf = self.client.get("/api/bootstrap").json()["csrf"]
        response = self.client.post("/api/setup", json={"username": "admin", "password": "Test-password-42!"}, headers={"X-CSRF-Token": csrf})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["csrf"]

    def test_search_needs_a_session_validates_the_query_and_is_read_only(self):
        self.assertEqual(self.client.get("/api/knowledge/search", params={"q": "CVE-2026-99010"}).status_code, 401)
        csrf = self.login()
        blob = build_package(self.signer, advisories=SEARCH_RECORDS)
        installed = self.client.post("/api/knowledge", json={"filename": "u.arkupd", "contentBase64": base64.b64encode(blob).decode()},
                                     headers={"X-CSRF-Token": csrf})
        self.assertEqual(installed.status_code, 200, installed.text)
        before = self.client.get("/api/knowledge").json()
        found = self.client.get("/api/knowledge/search", params={"q": "CVE-2026-99010"})
        self.assertEqual(found.status_code, 200, found.text)
        self.assertEqual(found.json()["matches"][0]["id"], "CVE-2026-99010")
        for query in ("", "x", "cpe:2.3:a:*:*:*:*:*:*:*:*:*:*"):
            bad = self.client.get("/api/knowledge/search", params={"q": query})
            self.assertEqual(bad.status_code, 400, query)
            self.assertEqual(bad.json()["code"], "invalid_input")
        self.assertEqual(self.client.get("/api/knowledge/search").status_code, 400)
        self.assertEqual(self.client.get("/api/knowledge").json()["sha256"], before["sha256"])
        self.assertEqual(self.client.post("/api/knowledge/search", json={}, headers={"X-CSRF-Token": csrf}).status_code, 405)


if __name__ == "__main__":
    unittest.main()
