"""AD-001 ... AD-024: every control judged from stored directory evidence, with positive, negative and unknown / denied / truncated cases."""
from __future__ import annotations

import copy
import json
import time
import unittest
from datetime import date

import ldap3

from backend.arkon import ad_controls as ac
from backend.arkon import ad_directory as ad
from backend.arkon.network import check, evidence
from backend.tests import ad_fixtures as fx

TODAY = date(2026, 12, 9)
BANNED = ("shape", "shakli kutilganidan farq")


class Knowledge:
    """A signed-lifecycle stand-in: the 2012 R2 line is out of support, the 2022 line is supported."""
    ROWS = {"6.3.9600": {"product": "Windows Server 2012 R2", "endOfSupport": "2023-10-10"}, "10.0.20348": {"product": "Windows Server 2022", "endOfSupport": "2031-10-14"}}

    def windows_lifecycle_for(self, build, caption):
        row = self.ROWS.get(build)
        return {**row, "source": "fixture", "knowledgeSequence": 7, "knowledgeSha256": "a" * 64} if row else None


def collect(directory=None, **flags):
    connection = fx.Connection(directory or fx.forest(**flags), None)
    checks, _queries = ad.collect_directory(connection, ldap3, "127.0.0.1", fx.BASE, lambda: True, time.monotonic() + 30, now=fx.NOW)
    connect = check("AD-CONNECT", "LDAPS ulanishi", "observed", evidence("ldaps_connect", "127.0.0.1", {"tls": True}))
    return [connect] + checks


def get(checks, identifier):
    return next(item for item in checks if item["id"] == identifier)


def alter(checks, identifier, outcome=None, complete=None, **details):
    """A copy of the checks with one stored section changed (the stored hash is left alone, as a damaged snapshot would be)."""
    checks = copy.deepcopy(checks)
    item = get(checks, identifier)
    if outcome:
        item["outcome"] = item["status"] = outcome
    if complete is not None:
        item["evidence"]["details"]["complete"] = complete
    item["evidence"]["details"].update(details)
    return checks


def drop(checks, *identifiers):
    return [item for item in checks if item["id"] not in identifiers]


def run(checks, knowledge=None):
    results, findings = ac.ad_checks("127.0.0.1", checks, knowledge, TODAY)
    return {item["id"]: item for item in results}, findings


# Controls that read the controller's own Windows checks, or the legacy domain-head check, which this directory-only fixture does not contain.
NEEDS_WINDOWS = {"AD-033", "AD-034", "AD-036", "AD-037", "AD-038", "AD-041", "AD-044"}
NEEDS_HEAD = {"AD-025", "AD-027", "AD-028", "AD-029", "AD-030"}


def codes(findings):
    return sorted(item["checkId"] for item in findings)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checks = collect()
        cls.results, cls.findings = run(cls.checks, Knowledge())

    def outcome(self, results, identifier):
        return results[identifier]["outcome"]

    def details(self, results, identifier):
        return results[identifier]["evidence"]["details"]


class WholeDirectoryTests(Base):
    def test_every_control_gets_exactly_one_derived_result_linked_to_its_sources(self):
        self.assertEqual(sorted(self.results), sorted(ac.CONTROL_IDS))
        self.assertEqual(len(ac.CONTROL_IDS), 44)
        by_hash = {item["evidence"]["sha256"]: item["id"] for item in self.checks if item.get("evidence")}
        for identifier, item in self.results.items():
            self.assertEqual(item["port"], 0, identifier)
            self.assertEqual(item["title"], ac.TITLES[identifier])
            if identifier in ("AD-009", "AD-010"):
                continue
            if identifier in NEEDS_WINDOWS or identifier in NEEDS_HEAD:
                # This lab forest has no WinRM answers and no domain-head check: the control is "not read", with no evidence of its own to name.
                self.assertEqual((item["outcome"], item.get("evidence")), ("not_checked", None), identifier)
                continue
            proof = item["evidence"]
            self.assertEqual((proof["method"], proof["details"]["control"]), (ac.DERIVED_METHOD, identifier))
            self.assertTrue(proof["details"]["sources"], identifier)
            for source in proof["details"]["sources"]:
                self.assertEqual(by_hash.get(source["sha256"]), source["checkId"], identifier)

    def test_the_happy_path_never_falls_back_to_the_damaged_evidence_reason(self):
        for identifier, item in self.results.items():
            self.assertFalse(any(text in item["reason"] for text in BANNED), identifier)

    def test_no_control_opens_a_connection_or_changes_the_stored_evidence(self):
        before = json.dumps(self.checks, sort_keys=True)
        ac.ad_checks("127.0.0.1", self.checks, Knowledge(), TODAY)
        self.assertEqual(json.dumps(self.checks, sort_keys=True), before)

    def test_findings_carry_the_control_id_and_the_derived_evidence(self):
        for record in self.findings:
            self.assertIn(record["checkId"], ac.CONTROL_IDS)
            self.assertEqual(record["port"], 0)
            self.assertEqual(record["evidence"], self.results[record["checkId"]]["evidence"])
            # AD CS template patterns are candidates, not vulnerabilities: the result and the finding both say "tentative".
            self.assertEqual(self.results[record["checkId"]]["outcome"], "tentative" if record["checkId"] == "AD-039" else "finding")
            self.assertEqual(record["confidence"], "tentative" if record["checkId"] == "AD-039" else "confirmed")
        self.assertEqual(len(codes(self.findings)), len(set(codes(self.findings))))
        self.assertEqual(codes(self.findings), ["AD-005", "AD-006", "AD-019", "AD-020", "AD-026", "AD-032", "AD-039"])

    def test_nothing_secret_reaches_a_derived_result(self):
        stored = json.dumps([self.results, self.findings])
        for secret in list(fx.SECRET_VALUES.values()) + ["TRUST-SECRET"]:
            self.assertNotIn(secret, stored)

    def test_the_lab_forest_outcomes(self):
        expected = {"AD-001": "observed", "AD-002": "observed", "AD-003": "observed", "AD-004": "pass", "AD-005": "finding", "AD-006": "finding",
                    "AD-007": "pass", "AD-008": "pass", "AD-009": "not_checked", "AD-010": "not_checked", "AD-011": "observed", "AD-012": "observed",
                    "AD-013": "observed", "AD-014": "observed", "AD-015": "observed", "AD-016": "observed", "AD-017": "observed", "AD-018": "observed",
                    "AD-019": "finding", "AD-020": "finding", "AD-021": "observed", "AD-022": "tentative", "AD-023": "observed", "AD-024": "observed",
                    "AD-025": "not_checked", "AD-026": "finding", "AD-027": "not_checked", "AD-028": "not_checked", "AD-029": "not_checked", "AD-030": "not_checked",
                    "AD-031": "observed", "AD-032": "finding", "AD-033": "not_checked", "AD-034": "not_checked", "AD-035": "finding", "AD-036": "not_checked",
                    "AD-037": "not_checked", "AD-038": "not_checked", "AD-039": "tentative", "AD-040": "observed", "AD-041": "not_checked", "AD-042": "observed",
                    "AD-043": "not_checked", "AD-044": "not_checked"}
        self.assertEqual({key: item["outcome"] for key, item in self.results.items()}, expected)

    def test_summary_counts_come_only_from_what_was_read(self):
        summary = ac.ad_summary(self.checks)
        self.assertEqual((summary["domain"], summary["forestRoot"], summary["domainControllers"], summary["sites"], summary["trusts"]),
                         ("corp.example.test", "corp.example.test", 2, 2, 2))
        self.assertEqual((summary["users"], summary["enabledUsers"], summary["computers"], summary["groups"], summary["serviceAccounts"]), (13, 11, 7, 15, 1))
        self.assertEqual({item["label"]: item["members"] for item in summary["privilegedGroups"]}["Domain Admins"], 5)
        damaged = ac.ad_summary(alter(self.checks, "AD-DIR-USERS", outcome="not_checked", complete=False))
        self.assertEqual((damaged["users"], damaged["enabledUsers"], damaged["serviceAccounts"]), (None, None, None))
        self.assertEqual(damaged["computers"], 7)
        self.assertIsNone(ac.ad_summary(drop(self.checks, *ac.RAW_IDS)))
        self.assertIsNone(ac.ad_summary([]))


class EntryPointTests(Base):
    def test_a_device_without_the_ad_collector_is_ignored(self):
        self.assertEqual(ac.ad_checks("127.0.0.1", [], None, TODAY), ([], []))
        self.assertEqual(ac.ad_checks("127.0.0.1", drop(self.checks, "AD-CONNECT"), None, TODAY), ([], []))

    def test_a_refused_bind_gives_permission_denied_for_every_control(self):
        refused = [check("AD-CONNECT", "LDAPS ulanishi", "permission_denied", reason="Hisob rad etildi.")]
        results, findings = run(refused)
        self.assertEqual({item["outcome"] for item in results.values()}, {"permission_denied"})
        self.assertEqual((sorted(results), findings), (sorted(ac.CONTROL_IDS), []))

    def test_an_unreachable_or_unauthenticated_connection_gives_nothing(self):
        for outcome in ("error", "unreachable", "not_checked"):
            self.assertEqual(run([check("AD-CONNECT", "LDAPS ulanishi", outcome)]), ({}, []))

    def test_opting_out_of_the_directory_read_is_not_checked_not_pass(self):
        checks = [check("AD-CONNECT", "LDAPS ulanishi", "observed"), check("AD-ADVANCED", "Katalogni o‘qish", "not_checked", reason="Katalogni o‘qish o‘chirilgan.")]
        results, findings = run(checks)
        self.assertEqual({item["outcome"] for item in results.values()}, {"not_checked"})
        self.assertEqual(findings, [])
        self.assertIn("o‘chirilgan", results["AD-012"]["reason"])

    def test_derived_results_are_never_derived_twice(self):
        results, _findings = run(self.checks, Knowledge())
        self.assertEqual(ac.ad_checks("127.0.0.1", self.checks + list(results.values()), Knowledge(), TODAY), ([], []))

    def test_a_missing_directory_section_leaves_its_controls_without_a_verdict(self):
        checks = drop(self.checks, *ac.RAW_IDS)
        results, findings = run(checks)
        self.assertEqual(sorted(results), sorted(ac.CONTROL_IDS))
        self.assertFalse({item["outcome"] for item in results.values()} - {"not_checked"})
        self.assertEqual(findings, [])

    def test_a_duplicated_section_is_not_used(self):
        results, _ = run(self.checks + [copy.deepcopy(get(self.checks, "AD-DIR-DNS"))], Knowledge())
        self.assertEqual(results["AD-008"]["outcome"], "not_checked")

    def test_a_section_with_the_wrong_method_or_source_is_not_used(self):
        for change in ({"method": "something_else"}, {"source": "import"}):
            checks = copy.deepcopy(self.checks)
            get(checks, "AD-DIR-DNS")["evidence"].update(change)
            self.assertEqual(run(checks)[0]["AD-008"]["outcome"], "not_checked", change)

    def test_a_damaged_section_gives_a_neutral_result_and_the_other_controls_continue(self):
        checks = alter(self.checks, "AD-DIR-PRIVILEGED", groups="not a list")
        results, _ = run(checks, Knowledge())
        for identifier in ("AD-011", "AD-012", "AD-013", "AD-014", "AD-015", "AD-018", "AD-021", "AD-024"):
            self.assertIn(results[identifier]["outcome"], {"not_checked"}, identifier)
        self.assertEqual(results["AD-008"]["outcome"], "pass")
        self.assertEqual(results["AD-016"]["outcome"], "observed")


class InfrastructureTests(Base):
    def test_domain_infrastructure_is_described_from_the_sections(self):
        d = self.details(self.results, "AD-001")
        self.assertEqual((d["domain"], d["netbios"], d["domainSid"], d["forestRoot"], d["isForestRoot"]), ("corp.example.test", "CORP", fx.DOMAIN_SID, "corp.example.test", True))
        self.assertEqual((d["dcCount"], d["rodcCount"], d["gcCount"], d["answeredBy"]), (2, 0, 1, "dc01.corp.example.test"))
        self.assertIn("2 ta domen kontrolleri", self.results["AD-001"]["reason"])

    def test_denied_or_incomplete_root_is_not_a_description(self):
        denied = run(alter(self.checks, "AD-DIR-ROOT", outcome="permission_denied", complete=False))[0]["AD-001"]
        self.assertEqual(denied["outcome"], "permission_denied")
        unread = run(alter(self.checks, "AD-DIR-SITES", outcome="not_checked", complete=False))[0]["AD-001"]
        self.assertEqual(unread["outcome"], "observed")
        self.assertIsNone(unread["evidence"]["details"]["sites"])
        self.assertIn("Saytlar to‘liq o‘qilmadi", unread["reason"])

    def test_functional_levels_are_named_and_not_judged_without_a_policy(self):
        d = self.details(self.results, "AD-002")
        self.assertEqual(d["levels"], {"domain": 7, "forest": 7, "domainController": 7})
        self.assertEqual(d["names"]["domain"], "Windows Server 2016")
        self.assertIs(d["policyApplied"], False)
        invalid = run(alter(self.checks, "AD-DIR-ROOT", domainFunctionality="seven"))[0]["AD-002"]
        self.assertEqual(invalid["outcome"], "not_checked")

    def test_domain_controllers_listed_and_a_mismatch_is_tentative(self):
        d = self.details(self.results, "AD-003")
        self.assertEqual((d["count"], d["gcCount"], d["rodcCount"], d["mismatches"]), (2, 1, 0, []))
        self.assertEqual({row["name"]: row["site"] for row in d["dcs"]}, {"dc01.corp.example.test": "Default-First-Site-Name", "dc02.corp.example.test": "Branch"})
        dsas = [row for row in get(self.checks, "AD-DIR-SITES")["evidence"]["details"]["dsas"] if row["dns"].startswith("dc01")]
        stale = alter(self.checks, "AD-DIR-SITES", dsas=dsas)
        result = run(stale)[0]["AD-003"]
        self.assertEqual(result["outcome"], "tentative")
        self.assertTrue(result["evidence"]["details"]["mismatches"])
        empty = alter(alter(self.checks, "AD-DIR-DCS", dcs=[], count=0), "AD-DIR-SITES", dsas=[])
        self.assertEqual(run(empty)[0]["AD-003"]["outcome"], "not_checked")
        self.assertEqual(run(alter(self.checks, "AD-DIR-DCS", dcs=[], count=0))[0]["AD-003"]["outcome"], "tentative")
        self.assertEqual(run(alter(self.checks, "AD-DIR-DCS", outcome="permission_denied", complete=False))[0]["AD-003"]["outcome"], "permission_denied")

    def test_fsmo_roles_pass_only_when_every_owner_exists(self):
        self.assertEqual(self.outcome(self.results, "AD-004"), "pass")
        self.assertEqual(sorted(row["role"] for row in self.details(self.results, "AD-004")["roles"]), ["infrastructure", "naming", "pdc", "rid", "schema"])
        results, findings = run(collect(orphan_fsmo=True))
        self.assertEqual(results["AD-004"]["outcome"], "finding")
        self.assertIn("Infrastructure master", results["AD-004"]["reason"])
        self.assertEqual(codes(findings).count("AD-004"), 1)

    def test_fsmo_owners_are_unconfirmed_without_the_site_list(self):
        results, findings = run(alter(self.checks, "AD-DIR-SITES", outcome="not_checked", complete=False))
        self.assertEqual(results["AD-004"]["outcome"], "observed")
        self.assertNotIn("AD-004", codes(findings))
        self.assertEqual(run(alter(self.checks, "AD-DIR-FSMO", outcome="permission_denied", complete=False))[0]["AD-004"]["outcome"], "permission_denied")
        self.assertEqual(run(alter(self.checks, "AD-DIR-FSMO", outcome="not_checked", complete=False))[0]["AD-004"]["outcome"], "not_checked")


class SupportAndTrustTests(Base):
    def test_operating_system_support_needs_a_signed_record(self):
        d = self.details(self.results, "AD-005")
        self.assertEqual({row["name"]: row["status"] for row in d["dcs"]}, {"dc01.corp.example.test": "supported", "dc02.corp.example.test": "expired"})
        self.assertIn("Windows Server 2012 R2", self.results["AD-005"]["reason"])
        without = run(self.checks)[0]["AD-005"]
        self.assertEqual(without["outcome"], "observed")
        self.assertNotEqual(without["outcome"], "pass")

    def test_operating_system_pass_needs_every_dc_in_support(self):
        class Current(Knowledge):
            ROWS = {"6.3.9600": {"product": "Windows Server 2012 R2", "endOfSupport": "2026-12-10"}, "10.0.20348": Knowledge.ROWS["10.0.20348"]}
        self.assertEqual(run(self.checks, Current())[0]["AD-005"]["outcome"], "pass")
        self.assertEqual(ac.ad_checks("127.0.0.1", self.checks, Current(), date(2026, 12, 11))[0][4]["outcome"], "finding")
        partial = run(self.checks, type("Half", (Knowledge,), {"ROWS": {"10.0.20348": Knowledge.ROWS["10.0.20348"]}})())[0]["AD-005"]
        self.assertEqual(partial["outcome"], "observed")

    def test_a_failing_knowledge_base_is_not_a_pass(self):
        class Broken:
            def windows_lifecycle_for(self, build, caption):
                raise RuntimeError("boom")
        self.assertEqual(run(self.checks, Broken())[0]["AD-005"]["outcome"], "observed")

    def test_an_unknown_operating_system_is_not_judged(self):
        dcs = copy.deepcopy(get(self.checks, "AD-DIR-DCS")["evidence"]["details"]["dcs"])
        for row in dcs:
            row["osVersion"], row["os"] = None, None
        self.assertEqual(run(alter(self.checks, "AD-DIR-DCS", dcs=dcs), Knowledge())[0]["AD-005"]["outcome"], "observed")

    def test_trusts_without_sid_filtering_are_a_finding_on_the_external_trust_only(self):
        d = self.details(self.results, "AD-006")
        classes = {row["partner"]: row["class"] for row in d["trusts"]}
        self.assertEqual(classes, {"partner.test": "external", "sister.example.test": "forest"})
        self.assertIs([row for row in d["trusts"] if row["partner"] == "partner.test"][0]["sidFiltering"], False)
        self.assertIn("partner.test", self.results["AD-006"]["reason"])
        self.assertNotIn("sister.example.test", self.results["AD-006"]["reason"].split("Bunda")[0])

    def test_quarantined_and_absent_trusts(self):
        quarantined = copy.deepcopy(get(self.checks, "AD-DIR-TRUSTS")["evidence"]["details"]["trusts"])
        quarantined[0]["attributes"] = 4
        self.assertEqual(run(alter(self.checks, "AD-DIR-TRUSTS", trusts=quarantined))[0]["AD-006"]["outcome"], "observed")
        self.assertEqual(run(collect(trusts=False))[0]["AD-006"]["outcome"], "pass")
        disabled = copy.deepcopy(quarantined)
        disabled[0]["attributes"], disabled[0]["direction"] = 0, 0
        self.assertEqual(run(alter(self.checks, "AD-DIR-TRUSTS", trusts=disabled))[0]["AD-006"]["outcome"], "observed")

    def test_legacy_trust_and_bad_attributes(self):
        legacy = copy.deepcopy(get(self.checks, "AD-DIR-TRUSTS")["evidence"]["details"]["trusts"])
        legacy[0].update(attributes=4, type=1)
        results, findings = run(alter(self.checks, "AD-DIR-TRUSTS", trusts=legacy))
        self.assertEqual(results["AD-006"]["outcome"], "finding")
        self.assertIn("AD-006", codes(findings))
        bad = copy.deepcopy(legacy)
        bad[0]["attributes"] = None
        self.assertEqual(run(alter(self.checks, "AD-DIR-TRUSTS", trusts=bad))[0]["AD-006"]["outcome"], "not_checked")
        self.assertEqual(run(alter(self.checks, "AD-DIR-TRUSTS", outcome="permission_denied", complete=False))[0]["AD-006"]["outcome"], "permission_denied")

    def test_trust_secrets_are_never_stored(self):
        self.assertNotIn("TRUST-SECRET", json.dumps(self.checks))
        self.assertNotIn("trustAuth", json.dumps(self.checks))


class ReplicationAndDnsTests(Base):
    def test_clean_recent_replication_passes_for_this_dc_only(self):
        self.assertEqual(self.outcome(self.results, "AD-007"), "pass")
        self.assertIn("Faqat shu DC", self.results["AD-007"]["reason"])
        self.assertEqual(self.details(self.results, "AD-007")["count"], 3)

    def test_failures_and_stale_success_are_findings(self):
        results, findings = run(collect(replication_failure=True))
        self.assertEqual(results["AD-007"]["outcome"], "finding")
        self.assertIn("8453", results["AD-007"]["reason"])
        self.assertIn("AD-007", codes(findings))
        neighbors = copy.deepcopy(get(self.checks, "AD-DIR-REPLICATION")["evidence"]["details"]["neighbors"])
        neighbors[0]["lastSuccess"] = "2026-12-07T08:00:00Z"
        stale = run(alter(self.checks, "AD-DIR-REPLICATION", neighbors=neighbors))[0]["AD-007"]
        self.assertEqual(stale["outcome"], "finding")
        self.assertIn("soatdan eski", stale["reason"])

    def test_a_failure_in_a_truncated_list_is_still_a_finding_and_says_so(self):
        neighbors = copy.deepcopy(get(self.checks, "AD-DIR-REPLICATION")["evidence"]["details"]["neighbors"])
        neighbors[0]["failures"] = 3
        results = run(alter(self.checks, "AD-DIR-REPLICATION", outcome="not_checked", complete=False, neighbors=neighbors))[0]
        self.assertEqual(results["AD-007"]["outcome"], "finding")
        self.assertIn("to‘liq o‘qilmadi", results["AD-007"]["reason"])

    def test_unknown_replication_is_never_a_pass(self):
        no_time = copy.deepcopy(get(self.checks, "AD-DIR-REPLICATION")["evidence"]["details"]["neighbors"])
        no_time[0]["lastSuccess"] = None
        self.assertEqual(run(alter(self.checks, "AD-DIR-REPLICATION", neighbors=no_time))[0]["AD-007"]["outcome"], "observed")
        self.assertEqual(run(alter(self.checks, "AD-DIR-REPLICATION", outcome="not_checked", complete=False))[0]["AD-007"]["outcome"], "not_checked")
        self.assertEqual(run(alter(self.checks, "AD-DIR-REPLICATION", outcome="permission_denied", complete=False))[0]["AD-007"]["outcome"], "permission_denied")
        empty = alter(self.checks, "AD-DIR-REPLICATION", neighbors=[], count=0)
        self.assertEqual(run(empty)[0]["AD-007"]["outcome"], "not_checked")

    def test_a_single_directory_copy_has_no_replication_partners(self):
        one = [row for row in get(self.checks, "AD-DIR-SITES")["evidence"]["details"]["dsas"] if row["dns"].startswith("dc01")]
        checks = alter(alter(self.checks, "AD-DIR-REPLICATION", neighbors=[], count=0), "AD-DIR-SITES", dsas=one)
        self.assertEqual(run(checks)[0]["AD-007"]["outcome"], "not_applicable")

    def test_dns_zone_updates(self):
        self.assertEqual(self.outcome(self.results, "AD-008"), "pass")
        results, findings = run(collect(dns_update=1))
        self.assertEqual(results["AD-008"]["outcome"], "finding")
        self.assertIn("AD-008", codes(findings))
        none = run(collect(dns_update=0))[0]["AD-008"]
        self.assertEqual(none["outcome"], "pass")

    def test_dns_unknown_missing_and_denied(self):
        zones = copy.deepcopy(get(self.checks, "AD-DIR-DNS")["evidence"]["details"]["zones"])
        zones[0]["update"] = None
        self.assertEqual(run(alter(self.checks, "AD-DIR-DNS", zones=zones))[0]["AD-008"]["outcome"], "observed")
        self.assertEqual(run(collect(dns=False))[0]["AD-008"]["outcome"], "not_checked")
        self.assertEqual(run(alter(self.checks, "AD-DIR-DNS", outcome="permission_denied", complete=False))[0]["AD-008"]["outcome"], "permission_denied")


class WindowsRelayTests(Base):
    def windows(self, identifier, outcome, reason):
        return check(identifier, identifier, outcome, evidence("windows_wmi", "127.0.0.1", {"id": identifier}), reason)

    def test_without_windows_evidence_the_dc_controls_are_not_checked(self):
        for identifier in ("AD-009", "AD-010"):
            self.assertEqual(self.outcome(self.results, identifier), "not_checked")
            self.assertIn("WinRM", self.results[identifier]["reason"])

    def test_the_windows_verdict_of_the_same_device_is_relayed_and_linked(self):
        for outcome in ("pass", "finding", "permission_denied", "error", "not_checked"):
            checks = self.checks + [self.windows("WIN-31", outcome, "Manba: time.example.test (NTP)"), self.windows("WIN-03", outcome, "KB yetishmaydi")]
            results, findings = run(checks)
            for identifier, source in (("AD-009", "WIN-31"), ("AD-010", "WIN-03")):
                self.assertEqual(results[identifier]["outcome"], outcome, (identifier, outcome))
                self.assertEqual(results[identifier]["evidence"]["details"]["sources"][0]["checkId"], source)
            self.assertEqual({"AD-009", "AD-010"} <= set(codes(findings)), outcome == "finding")

    def test_an_unexpected_windows_outcome_is_not_relayed_as_is(self):
        checks = self.checks + [self.windows("WIN-31", "tentative", "x")]
        self.assertEqual(run(checks)[0]["AD-009"]["outcome"], "not_checked")

    def test_the_pdc_emulator_on_the_domain_hierarchy_is_not_a_pass(self):
        checks = self.checks + [self.windows("WIN-31", "pass", "Manba: NT5DS (domen ierarxiyasi)")]
        result = run(checks)[0]["AD-009"]
        self.assertEqual(result["outcome"], "observed")
        self.assertIn("PDC emulator", result["reason"])
        other = alter(alter(self.checks, "AD-DIR-ROOT", dnsHostName="dc02.corp.example.test"), "AD-DIR-FSMO")
        self.assertEqual(run(other + [self.windows("WIN-31", "pass", "NT5DS")])[0]["AD-009"]["outcome"], "pass")


class PrivilegedGroupTests(Base):
    def test_group_members_are_listed_with_direct_and_nested_counts_and_stay_observed(self):
        d = self.details(self.results, "AD-012")
        self.assertEqual((d["group"], d["memberCount"], d["directCount"], d["indirectCount"], d["nestedGroups"], d["cycle"]), ("Domain Admins", 5, 3, 2, 2, False))
        self.assertEqual({item["sam"]: [g["direct"] for g in item["groups"]] for item in d["members"]}["bob.ops"], [False])
        self.assertEqual(self.outcome(self.results, "AD-012"), "observed")
        self.assertIn("bilvosita", self.results["AD-012"]["reason"])
        self.assertNotIn("AD-012", codes(self.findings))

    def test_enterprise_and_schema_admins(self):
        self.assertEqual(self.details(self.results, "AD-013")["memberCount"], 1)
        self.assertEqual(self.details(self.results, "AD-014")["memberCount"], 1)

    def test_a_group_of_the_forest_root_is_not_applicable_through_a_child_domain(self):
        d = fx.forest()
        [entry for entry in d.entries if entry["dn"] == ""][0]["attrs"]["rootDomainNamingContext"] = "DC=example,DC=test"
        results, findings = run(collect(d))
        for identifier in ("AD-013", "AD-014"):
            self.assertEqual(results[identifier]["outcome"], "not_checked")
            self.assertIn("forest ildiz domen", results[identifier]["reason"])
        self.assertEqual(results["AD-012"]["outcome"], "observed")
        self.assertNotIn("AD-013", codes(findings))

    def test_an_all_users_group_in_a_privileged_group_is_a_finding(self):
        d = fx.forest()
        [entry for entry in d.entries if entry["dn"].startswith("CN=Domain Users,")][0]["attrs"]["memberOf"].append(f"CN=Domain Admins,CN=Users,{fx.BASE}")
        results, findings = run(collect(d))
        self.assertEqual(results["AD-012"]["outcome"], "finding")
        self.assertEqual(results["AD-011"]["outcome"], "finding")
        self.assertEqual(sorted(code for code in codes(findings) if code in ("AD-011", "AD-012")), ["AD-011", "AD-012"])

    def test_authenticated_users_as_a_direct_member_is_a_critical_finding(self):
        d = fx.forest()
        d.add(f"CN=S-1-5-11,CN=ForeignSecurityPrincipals,{fx.BASE}", ["top", "foreignSecurityPrincipal"], objectSid="S-1-5-11", cn="S-1-5-11",
              memberOf=[f"CN=Enterprise Admins,CN=Users,{fx.BASE}"])
        results, findings = run(collect(d))
        self.assertEqual((results["AD-013"]["outcome"], results["AD-011"]["outcome"]), ("finding", "finding"))
        self.assertEqual(results["AD-012"]["outcome"], "observed")
        self.assertEqual([item["severity"] for item in findings if item["checkId"] == "AD-013"], ["Kritik"])

    def test_denied_and_truncated_group_reads_are_never_an_empty_group(self):
        groups = copy.deepcopy(get(self.checks, "AD-DIR-PRIVILEGED")["evidence"]["details"]["groups"])
        for group in groups:
            if group["key"] == "domainAdmins":
                group.update(complete=False, outcome="permission_denied", members=[])
        denied = run(alter(self.checks, "AD-DIR-PRIVILEGED", outcome="permission_denied", complete=False, groups=groups))[0]
        self.assertEqual(denied["AD-012"]["outcome"], "permission_denied")
        self.assertEqual(denied["AD-013"]["outcome"], "observed")
        self.assertEqual(denied["AD-011"]["outcome"], "observed")
        self.assertIn("Domain Admins", denied["AD-011"]["reason"])
        self.assertEqual(denied["AD-021"]["outcome"], "permission_denied")
        self.assertEqual(denied["AD-018"]["outcome"], "permission_denied")

    def test_when_no_group_could_be_read_nothing_is_concluded(self):
        groups = copy.deepcopy(get(self.checks, "AD-DIR-PRIVILEGED")["evidence"]["details"]["groups"])
        for group in groups:
            group.update(complete=False, members=[])
        results = run(alter(self.checks, "AD-DIR-PRIVILEGED", outcome="not_checked", complete=False, groups=groups))[0]
        self.assertEqual(results["AD-011"]["outcome"], "not_checked")
        self.assertEqual(results["AD-012"]["outcome"], "not_checked")

    def test_excess_administrators_counts_and_orphan_admin_count(self):
        d = self.details(self.results, "AD-011")
        self.assertEqual((d["principalCount"], d["enabledUsers"], d["indirectOnly"]), (5, 5, 2))
        self.assertEqual(d["orphanedAdminCount"], [])
        users = copy.deepcopy(get(self.checks, "AD-DIR-USERS")["evidence"]["details"]["adminCount"])
        users["samples"].append({"sam": "left.over"})
        users["count"] += 1
        orphan = run(alter(self.checks, "AD-DIR-USERS", adminCount=users))[0]["AD-011"]
        self.assertEqual(orphan["evidence"]["details"]["orphanedAdminCount"], ["left.over"])

    def test_nested_chains_are_a_plain_list_with_the_whole_path(self):
        d = self.details(self.results, "AD-015")
        chains = {(item["account"], item["group"]): item["chain"] for item in d["chains"]}
        self.assertEqual(chains[("bob.ops", "Domain Admins")], ["bob.ops", "Helpdesk", "IT-Staff", "Domain Admins"])
        self.assertEqual(chains[("svc-sql", "Domain Admins")], ["svc-sql", "IT-Staff", "Domain Admins"])
        self.assertNotIn(("alice.admin", "Domain Admins"), chains)
        self.assertEqual(chains[("alice.admin", "Administrators")], ["alice.admin", "Domain Admins", "Administrators"])
        self.assertTrue(d["complete"])
        self.assertIn("bob.ops → Helpdesk → IT-Staff → Domain Admins", self.results["AD-015"]["reason"])
        self.assertEqual(self.outcome(self.results, "AD-015"), "observed")

    def test_nested_chains_with_a_cycle_and_with_an_unread_group(self):
        d = fx.forest()
        it = [entry for entry in d.entries if entry["dn"].startswith("CN=IT-Staff,")][0]
        help = [entry for entry in d.entries if entry["dn"].startswith("CN=Helpdesk,")][0]
        it["attrs"]["memberOf"].append(help["dn"])
        results, _ = run(collect(d))
        self.assertTrue(results["AD-015"]["evidence"]["details"]["cycles"])
        self.assertIn("sikl", results["AD-015"]["reason"])
        groups = copy.deepcopy(get(self.checks, "AD-DIR-PRIVILEGED")["evidence"]["details"]["groups"])
        for group in groups:
            group.update(complete=False, members=[])
        none_read = run(alter(self.checks, "AD-DIR-PRIVILEGED", outcome="not_checked", complete=False, groups=groups))[0]["AD-015"]
        self.assertEqual(none_read["outcome"], "not_checked")

    def test_inactive_admins_are_listed_and_unknown_activity_is_counted(self):
        d = self.details(self.results, "AD-018")
        self.assertEqual((d["enabledAdmins"], d["unknownActivity"], d["thresholdDays"]), (5, 0, 90))
        self.assertIn("stale.admin — 120 kun", self.results["AD-018"]["reason"])
        self.assertEqual(self.outcome(self.results, "AD-018"), "observed")

    def test_service_accounts_with_admin_rights(self):
        d = self.details(self.results, "AD-021")
        self.assertEqual((d["serviceAccounts"], d["privilegedCount"], d["withNeverExpiringPassword"]), (1, 1, 1))
        self.assertEqual(self.outcome(self.results, "AD-021"), "observed")
        self.assertNotIn("AD-021", codes(self.findings))
        d2 = fx.forest()
        [entry for entry in d2.entries if entry["dn"].startswith("CN=IT-Staff,")][0]["attrs"]["memberOf"] = []
        self.assertEqual(run(collect(d2))[0]["AD-021"]["outcome"], "pass")
        self.assertEqual(run(alter(self.checks, "AD-DIR-USERS", outcome="not_checked", complete=False))[0]["AD-021"]["outcome"], "not_checked")

    def test_approval_inputs_are_stored_for_comparison_and_never_a_finding(self):
        d = self.details(self.results, "AD-024")
        self.assertEqual((d["principalCount"], d["delegationCount"], d["delegationRead"], d["policyApplied"]), (5, 1, True, False))
        self.assertEqual(self.outcome(self.results, "AD-024"), "observed")
        self.assertIn("taqqoslanmadi", self.results["AD-024"]["reason"])
        without = run(alter(self.checks, "AD-DIR-DELEGATION", outcome="permission_denied", complete=False))[0]["AD-024"]
        self.assertEqual((without["outcome"], without["evidence"]["details"]["delegationRead"]), ("observed", False))


class AccountTests(Base):
    def test_inactivity_counts_are_cumulative_and_say_the_policy_is_missing(self):
        users, computers = self.details(self.results, "AD-016"), self.details(self.results, "AD-017")
        self.assertEqual((users["enabled"], users["disabled"], users["neverLoggedOn"], users["agedAtLeast"]["90"]), (11, 2, 1, 3))
        self.assertEqual((computers["enabled"], computers["agedAtLeast"]["90"]), (7, 1))
        self.assertIn("lastLogonTimestamp 14 kungacha kechikadi", self.results["AD-016"]["reason"])
        self.assertEqual({self.outcome(self.results, "AD-016"), self.outcome(self.results, "AD-017")}, {"observed"})

    def test_truncated_or_denied_account_lists_are_not_judged(self):
        for name, identifier in (("AD-DIR-USERS", "AD-016"), ("AD-DIR-COMPUTERS", "AD-017")):
            self.assertEqual(run(alter(self.checks, name, outcome="not_checked", complete=False))[0][identifier]["outcome"], "not_checked")
            self.assertEqual(run(alter(self.checks, name, outcome="permission_denied", complete=False))[0][identifier]["outcome"], "permission_denied")

    def test_passwords_that_never_expire(self):
        d = self.details(self.results, "AD-019")
        self.assertEqual((d["count"], d["serviceAccounts"], d["regularAccounts"], d["privilegedCount"]), (2, 1, 1, 2))
        self.assertEqual({item["sam"] for item in d["privileged"]}, {"Administrator", "svc-sql"})
        self.assertIn("AD-019", codes(self.findings))
        finding = [item for item in self.findings if item["checkId"] == "AD-019"][0]
        self.assertEqual(finding["severity"], "Yuqori")

    def test_no_never_expiring_passwords_is_a_pass_only_for_a_complete_read(self):
        d = fx.forest()
        for entry in d.entries:
            attrs = entry["attrs"]
            if type(attrs.get("userAccountControl")) is int:
                attrs["userAccountControl"] &= ~0x10000
        results, findings = run(collect(d))
        self.assertEqual(results["AD-019"]["outcome"], "pass")
        self.assertNotIn("AD-019", codes(findings))
        clean = collect(d)
        truncated = alter(clean, "AD-DIR-USERS", outcome="not_checked", complete=False)
        self.assertEqual(run(truncated)[0]["AD-019"]["outcome"], "not_checked")
        unknown = alter(clean, "AD-DIR-USERS", unknown=2)
        self.assertEqual(run(unknown)[0]["AD-019"]["outcome"], "observed")

    def test_a_finding_in_a_truncated_user_list_is_kept_and_says_it_may_be_more(self):
        results, findings = run(alter(self.checks, "AD-DIR-USERS", outcome="not_checked", complete=False))
        self.assertEqual(results["AD-019"]["outcome"], "finding")
        self.assertIn("ko‘proq bo‘lishi mumkin", results["AD-019"]["reason"])
        self.assertIn("AD-019", codes(findings))

    def test_risky_account_settings_are_a_finding_with_samples(self):
        d = self.details(self.results, "AD-020")
        self.assertEqual({name: count for name, count in d["counts"].items() if count}, {"pwdNotRequired": 1, "noPreauth": 1, "unconstrainedDelegation": 2})
        self.assertEqual(d["samples"]["pwdNotRequired"], ["noreq"])
        self.assertEqual(d["rbcdUnreadable"], 0)
        self.assertIn("AD-020", codes(self.findings))
        finding = [item for item in self.findings if item["checkId"] == "AD-020"][0]
        self.assertEqual(finding["severity"], "Yuqori")

    def test_delegation_to_a_domain_controller_service_is_a_finding(self):
        d = fx.forest()
        for entry in d.entries:
            attrs = entry["attrs"]
            if type(attrs.get("userAccountControl")) is int and attrs.get("sAMAccountName") in ("noreq", "roast", "deleg", "OLDSRV$"):
                attrs["userAccountControl"] = 512 if not attrs["sAMAccountName"].endswith("$") else 4096
        fx.add_computer(d, "BRIDGE", 2120, **{"msDS-AllowedToDelegateTo": ["ldap/dc01.corp.example.test"]})
        results, _ = run(collect(d))
        self.assertEqual(results["AD-020"]["outcome"], "finding")
        self.assertEqual(results["AD-020"]["evidence"]["details"]["counts"]["constrainedToDc"], 1)

    def test_clean_account_settings_pass_and_unknown_flags_do_not(self):
        d = fx.forest()
        for entry in d.entries:
            attrs = entry["attrs"]
            if attrs.get("sAMAccountName") in ("noreq", "roast", "deleg", "OLDSRV$"):
                attrs["userAccountControl"] = 512 if not attrs["sAMAccountName"].endswith("$") else 4096
        clean = collect(d)
        self.assertEqual(run(clean)[0]["AD-020"]["outcome"], "pass")
        self.assertEqual(run(alter(clean, "AD-DIR-USERS", unknown=1))[0]["AD-020"]["outcome"], "observed")
        self.assertEqual(run(alter(clean, "AD-DIR-COMPUTERS", outcome="not_checked", complete=False))[0]["AD-020"]["outcome"], "not_checked")
        self.assertEqual(run(drop(clean, "AD-DIR-USERS", "AD-DIR-COMPUTERS"))[0]["AD-020"]["outcome"], "not_checked")

    def test_duplicates_and_never_used_accounts_are_candidates_not_confirmed(self):
        d = self.details(self.results, "AD-022")
        self.assertEqual(d["duplicateGroups"], 2)
        self.assertEqual(d["neverUsed"], {"users": 1, "computers": 0})
        self.assertEqual(self.outcome(self.results, "AD-022"), "tentative")
        self.assertIn("nomzod", self.results["AD-022"]["reason"])
        self.assertNotIn("AD-022", codes(self.findings))

    def test_clean_directory_passes_duplicates_only_when_everything_was_read(self):
        d = fx.forest()
        for entry in d.entries:
            attrs = entry["attrs"]
            if attrs.get("sAMAccountName") == "alice.k":
                attrs["displayName"], attrs["employeeID"] = "Alice K", "E-777"
            if attrs.get("sAMAccountName") == "never.user":
                attrs["lastLogonTimestamp"] = fx.ticks(5)
        clean = collect(d)
        self.assertEqual(run(clean)[0]["AD-022"]["outcome"], "pass")
        self.assertEqual(run(alter(clean, "AD-DIR-USERS", unknown=3))[0]["AD-022"]["outcome"], "observed")
        self.assertEqual(run(alter(clean, "AD-DIR-COMPUTERS", outcome="not_checked", complete=False))[0]["AD-022"]["outcome"], "not_checked")
        self.assertEqual(run(alter(clean, "AD-DIR-USERS", outcome="permission_denied", complete=False))[0]["AD-022"]["outcome"], "permission_denied")


class DelegationTests(Base):
    def test_ou_delegations_are_listed_and_not_a_finding_by_themselves(self):
        d = self.details(self.results, "AD-023")
        self.assertEqual((d["ous"], d["delegationCount"]), (3, 1))
        self.assertEqual((d["delegations"][0]["name"], d["delegations"][0]["rights"]), ("Helpdesk", ["Parolni tiklash"]))
        self.assertEqual(self.outcome(self.results, "AD-023"), "observed")
        self.assertIn("Helpdesk → Finance", self.results["AD-023"]["reason"])
        self.assertIn("meros bo‘lmagan", d["scope"])

    def test_the_stored_delegation_section_is_not_modified_by_the_control(self):
        stored = json.dumps(get(self.checks, "AD-DIR-DELEGATION"), sort_keys=True)
        run(self.checks)
        self.assertEqual(json.dumps(get(self.checks, "AD-DIR-DELEGATION"), sort_keys=True), stored)

    def test_a_broad_delegation_is_a_finding(self):
        rows = copy.deepcopy(get(self.checks, "AD-DIR-DELEGATION")["evidence"]["details"]["delegations"])
        rows[0].update(broad=True, sid="S-1-5-11")
        results, findings = run(alter(self.checks, "AD-DIR-DELEGATION", delegations=rows))
        self.assertEqual(results["AD-023"]["outcome"], "finding")
        self.assertIn("AD-023", codes(findings))

    def test_no_delegation_is_a_pass_only_when_every_descriptor_was_readable(self):
        empty = alter(self.checks, "AD-DIR-DELEGATION", delegations=[], delegationCount=0, trustees={})
        self.assertEqual(run(empty)[0]["AD-023"]["outcome"], "pass")
        self.assertIn("tekshirilmadi", run(empty)[0]["AD-023"]["reason"])
        for outcome, expected in (("permission_denied", "permission_denied"), ("not_checked", "not_checked")):
            self.assertEqual(run(alter(empty, "AD-DIR-DELEGATION", outcome=outcome, complete=False, unreadable=1))[0]["AD-023"]["outcome"], expected)
        self.assertEqual(run(drop(self.checks, "AD-DIR-DELEGATION"))[0]["AD-023"]["outcome"], "not_checked")


if __name__ == "__main__":
    unittest.main()
