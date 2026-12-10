"""VUL-17 and VUL-18: what a retest may conclude, and how the history of a vulnerability is derived across audits."""
from __future__ import annotations

from copy import deepcopy
import unittest

from arkon.retest import evaluate, identity, plan_for, seal
from arkon.vuln_history import build_history
from arkon.vuln_records import build_records, device_asset
from backend.tests.test_vuln_records import IP, candidate, finding, nuclei, nuclei_at, proof, sha, snapshot, vendor


def web_check(outcome="pass", label="web05", port=80, **extra):
    value = {"id": "WEB-05", "title": "Sarlavhalar", "outcome": outcome, "status": outcome, "port": port, "reason": "", "evidence": proof(label)}
    value.update(extra)
    return value


def knowledge_check(label, version, checked=True, kind="linux-package", **details):
    """A fresh KNOWLEDGE-MATCH read of ``Example Server``; ``checked=None`` leaves the per-product flag out (older evidence)."""
    row = {"product": "Example Server", "version": version, "kind": kind}
    if checked is not None:
        row["checked"] = checked
    return {"id": "KNOWLEDGE-MATCH", "outcome": "observed", "evidence": proof(label, {"products": [row], "queriedProductVersions": 1, "candidateCount": 0, **details}, source="offline_knowledge")}


def web_finding(label="web05"):
    """A WEB-HEADERS finding whose evidence is the evidence of the WEB-05 check that produced it."""
    return finding(code="WEB-HEADERS", port=80, severity="Past", label=label)


def before_snapshot(**extra):
    return snapshot(findings=[web_finding()], checks=[web_check("finding")], **extra)


def fresh_snapshot(checks=(), findings=(), advisories=(), **extra):
    value = snapshot(findings=list(findings), advisories=list(advisories), checks=list(checks), **extra)
    value["auditId"] = "retest-1"
    return value


class RetestEvaluationTests(unittest.TestCase):
    def record(self, before):
        return next(item for item in build_records(before) if item["findingIds"])

    def judge(self, fresh, before=None):
        before = before or before_snapshot()
        return evaluate(self.record(before), before, fresh)

    def test_pass_evidence_of_the_producing_check_closes(self):
        result = self.judge(fresh_snapshot(checks=[web_check("pass", "fresh-pass")]))
        self.assertEqual(result["outcome"], "closed", result["reason"])
        self.assertEqual(result["sources"][0]["checks"][0]["evidenceSha256"], sha("fresh-pass"))

    def test_the_finding_coming_back_is_present(self):
        result = self.judge(fresh_snapshot(findings=[finding(code="WEB-HEADERS", port=80, label="fresh-bad")], checks=[web_check("finding", "fresh-bad")]))
        self.assertEqual(result["outcome"], "present")

    def test_anything_but_pass_never_closes(self):
        for outcome in ("not_checked", "error", "unreachable", "permission_denied", "observed", "tentative", "not_applicable", "finding", "", None, "weird"):
            with self.subTest(outcome=outcome):
                check = web_check(outcome, "x")
                result = self.judge(fresh_snapshot(checks=[check]))
                self.assertNotEqual(result["outcome"], "closed")

    def test_pass_without_valid_or_complete_evidence_never_closes(self):
        for bad in (None, {"sha256": "short"}, {**proof("t"), "details": {"truncated": True}}, "matn"):
            with self.subTest(evidence=bad):
                self.assertEqual(self.judge(fresh_snapshot(checks=[web_check("pass", evidence=bad)]))["outcome"], "insufficient")

    def test_a_check_that_did_not_run_again_keeps_it_open(self):
        result = self.judge(fresh_snapshot(checks=[]))
        self.assertEqual(result["outcome"], "insufficient")
        self.assertIn("qayta bajarilmadi", result["reason"])

    def test_pass_of_another_port_is_not_negative_evidence(self):
        self.assertEqual(self.judge(fresh_snapshot(checks=[web_check("pass", "other", port=8080)]))["outcome"], "insufficient")

    def test_a_finding_whose_producing_check_cannot_be_identified_cannot_be_closed(self):
        before = snapshot(findings=[finding(code="WEB-HEADERS", port=80, label="orphan")], checks=[])
        self.assertEqual(self.judge(fresh_snapshot(checks=[web_check("pass", "p")]), before)["outcome"], "insufficient")

    def test_different_or_unverified_device_never_closes(self):
        before = before_snapshot(mac="00:11:22:33:44:56")
        other = fresh_snapshot(checks=[web_check("pass", "p")], mac="00:11:22:33:44:66")
        unknown = fresh_snapshot(checks=[web_check("pass", "p")], mac=None)
        for fresh, state in ((other, "different_device"), (unknown, "mac_unverified")):
            with self.subTest(state=state):
                result = self.judge(fresh, before)
                self.assertEqual((result["outcome"], result["identity"]["state"]), ("insufficient", state))
        same = self.judge(fresh_snapshot(checks=[web_check("pass", "p")], mac="00:11:22:33:44:56"), before)
        self.assertEqual((same["outcome"], same["identity"]["state"]), ("closed", "mac_match"))

    def test_identity_without_any_mac_is_ip_only(self):
        self.assertEqual(identity({"mac": None}, {"mac": None}), {**identity({}, {}), "state": "ip_only", "verified": True})
        self.assertTrue(identity({}, {})["verified"])

    def test_a_mac_that_appears_after_an_ip_only_audit_is_labelled_as_an_ip_match_not_a_mac_match(self):
        result = identity({"mac": None}, {"mac": "00:11:22:33:44:56"})
        self.assertEqual((result["state"], result["verified"]), ("ip_only", True))
        self.assertIn("MAC bilan tasdiqlanmadi", result["text"])
        self.assertNotEqual(result["text"], identity({}, {})["text"])

    def test_plan_tolerates_a_record_without_a_source_list(self):
        record = {"id": "r", "deviceId": "dev-1", "sources": None}
        self.assertIn("unsupported", plan_for(record, snapshot()))

    def test_version_match_gone_with_a_changed_version_closes_but_unchanged_or_unread_does_not(self):
        before = snapshot(advisories=[vendor()])
        item = next(r for r in build_records(before))
        check = knowledge_check("km", "2.3.2")
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[check]))["outcome"], "closed")
        same = knowledge_check("km2", "2.3.1")
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[same]))["outcome"], "insufficient")
        gone = {**check, "evidence": proof("km3", {"products": []})}
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[gone]))["outcome"], "insufficient")
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[]))["outcome"], "insufficient")
        unread = {**check, "outcome": "not_checked"}
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[unread]))["outcome"], "insufficient")

    def test_a_changed_version_the_base_could_not_compare_never_closes(self):
        """Unsupported, ambiguous, unflagged and cut-off comparisons are unknown: the CVE candidate stays open."""
        before = snapshot(advisories=[vendor()])
        item = next(r for r in build_records(before))
        unsupported = {"unsupportedComparisonCount": 1, "unsupportedComparisons": [{"id": "DSA-1", "sourcePackage": "example", "installedSourceVersion": "2.3.2", "reason": "epoch_not_supported"}]}
        ambiguous = {"ambiguousMatchCount": 1, "ambiguousMatches": [{"reason": "ambiguous_binding", "observedProduct": "Example Server", "observedVersion": "2.3.2"}]}
        cases = {
            "not flagged as checked": knowledge_check("c1", "2.3.2", checked=None),
            "flagged unchecked (unsupported comparison)": knowledge_check("c2", "2.3.2", checked=False, **unsupported),
            "flagged unchecked (ambiguous binding)": knowledge_check("c3", "2.3.2", checked=False, **ambiguous),
            "ambiguous binding named although flagged checked": knowledge_check("c4", "2.3.2", **ambiguous),
            "product list truncated": knowledge_check("c5", "2.3.2", productsTruncated=True),
            "candidate list truncated": knowledge_check("c6", "2.3.2", candidatesTruncated=True),
            "checked as text instead of true": knowledge_check("c7", "2.3.2", checked="true"),
        }
        for name, check in cases.items():
            with self.subTest(case=name):
                result = evaluate(item, before, fresh_snapshot(checks=[check]))
                self.assertEqual(result["outcome"], "insufficient", result["reason"])
                self.assertEqual(result["sources"][0]["state"], "insufficient")
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[knowledge_check("ok", "2.3.2")]))["outcome"], "closed")

    def test_a_product_listed_twice_closes_only_when_every_row_was_checked_and_none_has_the_old_version(self):
        before = snapshot(advisories=[vendor()])
        item = next(r for r in build_records(before))
        rows = lambda *entries: {**knowledge_check("t", "2.3.2"), "evidence": proof("t-" + repr(entries), {"products": list(entries)})}
        row = lambda version, **extra: {"product": "Example Server", "version": version, "kind": "linux-package", "checked": True, **extra}
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[rows(row("2.3.2"), row("2.3.3"))]))["outcome"], "closed")
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[rows(row("2.3.2"), row("2.3.3", checked=False))]))["outcome"], "insufficient")
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[rows(row("2.3.2"), row("2.3.1"))]))["outcome"], "insufficient")
        other_kind = row("2.3.2", kind="operating-system")
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[rows(other_kind)]))["outcome"], "insufficient", "a row of another evidence kind is not this product")

    def test_two_fresh_reads_of_the_same_check_are_duplicated_evidence_and_never_close(self):
        before = snapshot(advisories=[vendor()])
        item = next(r for r in build_records(before))
        result = evaluate(item, before, fresh_snapshot(checks=[knowledge_check("d1", "2.3.2"), knowledge_check("d2", "2.3.2")]))
        self.assertEqual(result["outcome"], "insufficient")

    def test_only_inventory_and_banner_candidates_can_be_closed_by_a_version_change(self):
        for kind in ("windows-software", "camera-firmware", "printer-firmware", "iot-firmware", "nuclei-template", ""):
            with self.subTest(kind=kind):
                before = snapshot(advisories=[candidate(kind=kind or "other-kind")])
                item = next(r for r in build_records(before))
                result = evaluate(item, before, fresh_snapshot(checks=[knowledge_check("w", "9.9.9", kind=kind)]))
                self.assertEqual(result["outcome"], "insufficient")

    def test_a_web_banner_candidate_closes_on_a_checked_new_banner_version_only(self):
        before = snapshot(advisories=[candidate("CVE-2026-1001", kind="web-banner", observedProduct="nginx", observedVersion="1.18.0")])
        item = next(r for r in build_records(before))
        banner = lambda label, version, checked=True, **extra: {"id": "WEB-08", "outcome": "observed", "evidence": proof(label, {
            "evidenceKind": "web-banner", "products": [{"product": "nginx", "version": version, "kind": "web-banner", "checked": checked}], **extra}, source="offline_knowledge")}
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[banner("b1", "1.24.0")]))["outcome"], "closed")
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[banner("b2", "1.24.0", checked=False)]))["outcome"], "insufficient")
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[banner("b3", "1.24.0", productsTruncated=True)]))["outcome"], "insufficient")
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[banner("b4", "1.18.0")]))["outcome"], "insufficient")
        raw_header = {"id": "WEB-02", "outcome": "observed", "evidence": proof("raw", {"products": [{"product": "nginx", "version": "1.24.0"}]})}
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[raw_header]))["outcome"], "insufficient", "a bare header read is not a base comparison")

    def test_candidate_that_matches_again_is_present(self):
        before = snapshot(advisories=[vendor()])
        item = next(r for r in build_records(before))
        self.assertEqual(evaluate(item, before, fresh_snapshot(advisories=[vendor()]))["outcome"], "present")

    def test_template_that_matches_nothing_is_never_a_pass(self):
        before = snapshot(advisories=[nuclei()])
        item = next(r for r in build_records(before))
        result = evaluate(item, before, fresh_snapshot(checks=[]))
        self.assertEqual(result["outcome"], "insufficient")
        self.assertIn("xavfsizlik isboti emas", result["reason"])
        self.assertEqual(evaluate(item, before, fresh_snapshot(advisories=[nuclei()]))["outcome"], "present")

    def test_a_record_with_several_sources_closes_only_when_every_source_closes(self):
        before = snapshot(findings=[web_finding()], advisories=[vendor("CVE-2026-1000")], checks=[web_check("finding")])
        found = web_finding()
        found["cve"] = ["CVE-2026-1000"]
        before = snapshot(findings=[found], advisories=[vendor("CVE-2026-1000")], checks=[web_check("finding")])
        item = next(r for r in build_records(before))
        self.assertEqual(len(item["sources"]), 2)
        result = evaluate(item, before, fresh_snapshot(checks=[web_check("pass", "p")]))
        self.assertNotEqual(result["outcome"], "closed", "the version match source has no fresh evidence")

    def test_a_cve_record_spanning_two_web_ports_is_retested_on_both_and_is_not_cleared_by_one(self):
        before = snapshot(advisories=[nuclei_at(80), nuclei_at(8080)])
        item = next(iter(build_records(before)))
        self.assertEqual(plan_for(item, before)["ports"], [80, 8080])
        self.assertEqual(evaluate(item, before, fresh_snapshot(checks=[]))["outcome"], "insufficient")
        self.assertEqual(evaluate(item, before, fresh_snapshot(advisories=[nuclei_at(8080)]))["outcome"], "present")

    def test_seal_covers_the_whole_entry(self):
        entry = seal({"id": "rt-1", "outcome": "insufficient"})
        self.assertEqual(len(entry["sha256"]), 64)
        self.assertNotEqual(seal({"id": "rt-1", "outcome": "closed"})["sha256"], entry["sha256"])
        self.assertEqual(seal(entry)["sha256"], entry["sha256"])


class RetestPlanTests(unittest.TestCase):
    def test_web_finding_needs_the_network_stage_on_its_own_port_only(self):
        before = before_snapshot()
        plan = plan_for(next(r for r in build_records(before) if r["findingIds"]), before)
        self.assertEqual((plan["stages"], plan["ports"], plan["needsCredentials"], plan["needsV2"]), (["network"], [80], False, False))

    def test_credentialed_finding_needs_credentials_and_no_port(self):
        before = snapshot(findings=[finding(code="WIN-20", port=0)])
        plan = plan_for(next(iter(build_records(before))), before)
        self.assertEqual((plan["stages"], plan["ports"], plan["needsCredentials"]), (["authenticated"], [], True))

    def test_template_candidate_needs_v2(self):
        before = snapshot(advisories=[nuclei()])
        plan = plan_for(next(iter(build_records(before))), before)
        self.assertTrue(plan["needsV2"])
        self.assertEqual(plan["ports"], [8080])

    def test_unknown_finding_families_are_not_retested(self):
        before = snapshot(findings=[finding(code="XYZ-1", port=0)])
        self.assertIn("unsupported", plan_for(next(iter(build_records(before))), before))
        before = snapshot(findings=[finding(code="WEB-HEADERS", port=0)])
        self.assertIn("unsupported", plan_for(next(iter(build_records(before))), before))


def run_of(auditId, started, checks=(), findings=(), advisories=(), status="complete", **extra):
    value = snapshot(findings=list(findings), advisories=list(advisories), checks=list(checks), **extra)
    value.update(auditId=auditId, startedAt=started, finishedAt=started, resultStatus=status, complete=status == "complete", findingWorkflow={})
    value["devices"][0]["responsive"] = True
    return value


class HistoryTests(unittest.TestCase):
    def history(self, runs, **filters):
        return build_history(runs, **filters)

    def test_first_seen_closed_by_pass_evidence_then_reopened(self):
        runs = [run_of("a1", "2026-01-01", [web_check("finding")], [web_finding()]), run_of("a2", "2026-02-01", [web_check("pass", "p2")]),
                run_of("a3", "2026-03-01", [web_check("finding", "b3")], [web_finding("b3")])]
        item = self.history(runs)["items"][0]
        self.assertEqual([event["type"] for event in item["events"]], ["first_seen", "closed", "reopened"])
        self.assertEqual((item["state"], item["seenCount"], item["reopenedCount"]), ("reopened", 2, 1))
        self.assertEqual((item["firstSeen"]["auditId"], item["lastSeen"]["auditId"], item["lastClosed"]["auditId"]), ("a1", "a3", "a2"))
        self.assertEqual(item["events"][1]["proof"][0]["evidenceSha256"], sha("p2"))

    def test_absence_without_pass_evidence_is_not_seen_and_never_closed(self):
        runs = [run_of("a1", "2026-01-01", [web_check("finding")], [web_finding()]), run_of("a2", "2026-02-01", []),
                run_of("a3", "2026-03-01", [web_check("not_checked", "n")])]
        item = self.history(runs)["items"][0]
        self.assertEqual([event["type"] for event in item["events"]], ["first_seen", "not_seen", "not_seen"])
        self.assertEqual((item["state"], item["closed"], item["lastClosed"]), ("not_seen", None, None))

    def test_a_changed_version_closes_the_history_only_when_the_base_compared_it(self):
        """The same rule as a retest: an unflagged, unchecked or cut-off comparison is ``not_seen``, never ``closed_by_audit``."""
        first = run_of("a1", "2026-01-01", advisories=[vendor()])
        for name, check, expected in (("compared", knowledge_check("k1", "2.3.2"), ["first_seen", "closed"]),
                                      ("older evidence without the flag", knowledge_check("k2", "2.3.2", checked=None), ["first_seen", "not_seen"]),
                                      ("unchecked product", knowledge_check("k3", "2.3.2", checked=False, unsupportedComparisonCount=1, unsupportedComparisons=[{"id": "DSA-1"}]), ["first_seen", "not_seen"]),
                                      ("cut-off product list", knowledge_check("k4", "2.3.2", productsTruncated=True), ["first_seen", "not_seen"])):
            with self.subTest(case=name):
                item = self.history([first, run_of("a2", "2026-02-01", [check])])["items"][0]
                self.assertEqual([event["type"] for event in item["events"]], expected)
                self.assertEqual(item["closed"] is not None, expected[-1] == "closed")

    def test_seeing_it_again_after_not_seen_is_not_a_reopening(self):
        runs = [run_of("a1", "2026-01-01", [web_check("finding")], [web_finding()]), run_of("a2", "2026-02-01", []),
                run_of("a3", "2026-03-01", [web_check("finding", "b")], [web_finding("b")])]
        item = self.history(runs)["items"][0]
        self.assertEqual([event["type"] for event in item["events"]], ["first_seen", "not_seen", "seen_again"])
        self.assertEqual(item["reopenedCount"], 0)

    def test_an_audit_that_did_not_cover_the_device_says_nothing(self):
        other = run_of("a2", "2026-02-01")
        other["devices"] = []
        runs = [run_of("a1", "2026-01-01", [web_check("finding")], [web_finding()]), other]
        self.assertEqual([event["type"] for event in self.history(runs)["items"][0]["events"]], ["first_seen"])

    def test_partial_or_imported_audits_do_not_close_or_flag_absence(self):
        partial = run_of("a2", "2026-02-01", [web_check("pass", "p")], status="running")
        imported = run_of("a3", "2026-03-01", [web_check("pass", "q")], source="import")
        runs = [run_of("a1", "2026-01-01", [web_check("finding")], [web_finding()]), partial, imported]
        self.assertEqual([event["type"] for event in self.history(runs)["items"][0]["events"]], ["first_seen"])

    def test_sample_data_and_neighbour_captures_are_excluded(self):
        sample = run_of("a1", "2026-01-01", [web_check("finding")], [web_finding()], demo=True)
        neighbour = run_of("neighbor-x-1", "2026-01-02", [web_check("finding")], [web_finding()], source="neighbor_cache")
        shown = self.history([sample, neighbour])
        self.assertEqual((shown["items"], shown["excluded"]["demo"]), ([], 1))

    def test_a_retest_that_closed_it_is_an_event_and_a_later_sighting_reopens(self):
        first = run_of("a1", "2026-01-01", [web_check("finding")], [web_finding()])
        record = next(iter(build_records(first)))
        first["findingWorkflow"] = {record["workflowId"]: {"status": "resolved", "retests": [
            {"id": "rt-1", "at": "2026-01-15T00:00:00Z", "by": "admin", "outcome": "closed", "reason": "ok", "sources": [{"checks": [{"id": "WEB-05", "outcome": "pass", "evidenceSha256": sha("p")}]}]}]}}
        second = run_of("a2", "2026-02-01", [web_check("finding", "b")], [web_finding("b")])
        item = self.history([first, second])["items"][0]
        self.assertEqual([event["type"] for event in item["events"]], ["first_seen", "retest", "closed", "reopened"])
        self.assertEqual(item["lastClosed"]["by"], "admin")

    def test_false_positive_mark_is_shown_with_its_audit_and_not_carried_into_later_audits(self):
        first = run_of("a1", "2026-01-01", [web_check("finding")], [web_finding()])
        record = next(iter(build_records(first)))
        first["findingWorkflow"] = {record["workflowId"]: {"status": "false_positive", "falsePositive": {"reason": "Sinov stendi serveri", "by": "admin", "at": "2026-01-02T00:00:00Z"}}}
        second = run_of("a2", "2026-02-01", [web_check("finding")], [web_finding()])
        item = self.history([first, second])["items"][0]
        self.assertEqual((item["falsePositive"]["auditId"], item["falsePositive"]["appliedToLatest"], item["falsePositive"]["by"]), ("a1", False, "admin"))
        self.assertTrue(item["falsePositive"]["sameEvidenceAsLatest"])
        self.assertEqual(item["confidence"], "confirmed", "the later audit's record is not auto-marked")

    def test_filters_by_device_and_by_cve(self):
        run = run_of("a1", "2026-01-01", advisories=[candidate("CVE-2026-1000"), candidate("CVE-2026-2000", kind="web-banner")])
        asset = device_asset(run["devices"][0])
        self.assertEqual(len(self.history([run], asset_id=asset)["items"]), 2)
        self.assertEqual(len(self.history([run], asset_id="asset-other")["items"]), 0)
        only = self.history([run], cve="cve-2026-2000")["items"]
        self.assertEqual([item["issue"] for item in only], ["cve:CVE-2026-2000"])

    def test_the_inputs_are_not_changed(self):
        runs = [run_of("a1", "2026-01-01", [web_check("finding")], [web_finding()]), run_of("a2", "2026-02-01", [web_check("pass", "p")])]
        before = deepcopy(runs)
        self.history(runs)
        self.assertEqual(runs, before)


if __name__ == "__main__":
    unittest.main()
