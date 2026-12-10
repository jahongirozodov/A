"""Empty, unreadable and unresolved directory answers are never a pass (TZ section 7, 3.2, 14).

A directory that answers a search cleanly but with no objects is an answer that was not read: the account may simply not see them. Every
section that always has objects is then ``not_checked`` with ``complete: false``, no control passes on it, the panel numbers stay unknown
and a damaged or empty section never takes the other controls of the device down with it.
"""
from __future__ import annotations

import copy
import json
import unittest
from unittest.mock import patch

import ldap3

from backend.arkon import ad_controls as ac
from backend.arkon import ad_directory as ad
from backend.arkon.ad_org_policy import apply_ad_policy
from backend.arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from backend.tests import ad_fixtures as fx
from backend.tests.test_ad_controls import Knowledge, TODAY, alter, collect as collect_checks, get, run
from backend.tests.test_ad_directory import collect, details
from backend.tests.test_ad_flow import FlowBase, by_id
from backend.tests.test_ad_org_policy import ALL, control, judged, policy_findings, quarantined, rehash, snapshot

NOT_READ = "bo‘sh yoki o‘qib bo‘lmaydigan javob"


def without(directory, predicate):
    directory.entries = [entry for entry in directory.entries if not predicate(entry)]
    return directory


def classes(entry):
    return {name.casefold() for name in entry["attrs"].get("objectClass", [])}


def is_person(entry):
    return "user" in classes(entry) and "computer" not in classes(entry)


def is_computer(entry):
    return "computer" in classes(entry)


def is_dc(entry):
    return is_computer(entry) and entry["dn"].startswith("CN=DC0") and ",OU=Domain Controllers," in entry["dn"]


def unread(sections, name):
    item = sections[name]
    assert item["outcome"] == "not_checked", (name, item["outcome"])
    assert details(sections, name)["complete"] is False, name
    return item


class EmptyCollectionTests(unittest.TestCase):
    def test_a_directory_that_answers_nothing_reads_nothing(self):
        sections, _connection, _queries = collect(fx.Directory())
        self.assertEqual(set(sections), set(ad.SECTION_IDS))
        for name in ad.SECTION_IDS:
            unread(sections, name)
            self.assertTrue(sections[name]["reason"], name)

    def test_an_empty_rootdse_and_an_empty_domain_head_are_not_a_description(self):
        root = collect(without(fx.forest(), lambda entry: entry["dn"] == ""))[0]
        self.assertIn("0 ta yozuv", unread(root, "AD-DIR-ROOT")["reason"])
        domain = collect(without(fx.forest(), lambda entry: entry["dn"] == fx.BASE))[0]
        self.assertIn("0 ta yozuv", unread(domain, "AD-DIR-DOMAIN")["reason"])
        self.assertNotIn("dnsName", details(domain, "AD-DIR-DOMAIN"))

    def test_two_answers_for_a_single_object_are_ambiguous_not_complete(self):
        directory = fx.forest()
        directory.add("", ["top"], defaultNamingContext=fx.BASE)
        sections = collect(directory)[0]
        unread(sections, "AD-DIR-ROOT")
        self.assertNotIn("dnsName", details(sections, "AD-DIR-ROOT"))

    def test_every_list_a_directory_always_has_is_not_read_when_it_comes_back_empty(self):
        cases = {
            "AD-DIR-USERS": lambda d: without(d, is_person),
            "AD-DIR-COMPUTERS": lambda d: without(d, is_computer),
            "AD-DIR-DCS": lambda d: without(d, is_dc),
            "AD-DIR-SITES": lambda d: without(d, lambda entry: classes(entry) & {"ntdsdsa", "site", "server"}),
            "AD-DIR-DELEGATION": lambda d: without(d, lambda entry: "organizationalunit" in classes(entry)),
            "AD-DIR-GROUPS": lambda d: without(d, lambda entry: "group" in classes(entry)),
            "AD-DIR-PARTITIONS": lambda d: without(d, lambda entry: "crossref" in classes(entry)),
        }
        for name, change in cases.items():
            with self.subTest(section=name):
                sections = collect(change(fx.forest()))[0]
                item = unread(sections, name)
                self.assertTrue(item["reason"])
                self.assertEqual(details(sections, name).get("total", details(sections, name).get("count", 0)), 0, name)

    def test_the_empty_answer_reason_is_in_plain_words(self):
        sections = collect(without(fx.forest(), is_person))[0]
        self.assertIn(NOT_READ, sections["AD-DIR-USERS"]["reason"])
        self.assertIn("«yo‘q» degani emas", sections["AD-DIR-USERS"]["reason"])

    def test_the_other_sections_are_still_read_when_one_is_empty(self):
        sections = collect(without(fx.forest(), is_person))[0]
        self.assertEqual(sections["AD-DIR-COMPUTERS"]["outcome"], "observed")
        self.assertEqual(sections["AD-DIR-DCS"]["outcome"], "observed")

    def test_trusts_are_empty_only_after_their_container_was_read(self):
        none = collect(fx.forest(trusts=False))[0]["AD-DIR-TRUSTS"]
        self.assertEqual((none["outcome"], none["evidence"]["details"]["count"], none["evidence"]["details"]["complete"]), ("observed", 0, True))
        nothing = collect(without(fx.forest(trusts=False), lambda entry: entry["dn"] == "CN=System," + fx.BASE))[0]
        self.assertIn("CN=System", unread(nothing, "AD-DIR-TRUSTS")["reason"])
        denied = collect(hook=lambda base, query, kwargs: fx.LDAPInsufficientAccessRightsResult() if base == "CN=System," + fx.BASE and "trustedDomain" not in query else None)[0]
        self.assertEqual(denied["AD-DIR-TRUSTS"]["outcome"], "permission_denied")
        self.assertFalse(details(denied, "AD-DIR-TRUSTS")["complete"])

    def test_domain_admins_and_administrators_are_never_empty_but_schema_admins_may_be(self):
        directory = fx.forest()
        for entry in directory.entries:
            entry["attrs"]["memberOf"] = [dn for dn in entry["attrs"].get("memberOf", []) if not dn.startswith("CN=Domain Admins,")]
        groups = {item["key"]: item for item in details(collect(directory)[0], "AD-DIR-PRIVILEGED")["groups"]}
        self.assertEqual((groups["domainAdmins"]["members"], groups["domainAdmins"]["complete"]), ([], False))
        self.assertIn("bo‘sh guruh deb olinmaydi", groups["domainAdmins"]["reason"])
        self.assertTrue(groups["schemaAdmins"]["complete"] and groups["groupPolicyCreatorOwners"]["complete"])
        self.assertEqual(groups["schemaAdmins"]["members"][0]["sam"], "Administrator")
        section = collect(directory)[0]["AD-DIR-PRIVILEGED"]
        self.assertEqual(section["outcome"], "not_checked")
        emptied = fx.forest()
        for entry in emptied.entries:
            entry["attrs"]["memberOf"] = [dn for dn in entry["attrs"].get("memberOf", []) if not dn.startswith("CN=Schema Admins,")]
        schema = {item["key"]: item for item in details(collect(emptied)[0], "AD-DIR-PRIVILEGED")["groups"]}["schemaAdmins"]
        self.assertEqual((schema["members"], schema["complete"]), ([], True))
        administrators = fx.forest()
        for entry in administrators.entries:
            entry["attrs"]["memberOf"] = [dn for dn in entry["attrs"].get("memberOf", []) if not dn.startswith("CN=Administrators,")]
        admin_group = {item["key"]: item for item in details(collect(administrators)[0], "AD-DIR-PRIVILEGED")["groups"]}["administrators"]
        self.assertEqual((admin_group["members"], admin_group["complete"]), ([], False))

    def test_a_directory_with_no_search_answer_at_all_leaves_a_neutral_audit(self):
        checks = collect_checks(fx.Directory())
        results, findings = run(checks, Knowledge())
        self.assertEqual(sorted(results), sorted(ac.CONTROL_IDS))
        self.assertEqual({item["outcome"] for item in results.values()}, {"not_checked"})
        self.assertEqual(findings, [])


class EmptyControlTests(unittest.TestCase):
    def test_no_control_passes_on_a_directory_without_users_computers_or_ous(self):
        # what is not read is not_checked; a weakness that the other list still shows (a flagged computer, a flagged user) stays a finding
        expected = {"users": {"AD-016": "not_checked", "AD-019": "not_checked", "AD-021": "not_checked", "AD-022": "not_checked", "AD-020": "finding"},
                    "computers": {"AD-017": "not_checked", "AD-022": "not_checked", "AD-019": "finding", "AD-020": "finding"},
                    "ous": {"AD-023": "not_checked"}}
        changes = {"users": is_person, "computers": is_computer, "ous": lambda entry: "organizationalunit" in classes(entry)}
        for label, change in changes.items():
            with self.subTest(missing=label):
                results, _findings = run(collect_checks(without(fx.forest(), change)), Knowledge())
                self.assertEqual({identifier: results[identifier]["outcome"] for identifier in expected[label]}, expected[label])
                for identifier in ("AD-016", "AD-017", "AD-019", "AD-020", "AD-021", "AD-022", "AD-023"):
                    self.assertNotEqual(results[identifier]["outcome"], "pass", identifier)
                self.assertEqual(sorted(results), sorted(ac.CONTROL_IDS))

    def test_the_probe_of_an_all_empty_answer_has_no_pass_and_no_exception(self):
        checks = collect_checks(fx.Directory())
        results, _findings = run(checks)
        self.assertEqual([identifier for identifier, item in results.items() if item["outcome"] == "pass"], [])
        summary = ac.ad_summary(checks)
        self.assertTrue(all(value is None for value in summary.values()), summary)

    def test_evidence_that_claims_to_be_complete_but_is_empty_is_still_not_a_pass(self):
        base = collect_checks()

        def empty(identifier):
            flags = {name: {"count": 0, "service": 0, "samples": []} for name in get(base, identifier)["evidence"]["details"]["flags"]}
            return alter(base, identifier, total=0, enabled=0, flags=flags)

        cases = {
            "AD-016": empty("AD-DIR-USERS"), "AD-017": empty("AD-DIR-COMPUTERS"), "AD-019": empty("AD-DIR-USERS"),
            "AD-022": empty("AD-DIR-USERS"), "AD-023": alter(base, "AD-DIR-DELEGATION", ous=0, delegations=[], delegationCount=0),
            "AD-020": alter(empty("AD-DIR-USERS"), "AD-DIR-COMPUTERS", total=0, enabled=0, flags={name: {"count": 0, "service": 0, "samples": []}
                                                                                                    for name in get(base, "AD-DIR-COMPUTERS")["evidence"]["details"]["flags"]}),
        }
        for identifier, checks in cases.items():
            with self.subTest(control=identifier):
                result = run(checks, Knowledge())[0][identifier]
                self.assertEqual(result["outcome"], "not_checked", identifier)
                self.assertNotIn("pass", result["outcome"])

    def test_all_accounts_disabled_is_an_observation_not_a_pass(self):
        base = collect_checks()
        users = copy.deepcopy(get(base, "AD-DIR-USERS")["evidence"]["details"])
        cases = {"AD-019": alter(base, "AD-DIR-USERS", enabled=0, flags={**users["flags"], "pwdNeverExpires": {"count": 0, "service": 0, "samples": []}}),
                 "AD-022": alter(alter(base, "AD-DIR-USERS", enabled=0, duplicates=[], duplicateCount=0, neverAgedAtLeast={key: 0 for key in users["neverAgedAtLeast"]}),
                                 "AD-DIR-COMPUTERS", duplicates=[], duplicateCount=0, neverAgedAtLeast={key: 0 for key in users["neverAgedAtLeast"]})}
        for identifier, checks in cases.items():
            result = run(checks, Knowledge())[0][identifier]
            self.assertEqual(result["outcome"], "observed", identifier)

    def test_an_empty_privileged_section_is_not_judged(self):
        base = collect_checks(without(fx.forest(), lambda entry: is_person(entry) and entry["attrs"].get("sAMAccountName") != "Administrator"))
        results, _ = run(base, Knowledge())
        self.assertNotEqual(results["AD-011"]["outcome"], "pass")
        groups = copy.deepcopy(get(collect_checks(), "AD-DIR-PRIVILEGED")["evidence"]["details"]["groups"])
        for group in groups:
            group["members"] = [member for member in group["members"] if member["kind"] == "group"]
        emptied = run(alter(collect_checks(), "AD-DIR-PRIVILEGED", groups=groups), Knowledge())[0]
        self.assertEqual(emptied["AD-011"]["outcome"], "not_checked")
        self.assertEqual(emptied["AD-024"]["outcome"], "not_checked")
        self.assertIn("a’zolar ko‘rinmayotgan", emptied["AD-011"]["reason"])


class EmptyPolicyTests(unittest.TestCase):
    def tampered(self, identifier, **details):
        shot = snapshot()
        proof = control(shot, identifier)["evidence"]
        proof["details"].update(details)
        rehash(proof)
        return shot

    def test_an_empty_user_list_never_passes_the_inactivity_policy(self):
        shot = judged(snapshot(without(quarantined(), is_person)), {"inactiveUserDays": 730, "inactiveComputerDays": 730})
        self.assertEqual(control(shot, "AD-016")["outcome"], "not_checked")
        self.assertEqual(control(shot, "AD-017")["outcome"], "pass")
        none = judged(snapshot(without(quarantined(), is_computer)), {"inactiveComputerDays": 730})
        self.assertEqual(control(none, "AD-017")["outcome"], "not_checked")

    def test_a_derived_result_without_enabled_accounts_is_not_a_pass(self):
        shot = judged(self.tampered("AD-016", enabled=0, unknown=0, agedAtLeast={"730": 0}), {"inactiveUserDays": 730})
        self.assertEqual(control(shot, "AD-016")["outcome"], "observed")
        self.assertIn("tekshiriladigan hisob yo‘q", control(shot, "AD-016")["reason"])
        self.assertEqual(policy_findings(shot), [])

    def test_no_privileged_admins_or_controllers_or_members_is_not_all_approved(self):
        shot = judged(self.tampered("AD-018", admins=[], enabledAdmins=0, unknownActivity=0), {"inactiveAdminDays": 90})
        self.assertEqual(control(shot, "AD-018")["outcome"], "observed")
        dcs = judged(self.tampered("AD-003", dcs=[], count=0), {"approvedDomainControllers": ["dc01"]})
        self.assertEqual(control(dcs, "AD-003")["outcome"], "observed")
        members = judged(self.tampered("AD-012", members=[], memberCount=0), {"approvedPrivileged": {"domainAdmins": ALL}})
        self.assertEqual(control(members, "AD-012")["outcome"], "observed")
        principals = judged(self.tampered("AD-011", principals=[], principalCount=0), {"approvedPrivileged": {"any": ALL}})
        self.assertEqual(control(principals, "AD-011")["outcome"], "observed")
        authority = judged(self.tampered("AD-024", principals=[], principalCount=0), {"approvedPrivileged": {"any": ALL}})
        self.assertEqual(control(authority, "AD-024")["outcome"], "observed")
        self.assertIn("imtiyozli hisob topilmadi", control(authority, "AD-024")["reason"])

    def test_an_empty_schema_admins_group_that_was_read_is_a_genuine_pass(self):
        directory = quarantined()
        for entry in directory.entries:
            entry["attrs"]["memberOf"] = [dn for dn in entry["attrs"].get("memberOf", []) if not dn.startswith("CN=Schema Admins,")]
        shot = judged(snapshot(directory), {"approvedPrivileged": {"schemaAdmins": []}})
        self.assertEqual(control(shot, "AD-014")["outcome"], "pass")
        self.assertIn("bo‘sh", control(shot, "AD-014")["reason"])


class SummaryTests(unittest.TestCase):
    def test_a_domain_section_without_a_dns_name_does_not_raise_and_costs_only_its_own_numbers(self):
        checks = collect_checks()
        item = get(checks, "AD-DIR-DOMAIN")
        item["evidence"]["details"].pop("dnsName")
        summary = ac.ad_summary(checks)
        self.assertIsNone(summary["domain"])
        self.assertEqual((summary["users"], summary["computers"], summary["domainControllers"]), (13, 7, 2))
        results, _findings = run(checks, Knowledge())
        self.assertEqual(sorted(results), sorted(ac.CONTROL_IDS))
        self.assertEqual(results["AD-001"]["outcome"], "not_checked")
        self.assertEqual(results["AD-004"]["outcome"], "pass")
        self.assertEqual(results["AD-019"]["outcome"], "finding")

    def test_a_damaged_section_blanks_its_own_fields_and_nothing_else(self):
        for identifier, key, value in (("AD-DIR-USERS", "total", "many"), ("AD-DIR-USERS", "enabled", -1), ("AD-DIR-DCS", "dcs", None), ("AD-DIR-SITES", "sites", "x"),
                                       ("AD-DIR-TRUSTS", "count", True), ("AD-DIR-GROUPS", "total", 1.5), ("AD-DIR-PRIVILEGED", "groups", [None, 3]),
                                       ("AD-DIR-ROOT", "rootDomainNamingContext", 7), ("AD-DIR-DOMAIN", "dnsName", 5)):
            with self.subTest(identifier=identifier, key=key):
                checks = alter(collect_checks(), identifier, **{key: value})
                summary = ac.ad_summary(checks)
                self.assertEqual(sorted(summary), sorted(ac.ad_summary(collect_checks())))
                self.assertEqual(summary["computers"], 7 if identifier != "AD-DIR-COMPUTERS" else None)

    def test_an_incomplete_or_wrongly_shaped_member_list_gives_unknown_not_a_guess(self):
        checks = collect_checks()
        groups = copy.deepcopy(get(checks, "AD-DIR-PRIVILEGED")["evidence"]["details"]["groups"])
        groups[0]["members"] = "oops"
        summary = ac.ad_summary(alter(checks, "AD-DIR-PRIVILEGED", groups=groups))
        self.assertIsNone(summary["privilegedAccounts"])
        self.assertIsNone(summary["privilegedGroups"])
        self.assertEqual(summary["users"], 13)


class SummaryFlowTests(FlowBase):
    def test_a_failing_summary_does_not_discard_the_device_or_its_controls(self):
        with patch("backend.arkon.engine.ad_summary", side_effect=KeyError("dnsName")):
            snapshot, device, _fixture = self.audit()
        checks = by_id(device)
        self.assertTrue(set(ac.CONTROL_IDS) <= set(checks))
        self.assertNotIn("ENGINE-HOST", checks)
        self.assertNotIn("activeDirectory", device["inventory"])
        self.assertEqual(checks["AD-004"]["outcome"], "pass")

    def test_an_empty_but_successful_directory_gives_not_checked_and_keeps_the_device(self):
        directory = without(fx.forest(), lambda entry: entry["dn"] in (fx.BASE,) or is_person(entry) or is_computer(entry) or "organizationalunit" in classes(entry))
        snapshot, device, _fixture = self.audit(directory)
        checks = by_id(device)
        self.assertNotIn("ENGINE-HOST", checks)
        self.assertTrue(set(ac.CONTROL_IDS) <= set(checks))
        for identifier in ("AD-006", "AD-016", "AD-017", "AD-019", "AD-020", "AD-022", "AD-023"):
            self.assertNotEqual(checks[identifier]["outcome"], "pass", identifier)
        self.assertEqual(checks["AD-DIR-DOMAIN"]["outcome"], "not_checked")
        self.assertEqual(checks["AD-DIR-USERS"]["outcome"], "not_checked")


if __name__ == "__main__":
    unittest.main()
