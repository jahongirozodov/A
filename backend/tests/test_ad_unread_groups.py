"""Privileged groups that were not read are never a pass (TZ section 7, 3.2, 14).

* An empty member list is "nothing there" only when the same read did return the members of a group that always has some (Domain Admins,
  Administrators). A read in which the membership search showed nothing at all leaves every group unread, so an approved list of ``[]`` for
  Enterprise Admins or Schema Admins cannot turn an unread directory into a pass (AD-012 ... AD-014).
* Groups of the forest root domain (Enterprise Admins, Schema Admins, Enterprise Key Admins) are not readable through a child domain's
  controller. The controls that depend on every privileged group (AD-011, AD-015, AD-018, AD-021, AD-024) never pass there; a violation
  found in the groups that were read is still a finding.
* A policy step that meets derived evidence of an unexpected shape gives the controls of the step no verdict instead of raising.
"""
from __future__ import annotations

import copy
import time
import unittest

import ldap3

from backend.arkon import ad_controls as ac
from backend.arkon import ad_directory as ad
from backend.arkon import ad_org_policy as policy_module
from backend.arkon.network import check, evidence
from backend.tests import ad_fixtures as fx
from backend.tests.test_ad_controls import Knowledge, alter, collect as collect_checks, get, run
from backend.tests.test_ad_directory import collect, details
from backend.tests.test_ad_groups_and_authority import groups_of, shot_of
from backend.tests.test_ad_org_policy import ALL, control, judged, policy_findings, quarantined, rehash, snapshot

ROOT = "DC=example,DC=test"
LISTS = {"domainAdmins": ALL, "enterpriseAdmins": ALL, "schemaAdmins": ALL, "builtin": ALL, "any": ALL}
EVERY_LIST = {"domainAdmins": [], "enterpriseAdmins": [], "schemaAdmins": [], "builtin": [], "any": []}
AGGREGATES = ("AD-011", "AD-015", "AD-018", "AD-021", "AD-024")


def child():
    """The lab forest as seen through a controller of a child domain: its forest root is another domain."""
    directory = quarantined()
    [entry for entry in directory.entries if entry["dn"] == ""][0]["attrs"]["rootDomainNamingContext"] = ROOT
    return directory


def without_membership(base, query, kwargs):
    """A directory whose account cannot see any group membership: every ``memberOf`` search comes back clean and empty."""
    return {"response": []} if "(memberOf=" in query else None


def checks_of(directory, hook=None):
    """The stored checks of a collection whose searches may be answered by ``hook`` (the shared helper cannot take one)."""
    raw, _queries = ad.collect_directory(fx.Connection(directory, hook), ldap3, "127.0.0.1", fx.BASE, lambda: True, time.monotonic() + 30, now=fx.NOW)
    return [check("AD-CONNECT", "LDAPS ulanishi", "observed", evidence("ldaps_connect", "127.0.0.1", {"tls": True}))] + raw


def plain_service_account(directory):
    """The lab forest where the service account holds no privileged group, so AD-021 can be a pass."""
    for entry in directory.entries:
        if entry["attrs"].get("sAMAccountName") == "svc-sql":
            entry["attrs"]["memberOf"] = []
    return directory


def group_findings(findings):
    return [item for item in findings if item["checkId"] in {"AD-012", "AD-013", "AD-014"}]


def findings_of(shot, identifier):
    """The policy findings written for one control."""
    return [item for item in policy_findings(shot) if item["evidence"]["details"].get("control") == identifier]


def tampered(identifier, **changes):
    shot = snapshot()
    proof = control(shot, identifier)["evidence"]
    proof["details"].update(changes)
    rehash(proof)
    return shot


class MembershipProofTests(unittest.TestCase):
    def test_a_read_that_showed_no_membership_at_all_leaves_every_group_unread(self):
        sections, _connection, _queries = collect(quarantined(), hook=without_membership)
        item = sections["AD-DIR-PRIVILEGED"]
        self.assertEqual((item["outcome"], details(sections, "AD-DIR-PRIVILEGED")["complete"], details(sections, "AD-DIR-PRIVILEGED")["membershipProven"]), ("not_checked", False, False))
        for key, group in groups_of(sections).items():
            if group["found"]:
                self.assertEqual((group["members"], group["complete"]), ([], False), key)
        self.assertIn("bo‘sh guruh deb olinmaydi", groups_of(sections)["enterpriseAdmins"]["reason"])
        self.assertIn("tasdiqlanmadi", groups_of(sections)["schemaAdmins"]["reason"])

    def test_an_approved_list_of_nobody_does_not_turn_an_unread_directory_into_a_pass(self):
        checks = checks_of(quarantined(), without_membership)
        results, findings = run(checks, Knowledge())
        for identifier in ("AD-012", "AD-013", "AD-014"):
            self.assertEqual(results[identifier]["outcome"], "not_checked", identifier)
        self.assertEqual(group_findings(findings), [])
        shot = judged(shot_of(checks), {"approvedPrivileged": EVERY_LIST})
        for identifier in ("AD-012", "AD-013", "AD-014") + AGGREGATES:
            self.assertNotEqual(control(shot, identifier)["outcome"], "pass", identifier)
        for identifier in ("AD-012", "AD-013", "AD-014"):
            self.assertEqual(control(shot, identifier)["outcome"], "not_checked", identifier)
        self.assertEqual(policy_findings(shot), [])

    def test_an_empty_group_is_a_genuine_pass_when_the_same_read_returned_members_elsewhere(self):
        directory = quarantined()
        for entry in directory.entries:
            entry["attrs"]["memberOf"] = [dn for dn in entry["attrs"].get("memberOf", []) if not dn.startswith("CN=Schema Admins,")]
        sections, _connection, _queries = collect(directory)
        self.assertIs(details(sections, "AD-DIR-PRIVILEGED")["membershipProven"], True)
        self.assertEqual((groups_of(sections)["schemaAdmins"]["members"], groups_of(sections)["schemaAdmins"]["complete"]), ([], True))
        shot = judged(snapshot(directory), {"approvedPrivileged": {"schemaAdmins": []}})
        self.assertEqual(control(shot, "AD-014")["outcome"], "pass")
        self.assertIs(control(shot, "AD-014")["evidence"]["details"]["membershipProven"], True)

    def test_the_proof_is_recomputed_from_the_stored_groups(self):
        groups = groups_of(collect(quarantined())[0])
        self.assertTrue(ad.membership_proven(list(groups.values())))
        self.assertTrue(ad.membership_proven([{"key": "administrators", "applicable": True, "found": True, "complete": True, "members": [{"sam": "a", "primary": True}, {"sam": "b"}]}]))
        for broken in ([], [None, 1, "x"], [{"key": "domainAdmins", "applicable": True, "found": True, "complete": True, "members": []}],
                       [{"key": "domainAdmins", "applicable": True, "found": True, "complete": False, "members": [{"sam": "a"}]}],
                       [{"key": "enterpriseAdmins", "applicable": True, "found": True, "complete": True, "members": [{"sam": "a"}]}],
                       [{"key": "domainAdmins", "applicable": False, "found": True, "complete": True, "members": [{"sam": "a"}]}],
                       [{"key": "domainAdmins", "applicable": True, "found": True, "complete": True, "members": "a"}],
                       [{"key": "domainAdmins", "applicable": True, "found": True, "complete": True, "members": [{"sam": "a", "primary": True}]}],
                       [{"key": "domainAdmins", "applicable": True, "found": True, "complete": True, "members": [None]}]):
            self.assertFalse(ad.membership_proven(broken), broken)

    def test_stored_evidence_that_claims_an_empty_complete_group_without_proof_is_not_judged(self):
        checks = collect_checks(quarantined())
        stored = copy.deepcopy(get(checks, "AD-DIR-PRIVILEGED")["evidence"]["details"]["groups"])
        for group in stored:
            if group["key"] in {"domainAdmins", "administrators", "enterpriseAdmins", "schemaAdmins"}:
                group.update(members=[], complete=True)
        claimed = alter(checks, "AD-DIR-PRIVILEGED", groups=stored, membershipProven=True)
        results, findings = run(claimed, Knowledge())
        for identifier in ("AD-012", "AD-013", "AD-014"):
            self.assertEqual(results[identifier]["outcome"], "not_checked", identifier)
            self.assertIn("tasdiqlanmagan", results[identifier]["reason"], identifier)
        self.assertEqual(group_findings(findings), [])
        # Domain Admins can never be empty, even when another group shows members.
        stored = copy.deepcopy(get(checks, "AD-DIR-PRIVILEGED")["evidence"]["details"]["groups"])
        [item for item in stored if item["key"] == "domainAdmins"][0].update(members=[], complete=True)
        results, _findings = run(alter(checks, "AD-DIR-PRIVILEGED", groups=stored), Knowledge())
        self.assertEqual(results["AD-012"]["outcome"], "not_checked")
        self.assertEqual(results["AD-013"]["outcome"], "observed")

    def test_the_policy_does_not_pass_a_group_whose_emptiness_was_not_proven(self):
        for proof in (False, "yes", None, 1):
            changes = {"members": [], "memberCount": 0, "membershipProven": proof}
            shot = judged(tampered("AD-013", **changes), {"approvedPrivileged": {"enterpriseAdmins": []}})
            self.assertEqual(control(shot, "AD-013")["outcome"], "observed", changes)
            self.assertIn("o‘tdi deb belgilanmadi", control(shot, "AD-013")["reason"])
            self.assertEqual(findings_of(shot, "AD-013"), [])
        proven = judged(tampered("AD-013", members=[], memberCount=0, membershipProven=True), {"approvedPrivileged": {"enterpriseAdmins": []}})
        self.assertEqual(control(proven, "AD-013")["outcome"], "pass")

    def test_a_group_control_needs_the_whole_privileged_section_read(self):
        hook = lambda base, query, kwargs: fx.LDAPInsufficientAccessRightsResult() if "DnsAdmins" in query else None
        sections, _connection, _queries = collect(quarantined(), hook=hook)
        self.assertFalse(details(sections, "AD-DIR-PRIVILEGED")["complete"])
        checks = checks_of(quarantined(), hook)
        shot = judged(shot_of(checks), {"approvedPrivileged": {"domainAdmins": ALL}})
        self.assertIs(control(shot, "AD-012")["evidence"]["details"]["sectionComplete"], False)
        self.assertEqual(control(shot, "AD-012")["outcome"], "observed")
        self.assertIn("to‘liq o‘qilmadi", control(shot, "AD-012")["reason"])
        whole = judged(snapshot(), {"approvedPrivileged": {"domainAdmins": ALL}})
        self.assertEqual(control(whole, "AD-012")["outcome"], "pass")
        # An unapproved member of the group that was read is still a finding.
        found = judged(shot_of(checks), {"approvedPrivileged": {"domainAdmins": ["Administrator"]}})
        self.assertEqual(control(found, "AD-012")["outcome"], "finding")


class ForestRootGroupTests(unittest.TestCase):
    def test_the_forest_root_groups_are_listed_as_not_readable_here_in_every_aggregate_control(self):
        results, _findings = run(collect_checks(child()), Knowledge())
        remote = ["Enterprise Admins", "Enterprise Key Admins", "Schema Admins"]
        for identifier in AGGREGATES:
            self.assertEqual(sorted(results[identifier]["evidence"]["details"]["notReadableHere"]), remote, identifier)
            self.assertIn("bu DC orqali o‘qilmaydigan guruhlar", results[identifier]["reason"], identifier)
            self.assertNotEqual(results[identifier]["outcome"], "pass", identifier)
        for identifier in ("AD-013", "AD-014"):
            self.assertEqual(results[identifier]["outcome"], "not_checked", identifier)

    def test_a_service_account_control_is_a_pass_in_the_root_domain_and_never_through_a_child_domain(self):
        results, _findings = run(collect_checks(plain_service_account(quarantined())), Knowledge())
        self.assertEqual(results["AD-021"]["outcome"], "pass")
        directory = plain_service_account(child())
        results, _findings = run(collect_checks(directory), Knowledge())
        self.assertEqual(results["AD-021"]["outcome"], "observed")
        self.assertIn("o‘tdi deb belgilanmadi", results["AD-021"]["reason"])
        shot = judged(shot_of(collect_checks(directory)), {"approvedPrivileged": {"any": ALL}})
        self.assertEqual(control(shot, "AD-021")["outcome"], "observed")

    def test_no_aggregate_policy_control_passes_through_a_child_domain_even_with_every_list_approved(self):
        rules = {"approvedPrivileged": LISTS, "inactiveAdminDays": 730, "approvedDelegates": ["Helpdesk"], "maxPrivilegedAccounts": 50}
        root = judged(snapshot(), rules)
        for identifier in AGGREGATES:
            self.assertEqual(control(root, identifier)["outcome"], "pass", identifier)  # the same lists do pass where every group was read
        shot = judged(shot_of(collect_checks(child())), rules)
        for identifier in AGGREGATES:
            self.assertEqual(control(shot, identifier)["outcome"], "observed", identifier)
            self.assertIn("o‘tdi deb belgilanmadi", control(shot, identifier)["reason"].lower(), identifier)
        self.assertEqual(policy_findings(shot), [])
        self.assertEqual(control(shot, "AD-012")["outcome"], "pass")  # the group of this domain was read in full
        for identifier in ("AD-013", "AD-014"):
            self.assertEqual(control(shot, identifier)["outcome"], "not_checked", identifier)

    def test_a_violation_in_the_groups_that_were_read_is_still_a_finding(self):
        rules = {"approvedPrivileged": {"any": [name for name in ALL if name != "bob.ops"]}, "inactiveAdminDays": 90, "maxPrivilegedAccounts": 2}
        shot = judged(shot_of(collect_checks(child())), rules)
        self.assertEqual(control(shot, "AD-011")["outcome"], "finding")
        self.assertIn("bob.ops", control(shot, "AD-011")["reason"])
        self.assertIn("o‘qilmagani yoki bu DC orqali o‘qib bo‘lmagani", control(shot, "AD-011")["reason"])
        self.assertEqual(control(shot, "AD-018")["outcome"], "finding")  # stale.admin has not logged on for 120 days
        self.assertEqual(control(shot, "AD-015")["outcome"], "finding")
        self.assertIn("bob.ops", control(shot, "AD-015")["reason"])
        self.assertEqual(control(shot, "AD-024")["outcome"], "finding")
        self.assertTrue(policy_findings(shot, "AD-POLICY-EXCESS-ADMIN") and policy_findings(shot, "AD-POLICY-INACTIVE-ADMINS"))

    def test_a_leftover_candidate_is_not_named_while_a_group_that_may_hold_the_account_was_not_read(self):
        root = run(collect_checks(quarantined()), Knowledge())[0]["AD-011"]["evidence"]["details"]
        self.assertEqual(root["orphanedAdminCount"], [])
        remote = run(collect_checks(child()), Knowledge())[0]["AD-011"]["evidence"]["details"]
        self.assertIsNone(remote["orphanedAdminCount"])
        self.assertIsNone(remote["orphanedAdminCountTotal"])

    def test_the_panel_figure_for_privileged_accounts_is_unknown_when_a_group_of_the_forest_root_was_not_read(self):
        root = ac.ad_summary(collect_checks(quarantined()))
        self.assertEqual(root["privilegedAccounts"], len(ALL))
        remote = ac.ad_summary(collect_checks(child()))
        self.assertIsNone(remote["privilegedAccounts"])
        self.assertTrue(remote["privilegedGroups"])  # the groups that were read are still listed with their own counts
        self.assertNotIn("Enterprise Admins", [row["label"] for row in remote["privilegedGroups"]])

    def test_a_remote_list_of_the_wrong_shape_is_an_unread_group_not_an_empty_one(self):
        for value in ("Enterprise Admins", {"x": 1}, 1, True):
            shot = judged(tampered("AD-015", notReadableHere=value), {"approvedPrivileged": LISTS})
            self.assertEqual(control(shot, "AD-015")["outcome"], "observed", value)
        clean = judged(tampered("AD-015", notReadableHere=[]), {"approvedPrivileged": LISTS})
        self.assertEqual(control(clean, "AD-015")["outcome"], "pass")


class PolicyStepGuardTests(unittest.TestCase):
    RULES = {"approvedPrivileged": LISTS, "approvedDelegates": ["Helpdesk"], "inactiveUserDays": 90, "inactiveAdminDays": 90, "maxPrivilegedAccounts": 50}

    def judged_with(self, identifier, **changes):
        shot = tampered(identifier, **changes)
        return judged(shot, self.RULES)

    def test_evidence_of_an_unexpected_shape_gives_no_verdict_and_no_exception(self):
        cases = (("AD-016", {"oldest": 5}), ("AD-016", {"oldest": None}), ("AD-023", {"delegations": [None], "delegationCount": 1}),
                 ("AD-011", {"principals": [None], "principalCount": 1}), ("AD-015", {"chains": [1], "chainCount": 1}),
                 ("AD-012", {"members": [None], "memberCount": 1}), ("AD-018", {"admins": [None], "enabledAdmins": 1}),
                 ("AD-024", {"principals": [None], "principalCount": 1}), ("AD-021", {"privileged": [None], "privilegedCount": 1}))
        for identifier, changes in cases:
            with self.subTest(identifier=identifier, changes=changes):
                shot = self.judged_with(identifier, **changes)
                self.assertEqual(control(shot, identifier)["outcome"], "not_checked")
                self.assertIn("kutilganidan farq qiladi", control(shot, identifier)["reason"])
                self.assertNotIn("policyCriterion", control(shot, identifier))
                self.assertEqual(findings_of(shot, identifier), [])
                self.assertEqual(control(shot, "AD-002")["outcome"], "observed")  # the other controls are left alone

    def test_the_other_steps_still_run_when_one_step_fails(self):
        shot = judged(tampered("AD-011", principals=[None], principalCount=1), {**self.RULES, "minDomainLevel": 7, "inactiveUserDays": 730})
        self.assertEqual(control(shot, "AD-011")["outcome"], "not_checked")
        self.assertEqual(control(shot, "AD-002")["outcome"], "pass")
        self.assertEqual(control(shot, "AD-016")["outcome"], "pass")

    def test_a_finding_added_by_a_step_that_then_fails_is_taken_back(self):
        shot = snapshot()
        device = shot["devices"][0]
        item = control(shot, "AD-015")
        before = (len(shot["findings"]), len(device["findings"]))

        def failing(snapshot_, device_, *_rest):
            snapshot_["findings"].append({"checkId": "AD-POLICY-X"})
            device_["findings"].append({"checkId": "AD-POLICY-X"})
            raise KeyError("shape")

        policy_module._safely(shot, device, ("AD-015",), failing, shot, device)
        self.assertEqual((len(shot["findings"]), len(device["findings"])), before)
        self.assertEqual((item["outcome"], item["status"]), ("not_checked", "not_checked"))
        self.assertNotIn("policyCriterion", item)

    def test_a_step_that_fails_on_something_else_than_a_shape_error_is_not_hidden(self):
        shot = snapshot()
        with self.assertRaises(RuntimeError):
            policy_module._safely(shot, shot["devices"][0], ("AD-015",), lambda: (_ for _ in ()).throw(RuntimeError("bug")))


class ControlTextTests(unittest.TestCase):
    def test_the_note_names_unread_and_remote_groups_separately(self):
        text = ac._open_note(["DnsAdmins"], ["Schema Admins"])
        self.assertIn("To‘liq o‘qilmagan guruhlar", text)
        self.assertIn("DnsAdmins", text)
        self.assertIn("Forest ildiz domenida", text)
        self.assertIn("Schema Admins", text)
        self.assertEqual(ac._open_note([], []), "")
        self.assertNotIn("Forest ildiz", ac._open_note(["DnsAdmins"]))


if __name__ == "__main__":
    unittest.main()
