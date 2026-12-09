"""Review fixes for AD-001 ... AD-024: the supplementary privileged groups, the approved-delegate comparison, and the limits that must show.

* DnsAdmins, Key Admins and Enterprise Key Admins are read like the other privileged groups. A group the directory does not return, or
  that was denied, keeps every control that covers privileged accounts from passing.
* AD-024 never passes while the policy's delegate list was not compared with a delegation that was actually read.
* Replication per naming context, duplicate tracking, delegation to a domain controller service and inbound-only trusts.
"""
from __future__ import annotations

import copy
import unittest
from unittest.mock import patch

from backend.arkon import ad_controls as ac
from backend.arkon import ad_directory as ad
from backend.arkon import ad_values as v
from backend.tests import ad_fixtures as fx
from backend.tests.test_ad_controls import Knowledge, TODAY, alter, collect as collect_checks, get, run
from backend.tests.test_ad_directory import collect, details
from backend.tests.test_ad_org_policy import ALL, control, judged, policy_findings, quarantined, snapshot

DNS_DN, KEY_DN, EKEY_DN = (f"CN={name},CN=Users,{fx.BASE}" for name in ("DnsAdmins", "Key Admins", "Enterprise Key Admins"))
EXTRA = ["DnsAdmins", "Key Admins", "Enterprise Key Admins"]


def with_members(**flags):
    directory = quarantined() if flags.pop("quarantine", True) else fx.forest()
    fx.add_user(directory, "dns.op", 1200, groups=[DNS_DN], displayName="DNS Operator")
    fx.add_user(directory, "key.op", 1201, groups=[KEY_DN], displayName="Key Operator")
    fx.add_user(directory, "ekey.op", 1202, groups=[EKEY_DN], displayName="Enterprise Key Operator")
    return directory


def shot_of(checks):
    derived, findings = ac.ad_checks("127.0.0.1", checks, Knowledge(), TODAY)
    device = {"id": "dev-1", "ip": "127.0.0.1", "name": "DC01", "checks": checks + derived, "findings": list(findings)}
    return {"source": "network", "demo": False, "devices": [device], "findings": list(findings)}


def groups_of(sections):
    return {item["key"]: item for item in details(sections, "AD-DIR-PRIVILEGED")["groups"]}


def clean(directory=None):
    """The lab forest without the weaknesses that make AD-019, AD-020, AD-022 a finding, so that a pass is reachable."""
    directory = directory or fx.forest()
    directory.entries = [entry for entry in directory.entries if entry["attrs"].get("sAMAccountName") not in {"noreq", "roast", "deleg", "never.user", "alice.k", "OLDSRV$", "APP01$", "RBCD01$"}]
    for entry in directory.entries:
        if entry["attrs"].get("sAMAccountName") in {"Administrator", "svc-sql"}:
            entry["attrs"]["userAccountControl"] = 512
    return directory


class SupplementaryGroupTests(unittest.TestCase):
    def test_the_three_groups_are_read_with_their_members_and_looked_up_by_name_or_rid(self):
        directory = with_members()
        sections, connection, _queries = collect(directory)
        groups = groups_of(sections)
        self.assertEqual([groups[key]["label"] for key in ("dnsAdmins", "keyAdmins", "enterpriseKeyAdmins")], EXTRA)
        for key, member in (("dnsAdmins", "dns.op"), ("keyAdmins", "key.op"), ("enterpriseKeyAdmins", "ekey.op")):
            self.assertTrue(groups[key]["complete"] and groups[key]["found"], key)
            self.assertEqual([item["sam"] for item in groups[key]["members"]], [member], key)
        queries = [query for _base, query, _options in connection.calls]
        self.assertTrue([query for query in queries if "(sAMAccountName=DnsAdmins)" in query])
        self.assertTrue([query for query in queries if v.sid_filter(f"{fx.DOMAIN_SID}-526") in query])
        self.assertTrue([query for query in queries if v.sid_filter(f"{fx.DOMAIN_SID}-527") in query])
        self.assertEqual(details(sections, "AD-DIR-PRIVILEGED")["absent"], [])
        self.assertEqual(sections["AD-DIR-PRIVILEGED"]["outcome"], "observed")

    def test_an_account_whose_primary_group_is_key_admins_is_a_member(self):
        directory = fx.forest()
        fx.add_user(directory, "primary.key", 1210, primaryGroupID=526)
        group = groups_of(collect(directory)[0])["keyAdmins"]
        self.assertEqual([(item["sam"], item["primary"]) for item in group["members"]], [("primary.key", True)])

    def test_ad_011_counts_their_members_and_the_policy_compares_them(self):
        shot = snapshot(with_members())
        principals = {item["sam"]: item for item in control(shot, "AD-011")["evidence"]["details"]["principals"]}
        self.assertEqual({name: [g["label"] for g in principals[name]["groups"]] for name in ("dns.op", "key.op", "ekey.op")},
                         {"dns.op": ["DnsAdmins"], "key.op": ["Key Admins"], "ekey.op": ["Enterprise Key Admins"]})
        self.assertEqual(control(shot, "AD-011")["evidence"]["details"]["principalCount"], 8)
        short = judged(snapshot(with_members()), {"approvedPrivileged": {"any": ALL}})
        self.assertEqual(control(short, "AD-011")["outcome"], "finding")
        for name, label in (("dns.op", "DnsAdmins"), ("key.op", "Key Admins"), ("ekey.op", "Enterprise Key Admins")):
            self.assertIn(f"{name} ({label})", control(short, "AD-011")["reason"])
        full = judged(snapshot(with_members()), {"approvedPrivileged": {"any": ALL + ["dns.op", "key.op", "ekey.op"]}})
        self.assertEqual(control(full, "AD-011")["outcome"], "pass")
        self.assertEqual(policy_findings(full), [])

    def test_only_the_any_list_covers_the_supplementary_groups(self):
        builtin = judged(snapshot(with_members()), {"approvedPrivileged": {"domainAdmins": ALL, "builtin": ALL + ["dns.op", "key.op", "ekey.op"]}})
        self.assertEqual(control(builtin, "AD-011")["outcome"], "observed")
        self.assertIn("faqat ba’zi guruhlar", control(builtin, "AD-011")["reason"])

    def test_nested_membership_of_a_supplementary_group_is_compared_with_the_any_list_only(self):
        def nested():
            directory = with_members()
            fx.add_group(directory, "Dns-Ops", f"{fx.DOMAIN_SID}-2300", groups=[DNS_DN])
            fx.add_user(directory, "nested.dns", 1300, groups=[f"CN=Dns-Ops,CN=Users,{fx.BASE}"], displayName="Nested DNS")
            return directory
        chain = [item for item in control(snapshot(nested()), "AD-015")["evidence"]["details"]["chains"] if item["account"] == "nested.dns"]
        self.assertEqual([item["chain"] for item in chain], [["nested.dns", "Dns-Ops", "DnsAdmins"]])
        lists = {"domainAdmins": ALL, "enterpriseAdmins": ALL, "schemaAdmins": ALL}
        builtin = judged(snapshot(nested()), {"approvedPrivileged": {**lists, "builtin": ALL + ["nested.dns"]}})
        self.assertEqual(control(builtin, "AD-015")["outcome"], "observed")
        approved = judged(snapshot(nested()), {"approvedPrivileged": {**lists, "builtin": ALL, "any": ["nested.dns"]}})
        self.assertEqual(control(approved, "AD-015")["outcome"], "pass")
        other = judged(snapshot(nested()), {"approvedPrivileged": {**lists, "builtin": ALL, "any": ["someone.else"]}})
        self.assertEqual(control(other, "AD-015")["outcome"], "finding")
        self.assertIn("nested.dns", control(other, "AD-015")["reason"])

    def test_a_group_the_directory_does_not_return_is_never_a_pass_anywhere(self):
        sections, _connection, _queries = collect(quarantined_without_extra())
        self.assertEqual(sections["AD-DIR-PRIVILEGED"]["outcome"], "observed")
        self.assertEqual(details(sections, "AD-DIR-PRIVILEGED")["absent"], EXTRA)
        groups = groups_of(sections)
        for key in ("dnsAdmins", "keyAdmins", "enterpriseKeyAdmins"):
            self.assertEqual((groups[key]["found"], groups[key]["complete"], groups[key]["absent"]), (False, False, True), key)
        shot = snapshot(quarantined_without_extra())
        self.assertEqual(control(shot, "AD-011")["evidence"]["details"]["unreadGroups"], EXTRA)
        self.assertIn("DnsAdmins", control(shot, "AD-011")["reason"])
        rules = {"approvedPrivileged": {"any": ALL}, "inactiveAdminDays": 730, "approvedDelegates": ["Helpdesk"]}
        after = judged(snapshot(quarantined_without_extra()), rules)
        for identifier in ("AD-011", "AD-015", "AD-018", "AD-021", "AD-024"):
            self.assertEqual(control(after, identifier)["outcome"], "observed", identifier)
            self.assertNotEqual(control(after, identifier)["outcome"], "pass", identifier)
        self.assertEqual(control(after, "AD-012")["outcome"], "pass")  # the groups that were read keep their own verdict
        self.assertEqual(policy_findings(after), [])

    def test_the_other_privileged_controls_keep_working_when_a_supplementary_group_is_absent(self):
        results, _findings = run(collect_checks(quarantined_without_extra()), Knowledge())
        for identifier in ("AD-012", "AD-013", "AD-014", "AD-015", "AD-018", "AD-021", "AD-024"):
            self.assertEqual(results[identifier]["outcome"], "observed", identifier)
        self.assertEqual(results["AD-011"]["outcome"], "observed")
        self.assertIn("DnsAdmins", results["AD-011"]["reason"])

    def test_a_denied_lookup_of_one_group_makes_the_section_unread_and_nothing_passes_on_it(self):
        hook = lambda base, query, kwargs: fx.LDAPInsufficientAccessRightsResult() if "DnsAdmins" in query else None
        sections, _connection, _queries = collect(quarantined(), hook=hook)
        item = sections["AD-DIR-PRIVILEGED"]
        self.assertEqual(item["outcome"], "permission_denied")
        self.assertFalse(details(sections, "AD-DIR-PRIVILEGED")["complete"])
        self.assertEqual(groups_of(sections)["dnsAdmins"]["absent"], False)
        checks = collect_checks(quarantined())
        denied = copy.deepcopy(checks)
        proof = get(denied, "AD-DIR-PRIVILEGED")
        proof["outcome"] = proof["status"] = "permission_denied"
        proof["evidence"]["details"]["complete"] = False
        proof["evidence"]["details"]["groups"][9].update(complete=False, found=False, outcome="permission_denied", members=[])
        results, _ = run(denied, Knowledge())
        for identifier in ("AD-018", "AD-021", "AD-024"):
            self.assertEqual(results[identifier]["outcome"], "permission_denied", identifier)
        self.assertEqual(results["AD-015"]["outcome"], "observed")
        self.assertIn("to‘liq o‘qilmadi", results["AD-015"]["reason"])
        self.assertEqual(results["AD-011"]["outcome"], "observed")
        shot = judged(shot_of(denied), {"approvedPrivileged": {"any": ALL}, "maxPrivilegedAccounts": 20})
        self.assertEqual(control(shot, "AD-011")["outcome"], "observed")

    def test_a_truncated_member_read_of_a_supplementary_group_is_not_complete(self):
        directory = with_members()
        sections, _connection, _queries = collect(directory, hook=lambda base, query, kwargs: {"response": [{"type": "searchResRef", "uri": ["ldap://elsewhere"]}]}
                                                  if "memberOf=CN=Key Admins" in query.replace("\\2c", ",") or "memberOf=CN=Key Admins" in query else None)
        group = groups_of(sections)["keyAdmins"]
        self.assertFalse(group["complete"])
        self.assertEqual(sections["AD-DIR-PRIVILEGED"]["outcome"], "not_checked")

    def test_groups_of_the_forest_root_are_not_read_through_a_child_domain(self):
        directory = fx.forest()
        [entry for entry in directory.entries if entry["dn"] == ""][0]["attrs"]["rootDomainNamingContext"] = "DC=example,DC=test"
        groups = groups_of(collect(directory)[0])
        self.assertFalse(groups["enterpriseKeyAdmins"]["applicable"])
        self.assertTrue(groups["keyAdmins"]["applicable"] and groups["dnsAdmins"]["applicable"])
        results, _ = run(collect_checks(directory), Knowledge())
        self.assertEqual(sorted(results["AD-011"]["evidence"]["details"]["notReadableHere"]), ["Enterprise Admins", "Enterprise Key Admins", "Schema Admins"])
        self.assertIn("bu DC orqali o‘qilmaydigan guruhlar", results["AD-011"]["reason"])


def quarantined_without_extra():
    directory = quarantined()
    directory.entries = [entry for entry in directory.entries if entry["attrs"].get("sAMAccountName") not in EXTRA]
    return directory


class ApprovedDelegateTests(unittest.TestCase):
    RULES = {"approvedPrivileged": {"any": ALL}, "approvedDelegates": ["Helpdesk"]}

    def unread_delegation(self, how):
        checks = collect_checks(quarantined())
        if how == "denied":
            return alter(checks, "AD-DIR-DELEGATION", outcome="permission_denied", complete=False)
        if how == "truncated":
            return alter(checks, "AD-DIR-DELEGATION", outcome="not_checked", complete=False)
        return alter(checks, "AD-DIR-DELEGATION", outcome="error", complete=False)

    def test_a_configured_delegate_list_is_never_passed_without_a_delegation_that_was_read(self):
        read = judged(shot_of(collect_checks(quarantined())), self.RULES)
        self.assertEqual(control(read, "AD-024")["outcome"], "pass")
        for how in ("denied", "truncated", "error"):
            with self.subTest(delegation=how):
                shot = judged(shot_of(self.unread_delegation(how)), self.RULES)
                item = control(shot, "AD-024")
                self.assertEqual(item["outcome"], "observed")
                self.assertIn("OU delegatsiyalari o‘qilmadi", item["reason"])
                self.assertEqual(item["evidence"]["details"]["delegationRead"], False)
                self.assertEqual(policy_findings(shot), [])

    def test_without_a_delegate_list_the_delegation_is_not_part_of_the_comparison(self):
        shot = judged(shot_of(self.unread_delegation("denied")), {"approvedPrivileged": {"any": ALL}})
        self.assertEqual(control(shot, "AD-024")["outcome"], "pass")
        self.assertNotIn("OU delegatsiyalari", control(shot, "AD-024")["reason"])

    def test_an_unapproved_account_is_still_a_finding_when_the_delegation_was_not_read(self):
        shot = judged(shot_of(self.unread_delegation("denied")), {"approvedPrivileged": {"any": ALL[:-1]}, "approvedDelegates": ["Helpdesk"]})
        self.assertEqual(control(shot, "AD-024")["outcome"], "finding")
        self.assertIn("bob.ops", control(shot, "AD-024")["reason"])

    def test_a_delegate_list_that_disagrees_with_its_count_is_not_a_pass(self):
        shot = shot_of(collect_checks(quarantined()))
        proof = control(shot, "AD-024")["evidence"]
        proof["details"]["delegationCount"] = 5
        from backend.tests.test_ad_org_policy import rehash
        rehash(proof)
        self.assertEqual(control(judged(shot, self.RULES), "AD-024")["outcome"], "observed")

    def test_only_a_delegate_list_without_account_list_is_not_a_pass(self):
        shot = judged(shot_of(collect_checks(quarantined())), {"approvedDelegates": ["Helpdesk"]})
        self.assertEqual(control(shot, "AD-024")["outcome"], "observed")


class ReplicationContextTests(unittest.TestCase):
    def strip(self, dn):
        directory = fx.forest()
        [entry for entry in directory.entries if entry["dn"] == dn][0]["attrs"].pop("msDS-NCReplInboundNeighbors")
        return directory

    def test_a_naming_context_without_partners_is_not_a_clean_replication(self):
        base = run(collect_checks(), Knowledge())[0]["AD-007"]
        self.assertEqual(base["outcome"], "pass")
        for dn, word in ((fx.BASE, "domen"), (fx.CONFIG, "konfiguratsiya"), (fx.SCHEMA, "sxema")):
            with self.subTest(context=word):
                checks = collect_checks(self.strip(dn))
                result = run(checks, Knowledge())[0]["AD-007"]
                self.assertEqual(result["outcome"], "observed")
                self.assertIn(word, result["reason"])
                self.assertIn("o‘tdi deb belgilanmadi", result["reason"])
                self.assertEqual(result["evidence"]["details"]["silentContexts"], [{fx.BASE: "domain", fx.CONFIG: "configuration", fx.SCHEMA: "schema"}[dn]])

    def test_a_failure_is_still_a_finding_when_a_context_is_silent(self):
        directory = self.strip(fx.CONFIG)
        [entry for entry in directory.entries if entry["dn"] == fx.BASE][0]["attrs"]["msDS-NCReplInboundNeighbors"] = [fx.neighbor_xml(fx.BASE, "CN=NTDS Settings,CN=DC02,CN=Servers,CN=Branch,CN=Sites," + fx.CONFIG, failures=4, result=8453)]
        self.assertEqual(run(collect_checks(directory), Knowledge())[0]["AD-007"]["outcome"], "finding")

    def test_the_collector_records_the_partners_of_each_context(self):
        self.assertEqual(details(collect()[0], "AD-DIR-REPLICATION")["contexts"], {"domain": 1, "configuration": 1, "schema": 1})
        self.assertEqual(details(collect(self.strip(fx.CONFIG))[0], "AD-DIR-REPLICATION")["contexts"], {"domain": 1, "configuration": 0, "schema": 1})


class DuplicateTrackingTests(unittest.TestCase):
    def test_the_lab_forest_without_weaknesses_can_pass(self):
        results, _ = run(collect_checks(clean()), Knowledge())
        self.assertEqual({identifier: results[identifier]["outcome"] for identifier in ("AD-019", "AD-020", "AD-022")}, {"AD-019": "pass", "AD-020": "pass", "AD-022": "pass"})

    def test_a_full_duplicate_table_is_stated_and_never_a_pass(self):
        with patch.object(ad, "DUPLICATE_KEYS", 5):
            sections, _connection, _queries = collect(clean())
            self.assertTrue(details(sections, "AD-DIR-USERS")["duplicatesCapped"])
            results, _ = run(collect_checks(clean()), Knowledge())
        result = results["AD-022"]
        self.assertEqual(result["outcome"], "observed")
        self.assertIn("kuzatish chegarasiga yetildi", result["reason"])
        self.assertTrue(result["evidence"]["details"]["duplicateTrackingCapped"])

    def test_found_duplicates_stay_tentative_and_say_the_list_may_be_longer(self):
        with patch.object(ad, "DUPLICATE_KEYS", 5):
            results, _ = run(collect_checks(), Knowledge())
        self.assertEqual(results["AD-022"]["outcome"], "tentative")
        self.assertIn("kuzatish chegarasiga yetildi", results["AD-022"]["reason"])

    def test_the_cap_is_not_reported_when_it_was_not_reached(self):
        self.assertFalse(details(collect(clean())[0], "AD-DIR-USERS")["duplicatesCapped"])
        self.assertNotIn("kuzatish chegarasiga yetildi", run(collect_checks(), Knowledge())[0]["AD-022"]["reason"])


class DomainControllerDelegationTests(unittest.TestCase):
    def add_delegating(self, directory, name, rid, *targets):
        fx.add_computer(directory, name, rid, **{"msDS-AllowedToDelegateTo": list(targets)})

    def test_delegation_to_a_domain_controller_service_is_a_finding_for_every_account_not_a_sample(self):
        directory = clean()
        for index in range(ad.SAMPLE + 12):
            self.add_delegating(directory, f"DELEG{index:02d}", 3000 + index, f"ldap/dc01.corp.example.test/corp.example.test", "cifs/file01.corp.example.test")
        sections = collect(directory)[0]
        flag = details(sections, "AD-DIR-COMPUTERS")["flags"]["constrainedToDc"]
        self.assertEqual((flag["count"], len(flag["samples"])), (ad.SAMPLE + 12, ad.SAMPLE))
        results, findings = run(collect_checks(directory), Knowledge())
        self.assertEqual(results["AD-020"]["outcome"], "finding")
        self.assertEqual(results["AD-020"]["evidence"]["details"]["counts"]["constrainedToDc"], ad.SAMPLE + 12)
        self.assertIn(f"{ad.SAMPLE + 12} ta kompyuter: cheklangan delegatsiya domen kontrolleri", results["AD-020"]["reason"])
        self.assertIn("AD-020", [item["checkId"] for item in findings])

    def test_delegation_to_other_servers_is_an_observation_and_the_check_is_complete(self):
        directory = clean()
        self.add_delegating(directory, "APP02", 3100, "cifs/file01.corp.example.test", "http/dc01-backup.corp.example.test")
        results, _ = run(collect_checks(directory), Knowledge())
        self.assertEqual(results["AD-020"]["outcome"], "pass")
        self.assertIn("kontroller nomlari bilan solishtirildi", results["AD-020"]["reason"])
        self.assertEqual(results["AD-020"]["evidence"]["details"]["dcDelegationNotFullyChecked"], [])

    def test_a_target_list_longer_than_the_part_kept_is_not_fully_checked(self):
        directory = clean()
        self.add_delegating(directory, "WIDE01", 3200, *[f"cifs/srv{index}.corp.example.test" for index in range(60)])
        sections = collect(directory)[0]
        self.assertEqual(details(sections, "AD-DIR-COMPUTERS")["targetsTruncated"], 1)
        result = run(collect_checks(directory), Knowledge())[0]["AD-020"]
        self.assertEqual(result["outcome"], "observed")
        self.assertIn("to‘liq tekshirilmadi", result["reason"])

    def test_without_the_controller_list_the_delegation_to_them_is_unknown(self):
        hook = lambda base, query, kwargs: fx.LDAPInsufficientAccessRightsResult() if "userAccountControl:1.2.840.113556.1.4.803:=8192" in query else None
        sections = collect(clean(), hook=hook)[0]
        self.assertEqual(sections["AD-DIR-DCS"]["outcome"], "permission_denied")
        self.assertFalse(details(sections, "AD-DIR-COMPUTERS")["dcHostsKnown"])
        directory = clean()
        result = run(collect_checks(directory), Knowledge())[0]["AD-020"]
        self.assertEqual(result["outcome"], "pass")
        checks = alter(collect_checks(directory), "AD-DIR-COMPUTERS", dcHostsKnown=False)
        unknown = run(checks, Knowledge())[0]["AD-020"]
        self.assertEqual(unknown["outcome"], "observed")
        self.assertEqual(unknown["evidence"]["details"]["dcDelegationNotFullyChecked"], ["kompyuter"])

    def test_the_host_of_a_service_principal_name(self):
        self.assertEqual(ad.spn_host("ldap/DC01.corp.example.test/corp.example.test"), "dc01")
        self.assertEqual(ad.spn_host("cifs/dc01:445"), "dc01")
        self.assertEqual(ad.spn_host("host/DC02"), "dc02")
        for bad in ("", "nohost", "cifs/", None):
            self.assertIsNone(ad.spn_host(bad))


class TrustDirectionTests(unittest.TestCase):
    def trust(self, direction, attributes=0):
        directory = fx.forest(trusts=False)
        directory.add(f"CN=ext.test,CN=System,{fx.BASE}", ["trustedDomain"], trustPartner="ext.test", flatName="EXT", trustDirection=direction, trustType=2,
                      trustAttributes=attributes, securityIdentifier="S-1-5-21-700-701-702", whenChanged=fx.when(10))
        return run(collect_checks(directory), Knowledge())[0]["AD-006"]

    def test_sid_filtering_is_judged_only_where_foreign_accounts_come_in(self):
        for direction, outcome in ((2, "finding"), (3, "finding"), (1, "observed")):
            with self.subTest(direction=direction):
                result = self.trust(direction)
                self.assertEqual(result["outcome"], outcome)
                row = result["evidence"]["details"]["trusts"][0]
                self.assertIs(row["sidFiltering"], False if direction != 1 else None)
        self.assertEqual(self.trust(2, attributes=4)["outcome"], "observed")

    def test_a_disabled_trust_is_not_judged(self):
        self.assertEqual(self.trust(0)["outcome"], "observed")


if __name__ == "__main__":
    unittest.main()
