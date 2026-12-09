"""The read-only directory collection: what is requested, what is stored, and what happens when a read is denied, truncated or damaged."""
from __future__ import annotations

import json
import time
import unittest

import ldap3

from backend.arkon import ad_directory as ad
from backend.arkon import ad_reader
from backend.tests import ad_fixtures as fx


def collect(directory=None, hook=None, base=fx.BASE, seconds=30, gate=lambda: True, **limits):
    connection = fx.Connection(directory or fx.forest(), hook)
    checks, queries = ad.collect_directory(connection, ldap3, "127.0.0.1", base, gate, time.monotonic() + seconds, now=fx.NOW, **limits)
    return {item["id"]: item for item in checks}, connection, queries


def details(sections, name):
    return sections[name]["evidence"]["details"]


class PlanTests(unittest.TestCase):
    def test_every_section_is_read_complete_and_stored_as_evidence(self):
        sections, connection, queries = collect()
        self.assertEqual(set(sections), set(ad.SECTION_IDS))
        self.assertEqual(queries, len(connection.calls))
        for name, item in sections.items():
            self.assertEqual((item["outcome"], item["evidence"]["method"], item["evidence"]["source"]), ("observed", ad.METHOD, "network"), name)
            self.assertIs(item["evidence"]["details"]["complete"], True, name)
            self.assertEqual(item["evidence"]["details"]["section"], name)

    def test_only_allow_listed_attributes_are_requested_and_never_dereferenced(self):
        _sections, connection, _queries = collect()
        for base, query, options in connection.calls:
            ad_reader.check_request(options["attributes"], query)
            self.assertEqual(options["dereference_aliases"], ldap3.DEREF_NEVER)
            self.assertIn(options["search_scope"], (ldap3.BASE, ldap3.LEVEL, ldap3.SUBTREE))
            self.assertLessEqual(options["time_limit"], 5)
        requested = {name for _base, _query, options in connection.calls for name in options["attributes"]}
        self.assertTrue(requested <= set(ad_reader.ATTRIBUTES))
        self.assertFalse({name for name in requested if name.casefold() in {secret.casefold() for secret in fx.SECRET_VALUES}})

    def test_no_secret_value_reaches_the_stored_evidence(self):
        sections, _connection, _queries = collect()
        stored = json.dumps(sections)
        for secret in list(fx.SECRET_VALUES.values()) + ["TRUST-SECRET"]:
            self.assertNotIn(secret, stored)
        self.assertFalse([name for name in ("unicodePwd", "trustAuth", "msLAPS", "ms-Mcs-AdmPwd", "supplementalCredentials") if name in stored])

    def test_the_delegation_search_reads_the_dacl_only(self):
        _sections, connection, _queries = collect()
        calls = [options for _base, query, options in connection.calls if "organizationalUnit" in query and options["attributes"] == ["nTSecurityDescriptor"]]
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0]["controls"])
        # the DACL-only control is used by the OU delegation search and by the certificate template search, and by nothing else
        with_controls = [(base, query) for base, query, options in connection.calls if options.get("controls")]
        self.assertEqual(len(with_controls), 2)
        self.assertEqual(sorted(query for _base, query in with_controls), sorted(["(objectClass=organizationalUnit)", "(objectClass=pKICertificateTemplate)"]))

    def test_the_forest_is_described_from_what_was_read(self):
        sections, _connection, _queries = collect()
        self.assertEqual(details(sections, "AD-DIR-DOMAIN")["sid"], fx.DOMAIN_SID)
        self.assertEqual(details(sections, "AD-DIR-DOMAIN")["dnsName"], "corp.example.test")
        self.assertEqual([item["netbios"] for item in details(sections, "AD-DIR-PARTITIONS")["domains"]], ["CORP"])
        self.assertEqual(sorted(item["site"] for item in details(sections, "AD-DIR-SITES")["dsas"]), ["Branch", "Default-First-Site-Name"])
        self.assertEqual([item["gc"] for item in details(sections, "AD-DIR-SITES")["dsas"]], [True, False])
        self.assertEqual(sorted(item["sam"] for item in details(sections, "AD-DIR-DCS")["dcs"]), ["DC01$", "DC02$"])
        self.assertEqual({item["partner"]: item["attributes"] for item in details(sections, "AD-DIR-TRUSTS")["trusts"]}, {"partner.test": 0, "sister.example.test": 8})
        self.assertEqual(details(sections, "AD-DIR-REPLICATION")["count"], 3)
        self.assertEqual(sorted(zone["update"] for zone in details(sections, "AD-DIR-DNS")["zones"]), ["secure_only", "secure_only"])
        self.assertEqual(details(sections, "AD-DIR-GROUPS")["total"], 15)

    def test_account_aggregates_are_exact_and_samples_are_bounded(self):
        sections, _connection, _queries = collect()
        users, computers = details(sections, "AD-DIR-USERS"), details(sections, "AD-DIR-COMPUTERS")
        self.assertEqual((users["total"], users["enabled"], users["disabled"], users["service"]), (13, 11, 2, 1))  # 13 = 12 + the disabled krbtgt account
        self.assertEqual(users["agedAtLeast"]["90"], 3)
        self.assertEqual(users["neverAgedAtLeast"]["90"], 1)
        self.assertEqual({name: entry["count"] for name, entry in users["flags"].items() if entry["count"]},
                         {"pwdNeverExpires": 2, "pwdNotRequired": 1, "noPreauth": 1, "unconstrainedDelegation": 1})
        self.assertEqual([item["sam"] for item in users["oldest"]], ["never.user", "old.user", "stale.admin"])
        self.assertEqual([entry["accounts"] for entry in users["duplicates"]], [["alice.admin", "alice.k"]] * 2)
        self.assertEqual((computers["total"], computers["domainControllers"], computers["agedAtLeast"]["90"]), (7, 2, 1))
        self.assertEqual({name: entry["count"] for name, entry in computers["flags"].items() if entry["count"]},
                         {"unconstrainedDelegation": 1, "constrainedDelegation": 1, "rbcd": 1})
        self.assertEqual(computers["flags"]["constrainedDelegation"]["samples"][0]["targets"], ["cifs/file01.corp.example.test"])

    def test_samples_stop_at_the_bound_while_counts_keep_counting(self):
        d = fx.forest()
        for index in range(ad.SAMPLE + 20):
            fx.add_user(d, f"nopwd{index}", 3000 + index, uac=512 | 0x20, logon_days=1)
        users = details(collect(d)[0], "AD-DIR-USERS")
        self.assertEqual(users["flags"]["pwdNotRequired"]["count"], ad.SAMPLE + 21)
        self.assertEqual(len(users["flags"]["pwdNotRequired"]["samples"]), ad.SAMPLE)

    def test_privileged_groups_carry_the_nesting_path_of_each_member(self):
        groups = {item["key"]: item for item in details(collect()[0], "AD-DIR-PRIVILEGED")["groups"]}
        paths = {member["sam"]: member["path"] for member in groups["domainAdmins"]["members"]}
        self.assertEqual(paths["alice.admin"], ["Domain Admins"])
        self.assertEqual(paths["svc-sql"], ["Domain Admins", "IT-Staff"])
        self.assertEqual(paths["bob.ops"], ["Domain Admins", "IT-Staff", "Helpdesk"])
        self.assertEqual(groups["domainAdmins"]["nested"], 2)
        self.assertTrue(groups["enterpriseAdmins"]["applicable"] and groups["schemaAdmins"]["found"])
        service = [member for member in groups["domainAdmins"]["members"] if member["sam"] == "svc-sql"][0]
        self.assertTrue(service["service"])

    def test_a_membership_cycle_is_detected_and_does_not_loop(self):
        d = fx.forest()
        helpdesk = [entry for entry in d.entries if entry["dn"].startswith("CN=Helpdesk,")][0]
        helpdesk["attrs"]["memberOf"].append(f"CN=IT-Staff,CN=Users,{fx.BASE}")  # IT-Staff is a member of Helpdesk, which is a member of IT-Staff
        it = [entry for entry in d.entries if entry["dn"].startswith("CN=IT-Staff,")][0]
        it["attrs"]["memberOf"].append(helpdesk["dn"])
        sections, connection, _queries = collect(d)
        group = [item for item in details(sections, "AD-DIR-PRIVILEGED")["groups"] if item["key"] == "domainAdmins"][0]
        self.assertTrue(group["cycle"])
        self.assertLess(len(connection.calls), 100)

    def test_a_malformed_sid_in_a_group_is_dropped_not_stored(self):
        d = fx.forest()
        fx.add_user(d, "badsid", 1999, groups=[f"CN=Domain Admins,CN=Users,{fx.BASE}"])
        [entry for entry in d.entries if entry["dn"].startswith("CN=badsid,")][0]["attrs"]["objectSid"] = "S-1-5-21-garbage"
        group = [item for item in details(collect(d)[0], "AD-DIR-PRIVILEGED")["groups"] if item["key"] == "domainAdmins"][0]
        self.assertIsNone([member for member in group["members"] if member["sam"] == "badsid"][0]["sid"])

    def test_ou_delegations_list_only_explicit_nonstandard_allow_rights(self):
        sections, _connection, _queries = collect()
        d = details(sections, "AD-DIR-DELEGATION")
        self.assertEqual((d["ous"], d["delegationCount"], d["unreadable"], d["invalid"]), (3, 1, 0, 0))
        self.assertEqual(d["delegations"], [{"ou": f"OU=Finance,{fx.BASE}", "sid": fx.DOMAIN_SID + "-2002", "rights": ["Parolni tiklash"], "broad": False}])
        self.assertEqual(d["trustees"], {fx.DOMAIN_SID + "-2002": "Helpdesk"})


class DegradedReadTests(unittest.TestCase):
    def test_a_denied_section_is_permission_denied_and_the_rest_continue(self):
        def deny(base, query, kwargs):
            return fx.LDAPInsufficientAccessRightsResult() if "MicrosoftDNS" in base or "RID Manager" in base else None
        sections, _connection, _queries = collect(hook=deny)
        self.assertEqual(sections["AD-DIR-DNS"]["outcome"], "permission_denied")
        self.assertEqual(sections["AD-DIR-FSMO"]["outcome"], "permission_denied")
        self.assertEqual(details(sections, "AD-DIR-FSMO")["unread"], ["rid"])
        self.assertFalse(details(sections, "AD-DIR-FSMO")["complete"])
        self.assertEqual(sections["AD-DIR-USERS"]["outcome"], "observed")

    def test_a_missing_dns_partition_is_not_checked_not_empty(self):
        sections, _connection, _queries = collect(fx.forest(dns=False))
        self.assertEqual(sections["AD-DIR-DNS"]["outcome"], "not_checked")
        self.assertFalse(details(sections, "AD-DIR-DNS")["complete"])

    def test_no_neighbours_and_unreadable_neighbours_are_never_a_clean_replication(self):
        d = fx.forest()
        for entry in d.entries:
            entry["attrs"].pop("msDS-NCReplInboundNeighbors", None)
        self.assertTrue(details(collect(d)[0], "AD-DIR-REPLICATION")["complete"])
        broken = fx.forest()
        [entry for entry in broken.entries if entry["dn"] == fx.BASE][0]["attrs"]["msDS-NCReplInboundNeighbors"] = ["<DS_REPL_NEIGHBOR><bad/>"]
        item = collect(broken)[0]["AD-DIR-REPLICATION"]
        self.assertEqual(item["outcome"], "not_checked")
        self.assertFalse(item["evidence"]["details"]["complete"])

    def test_a_truncated_scan_keeps_the_part_read_and_says_it_is_incomplete(self):
        d = fx.forest()
        for index in range(40):
            fx.add_user(d, f"bulk{index}", 4000 + index, logon_days=1)
        sections, _connection, _queries = collect(d, max_rows=80)
        users = sections["AD-DIR-USERS"]
        self.assertEqual(users["outcome"], "not_checked")
        self.assertFalse(users["evidence"]["details"]["complete"])
        self.assertGreater(users["evidence"]["details"]["total"], 0)
        self.assertTrue(users["reason"])

    def test_the_time_limit_stops_the_plan_and_every_unread_section_says_so(self):
        sections, connection, _queries = collect(seconds=-1)
        self.assertEqual(connection.calls, [])
        self.assertEqual({item["outcome"] for item in sections.values()}, {"not_checked"})
        self.assertTrue(all(item["evidence"]["details"]["complete"] is False for item in sections.values()))

    def test_a_stop_request_reads_nothing(self):
        sections, connection, _queries = collect(gate=lambda: False)
        self.assertEqual(connection.calls, [])
        self.assertEqual({item["outcome"] for item in sections.values()}, {"not_checked"})

    def test_an_unreadable_descriptor_is_denied_and_a_damaged_one_is_not_checked(self):
        d = fx.forest()
        for entry in d.entries:
            entry["raw"].pop("nTSecurityDescriptor", None)
        denied = collect(d)[0]["AD-DIR-DELEGATION"]
        self.assertEqual(denied["outcome"], "permission_denied")
        damaged = fx.forest()
        [entry for entry in damaged.entries if entry["dn"] == f"OU=Staff,OU=Finance,{fx.BASE}"][0]["raw"]["nTSecurityDescriptor"] = [b"\x01\x00\x04"]
        item = collect(damaged)[0]["AD-DIR-DELEGATION"]
        self.assertEqual((item["outcome"], item["evidence"]["details"]["invalid"]), ("not_checked", 1))

    def test_groups_of_the_forest_root_are_not_read_through_a_child_domain(self):
        d = fx.forest()
        [entry for entry in d.entries if entry["dn"] == ""][0]["attrs"]["rootDomainNamingContext"] = "DC=example,DC=test"
        groups = {item["key"]: item for item in details(collect(d)[0], "AD-DIR-PRIVILEGED")["groups"]}
        for key in ("enterpriseAdmins", "schemaAdmins"):
            self.assertFalse(groups[key]["applicable"], key)
            self.assertEqual(groups[key]["members"], [])
        self.assertTrue(groups["domainAdmins"]["applicable"])

    def test_a_dc_without_an_agent_and_a_damaged_entry_do_not_pass_as_complete(self):
        d = fx.forest()
        [entry for entry in d.entries if entry["dn"].startswith("CN=NTDS Settings,CN=DC02")][0]["dn"] = f"CN=NTDS Settings,CN=Sites,{fx.CONFIG}"
        item = collect(d)[0]["AD-DIR-SITES"]
        self.assertEqual((item["outcome"], item["evidence"]["details"]["invalid"]), ("not_checked", 1))

    def test_without_the_naming_contexts_nothing_in_the_configuration_is_read(self):
        d = fx.forest()
        [entry for entry in d.entries if entry["dn"] == ""][0]["attrs"].pop("configurationNamingContext")
        sections, connection, _queries = collect(d)
        self.assertEqual(sections["AD-DIR-ROOT"]["outcome"], "not_checked")
        for name in ("AD-DIR-PARTITIONS", "AD-DIR-FSMO", "AD-DIR-SITES"):
            self.assertEqual(sections[name]["outcome"], "not_checked", name)
        self.assertFalse([call for call in connection.calls if fx.CONFIG in call[0]])

    def test_a_server_that_answers_with_a_referral_is_never_followed(self):
        hook = lambda base, query, kwargs: {"response": [{"type": "searchResRef", "uri": ["ldap://elsewhere/DC=x"]}]} if "objectCategory=computer" in query else None
        sections, connection, _queries = collect(hook=hook)
        self.assertEqual(sections["AD-DIR-DCS"]["outcome"], "not_checked")
        self.assertFalse(details(sections, "AD-DIR-DCS")["complete"])


if __name__ == "__main__":
    unittest.main()
