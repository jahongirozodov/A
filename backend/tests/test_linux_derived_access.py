"""LNX-06, LNX-07, LNX-08 and LNX-13: accounts, sudo, SSH daemon and password policy on fixtures and edge cases."""
from __future__ import annotations

import unittest

from backend.tests import linux_fixtures as F
from arkon.linux_access import parse_sshd_files, parse_sudoers
from arkon.linux_analysis import linux_checks
from arkon.linux_commands import ABSENT, DENIED


def run(checks):
    results, findings = linux_checks(F.HOST, checks, [])
    return {item["id"]: item for item in results}, findings


def codes(findings):
    return sorted(item["checkId"] for item in findings)


class AccountTests(unittest.TestCase):
    def test_clean_accounts_with_readable_ageing_fields_pass(self):
        item = run(F.host_checks("ubuntu-24.04", True))[0]["LNX-06"]
        self.assertEqual(item["outcome"], "pass")
        self.assertEqual(item["evidence"]["details"]["loginUsers"], ["alice", "bob"])
        self.assertEqual(item["evidence"]["details"]["privilegedGroupMembers"]["sudo"], ["alice"])

    def test_unreadable_shadow_gives_observation_not_pass(self):
        item = run(F.host_checks("ubuntu-24.04", False))[0]["LNX-06"]
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("o‘tdi berilmaydi", item["reason"])

    def test_an_empty_group_file_is_invalid_evidence_never_a_pass(self):
        for distro in ("ubuntu-24.04", "debian-12", "rhel-9", "rocky-9"):
            item = run(F.replace(F.host_checks(distro, True), "LIN-GROUP", "", 0))[0]["LNX-06"]
            self.assertEqual(item["outcome"], "not_checked", distro)
            self.assertIn("bo‘sh", item["reason"])
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-PASSWD", "", 0))[0]["LNX-06"]["outcome"], "not_checked")

    def test_second_uid_zero_account_is_a_finding(self):
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-PASSWD", F.PASSWD + "toor:x:0:0::/root:/bin/bash\n")
        controls, findings = run(checks)
        self.assertEqual(controls["LNX-06"]["outcome"], "finding")
        self.assertIn("LNX-06-UID0", codes(findings))
        self.assertEqual(next(item for item in findings if item["checkId"] == "LNX-06-UID0")["severity"], "Yuqori")

    def test_empty_password_field_and_duplicate_uid_are_findings(self):
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-SHADOW", F.SHADOW.replace("bob:set", "bob:empty"))
        checks = F.replace(checks, "LIN-PASSWD", F.PASSWD + "carol:x:1000:1002::/home/carol:/bin/bash\n")
        controls, findings = run(checks)
        self.assertEqual(controls["LNX-06"]["outcome"], "finding")
        self.assertEqual(codes(findings), ["LNX-06-DUPLICATE", "LNX-06-EMPTY"])

    def test_a_repeated_row_of_passwd_group_or_shadow_is_a_finding_and_never_a_pass(self):
        base = F.host_checks("ubuntu-24.04", True)
        self.assertEqual(run(base)[0]["LNX-06"]["outcome"], "pass")
        cases = {
            "passwd": ("LIN-PASSWD", F.PASSWD + "alice:x:1005:1005::/home/alice2:/bin/bash\n", "duplicateNames", ["alice"], "alice"),
            "group": ("LIN-GROUP", F.GROUP + "sudo:x:2727:mallory\n", "duplicateGroupNames", ["sudo"], "guruh sudo"),
            "shadow": ("LIN-SHADOW", F.SHADOW + "bob:empty:19900:1:90:7::\n", "duplicateShadowNames", ["bob"], "shadow bob"),
        }
        for label, (raw, text, key, expected, shown) in cases.items():
            controls, findings = run(F.replace(base, raw, text))
            item = controls["LNX-06"]
            self.assertEqual(item["outcome"], "finding", label)
            self.assertEqual(item["evidence"]["details"][key], expected, label)
            self.assertIn("LNX-06-DUPLICATE", codes(findings), label)
            self.assertIn(shown, item["reason"], label)

    def test_a_repeated_group_or_account_name_makes_the_sudo_membership_unknown(self):
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-GROUP", F.GROUP + "sudo:x:2727:mallory\n")
        item = run(checks)[0]["LNX-07"]
        self.assertFalse(item["evidence"]["details"]["complete"])
        self.assertIn("takrorlangan", item["reason"])
        self.assertEqual(item["outcome"], "observed")

    def test_invalid_or_unreadable_files_leave_accounts_unknown(self):
        for text in (F.PASSWD + "broken:line\n", ""):
            with self.subTest(text=text[-12:]):
                self.assertEqual(run(F.replace(F.host_checks(), "LIN-PASSWD", text))[0]["LNX-06"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-GROUP", "x:y\n"))[0]["LNX-06"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-PASSWD", "", DENIED))[0]["LNX-06"]["outcome"], "permission_denied")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-GROUP", F.GROUP, truncated=True))[0]["LNX-06"]["outcome"], "not_checked")
        bad_shadow = run(F.replace(F.host_checks("ubuntu-24.04", True), "LIN-SHADOW", "root:locked:abc::::\n"))[0]["LNX-06"]
        self.assertEqual(bad_shadow["outcome"], "observed")


class SudoTests(unittest.TestCase):
    def test_unreadable_sudoers_is_permission_denied_and_lists_group_members_only_as_a_pointer(self):
        item = run(F.host_checks("ubuntu-24.04", False))[0]["LNX-07"]
        self.assertEqual(item["outcome"], "permission_denied")
        self.assertIn("alice", item["reason"])
        self.assertIn("tasdiqlanmadi", item["reason"])

    def test_default_rules_expose_group_members_with_full_rights_and_are_observed_not_pass(self):
        item = run(F.host_checks("ubuntu-24.04", True))[0]["LNX-07"]
        self.assertEqual(item["outcome"], "observed")
        details = item["evidence"]["details"]
        self.assertEqual(details["effectiveFullUsers"], ["alice", "root"])
        self.assertTrue(details["complete"])
        self.assertEqual(run(F.host_checks("rhel-9", True))[0]["LNX-07"]["evidence"]["details"]["effectiveFullUsers"], ["alice", "root"])

    def test_everyone_with_full_rights_is_a_finding(self):
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-SUDOERS", F.block("/etc/sudoers", "ALL ALL=(ALL) NOPASSWD: ALL"))
        controls, findings = run(checks)
        self.assertEqual(controls["LNX-07"]["outcome"], "finding")
        self.assertEqual(codes(findings), ["LNX-07-ALL"])

    def test_nopasswd_rule_is_listed_and_aliases_are_resolved(self):
        text = F.block("/etc/sudoers", "User_Alias ADMINS = carol, dave", "Cmnd_Alias EVERYTHING = ALL", "ADMINS ALL=(ALL) NOPASSWD: EVERYTHING", "erin ALL=(ALL) /usr/bin/systemctl restart nginx")
        details = run(F.replace(F.host_checks("ubuntu-24.04", True), "LIN-SUDOERS", text))[0]["LNX-07"]["evidence"]["details"]
        self.assertEqual(details["effectiveFullUsers"], ["carol", "dave", "root"])
        self.assertEqual(details["noPasswordFullPrincipals"], ["ADMINS"])
        self.assertNotIn("erin", details["effectiveFullUsers"])

    def test_includes_outside_sudoers_d_and_ignored_files_make_the_list_incomplete_or_skipped(self):
        text = F.block("/etc/sudoers", "root ALL=(ALL) ALL", "@include /opt/extra.sudoers") + F.block("/etc/sudoers.d/90-old.dpkg-old", "mallory ALL=(ALL) ALL") + F.block("/etc/sudoers.d/backup~", "trudy ALL=(ALL) ALL")
        details = run(F.replace(F.host_checks("ubuntu-24.04", True), "LIN-SUDOERS", text))[0]["LNX-07"]["evidence"]["details"]
        self.assertFalse(details["complete"])
        self.assertEqual(details["unresolvedIncludes"], ["/opt/extra.sudoers"])
        self.assertNotIn("mallory", details["effectiveFullUsers"])
        self.assertNotIn("trudy", details["effectiveFullUsers"])

    def test_line_continuations_and_unauthenticated_default(self):
        rules, _aliases, defaults, _unresolved, invalid = parse_sudoers(F.block("/etc/sudoers", "alice ALL=(ALL) NOPASSWD: /bin/a, \\", "   /bin/b", "Defaults !authenticate"))
        self.assertEqual((len(rules), invalid, defaults), (1, 0, ["Defaults !authenticate"]))
        controls, findings = run(F.replace(F.host_checks("ubuntu-24.04", True), "LIN-SUDOERS", F.block("/etc/sudoers", "root ALL=(ALL) ALL", "Defaults !authenticate")))
        self.assertEqual(controls["LNX-07"]["outcome"], "finding")

    def test_a_scoped_no_authenticate_default_is_reported_with_its_scope_and_is_not_the_global_finding(self):
        item, findings = self.sudo("root ALL=(ALL) ALL\nDefaults !authenticate")
        self.assertEqual((item["outcome"], codes(findings), item["evidence"]["details"]["noAuthenticateDefault"]), ("finding", ["LNX-07-ALL"], True))
        self.assertIn("(Defaults !authenticate)", item["reason"])
        for scope in ("Defaults:alice !authenticate", "Defaults@web01 !authenticate", "Defaults>root !authenticate", "Defaults!/usr/bin/apt !authenticate"):
            item, findings = self.sudo("root ALL=(ALL) ALL\n" + scope)
            details = item["evidence"]["details"]
            self.assertEqual((item["outcome"], codes(findings), details["noAuthenticateDefault"]), ("finding", ["LNX-07-NOAUTH"], False), scope)
            self.assertEqual(details["noAuthenticateScoped"], [scope.split()[0][len("Defaults"):]], scope)
            self.assertIn("faqat ko‘rsatilgan doira", item["reason"])
            self.assertIn(scope.split()[0], item["reason"])
        # a global one next to a scoped one stays the global finding; an ordinary Defaults line is no finding at all
        item, findings = self.sudo("root ALL=(ALL) ALL\nDefaults:alice !authenticate\nDefaults !authenticate")
        self.assertEqual(codes(findings), ["LNX-07-ALL"])
        item, findings = self.sudo("root ALL=(ALL) ALL\nDefaults:alice authenticate\nDefaults env_reset")
        self.assertEqual((item["outcome"], findings), ("observed", []))

    def sudo(self, text, distro="ubuntu-24.04"):
        controls, findings = run(F.replace(F.host_checks(distro, True), "LIN-SUDOERS", F.block("/etc/sudoers", *text.splitlines())))
        return controls["LNX-07"], findings

    def test_a_principal_that_cannot_be_turned_into_local_accounts_makes_the_list_incomplete(self):
        cases = {
            "domain group (AD, SSSD)": ("%domain\\ admins ALL=(ALL) ALL", "%domain admins"),
            "non-unix group": ("%:Domain\\ Admins ALL=(ALL) ALL", "%:Domain Admins"),
            "group missing from /etc/group": ("%ops ALL=(ALL) ALL", "%ops"),
            "netgroup": ("+admins ALL=(ALL) ALL", "+admins"),
            "unknown user number": ("#4242 ALL=(ALL) ALL", "#4242"),
            "group number that does not exist": ("%#4242 ALL=(ALL) ALL", "%#4242"),
            "alias that is not defined": ("ADMINS ALL=(ALL) ALL", "ADMINS"),
        }
        for label, (line, name) in cases.items():
            item, findings = self.sudo("root ALL=(ALL) ALL\n" + line)
            details = item["evidence"]["details"]
            self.assertEqual((item["outcome"], findings, details["complete"], details["unresolvedPrincipals"]), ("observed", [], False, [name]), label)
            self.assertIn("to‘liq emas", item["reason"], label)

    def test_a_user_given_by_number_or_a_numbered_group_resolves_when_the_local_files_list_it(self):
        item, _ = self.sudo("#1001 ALL=(ALL) NOPASSWD: ALL\n%#27 ALL=(ALL) ALL")
        details = item["evidence"]["details"]
        self.assertEqual((details["effectiveFullUsers"], details["complete"], details["unresolvedPrincipals"]), (["alice", "bob", "root"], True, []))
        self.assertEqual(details["noPasswordFullPrincipals"], ["#1001"])

    def test_a_defined_alias_and_a_local_group_stay_complete(self):
        item, _ = self.sudo("User_Alias ADMINS = carol, %wheel\nADMINS ALL=(ALL) ALL")
        self.assertEqual((item["evidence"]["details"]["effectiveFullUsers"], item["evidence"]["details"]["complete"]), (["alice", "carol", "root"], True))

    def test_more_accounts_than_the_fact_can_list_are_never_a_complete_list(self):
        members = ",".join(f"user{index:03d}" for index in range(350))
        group = F.GROUP.replace("sudo:x:27:alice", f"sudo:x:27:{members}")
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-GROUP", group)
        details = run(checks)[0]["LNX-07"]["evidence"]["details"]
        self.assertEqual((len(details["effectiveFullUsers"]), details["effectiveFullUsersCut"], details["complete"]), (300, True, False))

    def test_rules_with_several_host_lists_runas_brackets_and_second_specs(self):
        rules, _a, _d, _u, invalid = parse_sudoers(F.block("/etc/sudoers", "alice h1, h2 = ALL", "bob h1,h2=(ALL) ALL", "%domain\\ admins ALL=(ALL) ALL", "%dev, carol ALL=(root, www) /bin/ls, (ALL) NOPASSWD: ALL"))
        self.assertEqual((invalid, [rule["principal"] for rule in rules]), (0, ["alice", "bob", "%domain admins", "%dev", "carol"]))
        self.assertTrue(all(any(command == "ALL" for command, _free in rule["commands"]) for rule in rules[:4]))
        self.assertIn(("ALL", True), rules[-1]["commands"], "a runas bracket in a later command does not hide ALL")
        _r, _a, _d, _u, invalid = parse_sudoers(F.block("/etc/sudoers", "alice h1=(ALL) /bin/ls : h2=(ALL) ALL", "bob ALL=(ALL) /bin/chown www:www /srv", "carol ALL=(ALL) (unclosed ALL"))
        self.assertEqual(invalid, 2, "a second host specification and an unclosed bracket are not trusted; a chown argument with a colon is fine")
        item, findings = self.sudo("root ALL=(ALL) ALL\ndave h1=(ALL) /bin/ls : h2=(ALL) ALL")
        self.assertEqual((item["outcome"], findings, item["evidence"]["details"]["complete"]), ("observed", [], False))
        self.assertIn("tushunarsiz", item["reason"])

    def test_trailing_comments_are_cut_and_a_full_rule_with_one_is_still_seen(self):
        # a real sudoers file carries notes after a rule: the note must neither hide the rule nor become part of its command list
        lines = ("root ALL=(ALL:ALL) ALL", "alice ALL=(ALL) NOPASSWD: ALL # ops account", "bob ALL=(ALL) ALL#no space before the note", "carol ALL=(ALL) /bin/ls # ALL")
        rules, _a, _d, _u, invalid = parse_sudoers(F.block("/etc/sudoers", *lines))
        self.assertEqual((invalid, [rule["principal"] for rule in rules]), (0, ["root", "alice", "bob", "carol"]))
        self.assertEqual([rule["commands"] for rule in rules], [[("ALL", False)], [("ALL", True)], [("ALL", False)], [("/bin/ls", False)]])
        item, findings = self.sudo("\n".join(lines))
        details = item["evidence"]["details"]
        self.assertEqual((details["fullPrivilegePrincipals"], details["noPasswordFullPrincipals"], details["invalidLines"], details["complete"]), (["alice", "bob", "root"], ["alice"], 0, True))
        self.assertEqual(details["effectiveFullUsers"], ["alice", "bob", "root"])
        self.assertEqual(item["outcome"], "observed")

    def test_trailing_comments_in_aliases_defaults_and_includes_are_cut(self):
        text = F.block("/etc/sudoers", "User_Alias ADMINS = carol, dave # the ops team", "Cmnd_Alias EVERYTHING = ALL # any command", "ADMINS ALL=(ALL) NOPASSWD: EVERYTHING # ops",
                       "Defaults env_reset # keep !authenticate out of this", "#includedir /etc/sudoers.d # drop-ins", "@include /opt/extra.sudoers # more")
        rules, aliases, defaults, unresolved, invalid = parse_sudoers(text)
        self.assertEqual(aliases, {"User_Alias": {"ADMINS": ["carol", "dave"]}, "Cmnd_Alias": {"EVERYTHING": ["ALL"]}})
        self.assertEqual((invalid, defaults, unresolved, [rule["principal"] for rule in rules]), (0, ["Defaults env_reset"], ["/opt/extra.sudoers"], ["ADMINS"]))
        item, findings = self.sudo("User_Alias ADMINS = carol, dave # the ops team\nCmnd_Alias EVERYTHING = ALL # any command\nADMINS ALL=(ALL) NOPASSWD: EVERYTHING # ops\nDefaults env_reset # !authenticate")
        details = item["evidence"]["details"]
        self.assertEqual((details["effectiveFullUsers"], details["noPasswordFullPrincipals"], details["noAuthenticateDefault"], findings), (["carol", "dave", "root"], ["ADMINS"], False, []))

    def test_numbers_quotes_and_escapes_are_not_taken_for_comments(self):
        rules, _a, defaults, _u, invalid = parse_sudoers(F.block("/etc/sudoers", "#1001 ALL=(ALL) NOPASSWD: ALL # by number", "%#27, !#1000 ALL=(#0, #1000) ALL", 'Defaults env_keep += "NOTE#1 #2" # note',
                                                                  "dave ALL=(ALL) /bin/echo a\\#b # real note"))
        self.assertEqual(invalid, 0)
        self.assertEqual([rule["principal"] for rule in rules], ["#1001", "%#27", "!#1000", "dave"])
        self.assertEqual(rules[0]["commands"], [("ALL", True)])
        self.assertEqual(rules[3]["commands"], [("/bin/echo a\\#b", False)])
        self.assertEqual(defaults, ['Defaults env_keep += "NOTE#1 #2"'])

    def test_a_line_that_cannot_be_split_with_confidence_is_invalid_and_the_list_is_incomplete(self):
        for label, line in (("comment ending in a backslash", "alice ALL=(ALL) ALL # note \\"), ("id token in a command list", "alice ALL=(ALL) ALL #1 note"),
                            ("id token glued to a word", "alice ALL=(ALL) ALL#1"), ("quote never closed", 'Defaults env_keep += "FOO # note')):
            with self.subTest(label=label):
                _r, _a, _d, _u, invalid = parse_sudoers(F.block("/etc/sudoers", "root ALL=(ALL) ALL", line))
                self.assertGreaterEqual(invalid, 1)
                item, findings = self.sudo("root ALL=(ALL) ALL\n" + line)
                self.assertEqual((item["outcome"], findings, item["evidence"]["details"]["complete"]), ("observed", [], False))
                self.assertIn("to‘liq emas", item["reason"])
        # the rule after a comment that ends in a backslash is read on its own, never swallowed into the comment
        rules, _a, _d, _u, invalid = parse_sudoers(F.block("/etc/sudoers", "alice ALL=(ALL) /bin/ls # note \\", "mallory ALL=(ALL) ALL"))
        self.assertEqual((invalid, [rule["principal"] for rule in rules]), (1, ["alice", "mallory"]))

    def test_unusable_sudoers_answers_are_unknown(self):
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-SUDOERS", F.block("/etc/sudoers", "this is not a rule"), 0))[0]["LNX-07"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-SUDOERS", "", ABSENT))[0]["LNX-07"]["outcome"], "not_applicable")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-SUDOERS", "x", 0, truncated=True))[0]["LNX-07"]["outcome"], "not_checked")


class SshTests(unittest.TestCase):
    HARDENED = (F.block("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf", "PermitRootLogin no", "PermitEmptyPasswords no", "UsePAM yes")
                + F.block("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication no"))

    def test_distribution_defaults_are_not_assumed_so_unset_keywords_stay_observed(self):
        item = run(F.host_checks("ubuntu-24.04"))[0]["LNX-08"]
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("standart qiymat taxmin qilinmadi", item["reason"])

    def test_hardened_files_pass_and_effective_sshd_output_agrees(self):
        controls, findings = run(F.replace(F.host_checks("ubuntu-24.04"), "LIN-SSH-FILES", self.HARDENED))
        self.assertEqual((controls["LNX-08"]["outcome"], findings), ("pass", []))
        effective = SshTests.HARDENED
        text = "permitrootlogin no\npermitemptypasswords no\npasswordauthentication no\n"
        checks = F.replace(F.replace(F.host_checks("rhel-9", True), "LIN-SSH-FILES", effective), "LIN-SSH", text)
        self.assertEqual(run(checks)[0]["LNX-08"]["outcome"], "pass")

    def test_a_match_block_opened_in_an_included_file_does_not_leak_back_into_the_parent(self):
        # sshd restores the match state after an Include: what follows the Include in the parent is global again
        text = (F.block("/etc/ssh/sshd_config", "Include /etc/ssh/extra.conf", "PermitEmptyPasswords no", "Match User bob", "Include /etc/ssh/inner.conf", "PermitRootLogin no")
                + F.block("/etc/ssh/extra.conf", "Match User eve", "PermitRootLogin yes") + F.block("/etc/ssh/inner.conf", "PasswordAuthentication yes"))
        values, matches, unresolved, invalid = parse_sshd_files(text)
        self.assertEqual((values, unresolved, invalid), ({"permitemptypasswords": "no"}, False, 0))
        self.assertEqual(matches, [("User eve", "permitrootlogin", "yes"), ("User bob", "passwordauthentication", "yes"), ("User bob", "permitrootlogin", "no")])

    def test_included_file_takes_precedence_because_the_first_value_wins(self):
        files = (F.block("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf", "PermitRootLogin no", "PermitEmptyPasswords no")
                 + F.block("/etc/ssh/sshd_config.d/10-root.conf", "PermitRootLogin yes"))
        controls, findings = run(F.replace(F.host_checks(), "LIN-SSH-FILES", files))
        self.assertEqual(controls["LNX-08"]["outcome"], "finding")
        self.assertEqual(codes(findings), ["LNX-08-ROOT"])
        later = (F.block("/etc/ssh/sshd_config", "PermitRootLogin no", "PermitEmptyPasswords no", "Include /etc/ssh/sshd_config.d/*.conf")
                 + F.block("/etc/ssh/sshd_config.d/10-root.conf", "PermitRootLogin yes"))
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-SSH-FILES", later))[0]["LNX-08"]["outcome"], "pass")

    def test_match_block_that_allows_root_or_empty_passwords_is_a_finding(self):
        files = self.HARDENED + F.block("/etc/ssh/sshd_config.d/90-vendor.conf", "Match Address 10.0.0.0/8", "PermitRootLogin yes", "PermitEmptyPasswords yes")
        files = files.replace("##ARKON-FILE /etc/ssh/sshd_config\n", "##ARKON-FILE /etc/ssh/sshd_config\n", 1)
        controls, findings = run(F.replace(F.host_checks(), "LIN-SSH-FILES", files))
        self.assertEqual(controls["LNX-08"]["outcome"], "finding")
        self.assertEqual(codes(findings), ["LNX-08-MATCH-EMPTY", "LNX-08-MATCH-ROOT"])
        parsed = parse_sshd_files(files)
        self.assertEqual(parsed[0]["permitrootlogin"], "no")
        self.assertEqual([(key, value) for _c, key, value in parsed[1]], [("permitrootlogin", "yes"), ("permitemptypasswords", "yes")])

    def test_weaker_match_override_or_unresolved_include_prevents_pass(self):
        weaker = self.HARDENED + F.block("/etc/ssh/sshd_config.d/90-vendor.conf", "Match User backup", "PermitRootLogin prohibit-password")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-SSH-FILES", weaker))[0]["LNX-08"]["outcome"], "observed")
        include = F.block("/etc/ssh/sshd_config", "Include /opt/ssh/extra.conf", "PermitRootLogin no", "PermitEmptyPasswords no")
        item = run(F.replace(F.host_checks(), "LIN-SSH-FILES", include))[0]["LNX-08"]
        self.assertEqual(item["outcome"], "observed")
        self.assertTrue(item["evidence"]["details"]["unresolvedInclude"])

    def test_effective_output_alone_cannot_pass_because_match_blocks_are_unknown(self):
        checks = F.replace(F.replace(F.host_checks("rhel-9", True), "LIN-SSH-FILES", "", DENIED), "LIN-SSH", "permitrootlogin no\npermitemptypasswords no\n")
        item = run(checks)[0]["LNX-08"]
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("Match bloklari to‘liq tekshirilmadi", item["reason"])
        bad = F.replace(checks, "LIN-SSH", "permitrootlogin yes\npermitemptypasswords no\n")
        self.assertEqual(run(bad)[0]["LNX-08"]["outcome"], "finding")

    def test_file_and_effective_disagreement_blocks_a_pass(self):
        checks = F.replace(F.replace(F.host_checks("rhel-9", True), "LIN-SSH-FILES", self.HARDENED), "LIN-SSH", "permitrootlogin prohibit-password\npermitemptypasswords no\n")
        item = run(checks)[0]["LNX-08"]
        self.assertEqual(item["outcome"], "observed")
        self.assertEqual(item["evidence"]["details"]["fileAndEffectiveDiffer"], ["permitrootlogin"])

    def test_nothing_readable_or_malformed_values_are_unknown(self):
        both = F.replace(F.replace(F.host_checks(), "LIN-SSH-FILES", "", DENIED), "LIN-SSH", "", 255)
        self.assertEqual(run(both)[0]["LNX-08"]["outcome"], "permission_denied")
        twice = F.replace(F.replace(F.host_checks(), "LIN-SSH-FILES", "", ABSENT), "LIN-SSH", "permitrootlogin no\npermitrootlogin yes\n")
        self.assertNotEqual(run(twice)[0]["LNX-08"]["outcome"], "pass")
        no_main = F.replace(F.host_checks(), "LIN-SSH-FILES", F.block("/etc/ssh/sshd_config.d/a.conf", "PermitRootLogin no"))
        self.assertEqual(run(no_main)[0]["LNX-08"]["outcome"], "observed")
        broken = F.replace(F.host_checks(), "LIN-SSH-FILES", F.block("/etc/ssh/sshd_config", "PermitRootLogin no yes"))
        self.assertNotEqual(run(broken)[0]["LNX-08"]["outcome"], "pass")


class PasswordPolicyTests(unittest.TestCase):
    def facts(self, distro):
        return run(F.host_checks(distro, True))[0]["LNX-13"]["evidence"]["details"]

    def test_debian_family_values_come_from_pam_pwquality_and_login_defs(self):
        facts = self.facts("ubuntu-24.04")
        self.assertEqual((facts["minLength"], facts["history"], facts["lockoutThreshold"], facts["maxAgeDays"], facts["hashMethod"]), (12, 5, 5, 99999, "SHA512"))
        self.assertTrue(facts["nullOk"])
        self.assertEqual(facts["minClasses"], 3)

    def test_rhel_family_values_come_from_pwquality_conf_faillock_conf_and_pam(self):
        facts = self.facts("rhel-9")
        self.assertEqual((facts["minLength"], facts["history"], facts["lockoutThreshold"], facts["minClasses"]), (14, 5, 3, 4))

    def test_account_ageing_is_added_only_when_shadow_is_readable(self):
        facts = self.facts("ubuntu-24.04")
        self.assertEqual(facts["accountAging"], [{"name": "alice", "maxDays": 90}, {"name": "bob", "maxDays": 90}])
        self.assertIsNone(run(F.host_checks("ubuntu-24.04", False))[0]["LNX-13"]["evidence"]["details"]["accountAging"])

    def test_controls_are_observed_without_a_policy_and_never_pass_for_missing_values(self):
        item = run(F.host_checks("ubuntu-24.04", True))[0]["LNX-13"]
        self.assertEqual(item["outcome"], "observed")
        sparse = F.replace(F.replace(F.host_checks(), "LIN-PWQUALITY", "", ABSENT), "LIN-PAM", "", ABSENT)
        item = run(sparse)[0]["LNX-13"]
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("taxmin qilinmadi", item["reason"])

    def test_all_sources_unusable_is_unknown_or_denied_and_empty_values_are_unknown(self):
        none = F.replace(F.replace(F.replace(F.host_checks(), "LIN-LOGINDEFS", "", ABSENT), "LIN-PWQUALITY", "", ABSENT), "LIN-PAM", "", DENIED)
        self.assertEqual(run(none)[0]["LNX-13"]["outcome"], "permission_denied")
        empty = F.replace(F.replace(F.replace(F.host_checks(), "LIN-LOGINDEFS", F.block("/etc/login.defs", "MAIL_DIR /var/mail")), "LIN-PWQUALITY", "", ABSENT), "LIN-PAM", "", ABSENT)
        self.assertEqual(run(empty)[0]["LNX-13"]["outcome"], "not_checked")
        truncated = F.replace(F.replace(F.replace(F.host_checks(), "LIN-LOGINDEFS", "x", 0, truncated=True), "LIN-PWQUALITY", "", ABSENT), "LIN-PAM", "", ABSENT)
        self.assertEqual(run(truncated)[0]["LNX-13"]["outcome"], "not_checked")


if __name__ == "__main__":
    unittest.main()
