"""Organisation Linux policy: validation, application to measured facts, evidence integrity and the offline backup record."""
from __future__ import annotations

import json
import unittest
from copy import deepcopy
from unittest.mock import patch

from backend.tests import linux_fixtures as F
from arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from arkon.linux_analysis import linux_checks
from arkon.linux_configuration import evaluate_backup
from arkon.linux_policy import apply_linux_policy, validate_linux_policy
from arkon.network import evidence
from arkon.storage import canonical


def snapshot_for(checks=None, advisories=None, **device):
    checks = checks or F.host_checks("ubuntu-24.04", True)
    derived, findings = linux_checks(F.HOST, checks, advisories or [])
    row = {"id": "dev-1", "ip": F.HOST, "name": "srv-1", "checks": checks + derived, "findings": list(findings), **device}
    return {"source": "network", "demo": False, "devices": [row], "findings": list(findings)}


def policy_of(**rules):
    return validate_policy({**DEFAULT_POLICY, "version": 3, "linuxPolicy": rules})


def applied(snapshot, **rules):
    result = deepcopy(snapshot)
    apply_linux_policy(result, policy_of(**rules))
    return result, {item["id"]: item for item in result["devices"][0]["checks"] if item["id"].startswith("LNX-")}


class ValidationTests(unittest.TestCase):
    def test_default_policy_is_empty_and_old_policies_without_the_field_stay_valid(self):
        self.assertEqual(DEFAULT_POLICY["linuxPolicy"], {})
        old = {key: value for key, value in DEFAULT_POLICY.items() if key != "linuxPolicy"}
        self.assertEqual(validate_policy(old)["linuxPolicy"], {})

    def test_valid_rules_are_accepted(self):
        validate_linux_policy({"allowedSudoUsers": ["alice"], "forbiddenServices": ["telnet*"], "passwordMinLength": 12, "diskEncryptionRequired": True,
                               "backupMaxAgeDays": 7, "allowedPrivilegedContainers": []})

    def test_invalid_rules_are_rejected_with_a_plain_message(self):
        bad = [[], {"unknown": 1}, {"passwordMinLength": 0}, {"passwordMinLength": True}, {"passwordMaxAgeDays": 1000}, {"allowedSudoUsers": "alice"},
               {"allowedSudoUsers": ["a", "A"]}, {"allowedSudoUsers": [" "]}, {"forbiddenServices": ["a|b"]}, {"diskEncryptionRequired": "yes"},
               {"allowedTimeServers": ["x"] * 60}, {"allowedServices": [3]}, {"lockoutThresholdMax": 2.5}]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError) as caught:
                validate_policy({**DEFAULT_POLICY, "linuxPolicy": value})
            self.assertIn("Linux", str(caught.exception))


class SudoPolicyTests(unittest.TestCase):
    def test_no_policy_changes_nothing(self):
        base = snapshot_for()
        result, controls = applied(base)
        self.assertEqual(result, base)
        self.assertEqual(controls["LNX-07"]["outcome"], "observed")

    def test_unlisted_full_sudo_user_is_a_finding_and_listed_users_pass(self):
        result, controls = applied(snapshot_for(), allowedSudoUsers=["bob"])
        self.assertEqual(controls["LNX-07"]["outcome"], "finding")
        self.assertEqual(controls["LNX-07"]["policyCriterion"]["policyVersion"], 3)
        self.assertIn("alice", controls["LNX-07"]["reason"])
        self.assertEqual([item["checkId"] for item in result["findings"]], ["LNX-07-POLICY"])
        self.assertEqual(result["devices"][0]["findings"][-1]["evidence"]["sha256"], controls["LNX-07"]["evidence"]["sha256"])
        _, controls = applied(snapshot_for(), allowedSudoUsers=["ALICE"])
        self.assertEqual(controls["LNX-07"]["outcome"], "pass")

    def test_incomplete_sudo_list_never_passes(self):
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-SUDOERS", F.block("/etc/sudoers", "root ALL=(ALL) ALL", "@include /opt/x"))
        _, controls = applied(snapshot_for(checks), allowedSudoUsers=["root"])
        self.assertEqual(controls["LNX-07"]["outcome"], "observed")
        self.assertIn("o‘tdi berilmaydi", controls["LNX-07"]["reason"])

    def sudo_policy(self, sudoers, allowed, group=None):
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-SUDOERS", F.block("/etc/sudoers", *sudoers.splitlines()))
        if group is not None:
            checks = F.replace(checks, "LIN-GROUP", group)
        return applied(snapshot_for(checks), allowedSudoUsers=allowed)[1]["LNX-07"]

    def test_principals_that_cannot_be_resolved_never_give_a_pass(self):
        base = "root ALL=(ALL) ALL\n"
        for label, line in (("domain group", "%domain\\ admins ALL=(ALL) ALL"), ("domain group with colon", "%:Domain\\ Admins ALL=(ALL) ALL"), ("netgroup", "+admins ALL=(ALL) ALL"),
                            ("group not in /etc/group", "%ops ALL=(ALL) NOPASSWD: ALL"), ("unknown uid", "#4242 ALL=(ALL) ALL"), ("undefined alias", "ADMINS ALL=(ALL) ALL")):
            item = self.sudo_policy(base + line, ["root", "alice", "bob"])
            self.assertEqual(item["outcome"], "observed", label)
            self.assertIn("o‘tdi berilmaydi", item["reason"], label)

    def test_rules_that_are_not_ALL_but_start_a_shell_or_an_editor_as_root_never_give_a_policy_pass(self):
        base = "root ALL=(ALL) ALL\n"
        for line in ("bob ALL=(ALL) /bin/bash", "bob ALL=(ALL) /usr/bin/su -", "bob ALL=(ALL) NOPASSWD: /bin/sh", "bob ALL=(ALL) sudoedit /etc/*", "bob ALL=(ALL) /usr/bin/vim *",
                     "bob ALL=(ALL) /usr/bin/systemctl status x, /usr/bin/less /var/log/syslog", "bob ALL=(root) /usr/bin/*", "Cmnd_Alias EDIT = /usr/bin/nano\nbob ALL=(ALL) EDIT"):
            with self.subTest(line=line):
                item = self.sudo_policy(base + line, ["root"])
                self.assertEqual(item["outcome"], "observed")
                self.assertIn("qobiq yoki muharrir", item["reason"])
                self.assertEqual(item["evidence"]["details"]["shellRulePrincipals"], ["bob"])
                self.assertIn("o‘tdi berilmaydi", item["reason"])
                # the account is named in the policy list: the rule is the organisation's decision
                self.assertEqual(self.sudo_policy(base + line, ["root", "BOB"])["outcome"], "pass")
        harmless = self.sudo_policy(base + "bob ALL=(ALL) /usr/bin/systemctl restart nginx, /usr/bin/journalctl -u nginx", ["root"])
        self.assertEqual((harmless["outcome"], harmless["evidence"]["details"]["shellRulePrincipals"]), ("pass", []))
        self.assertIn("cheklangan buyruq ro‘yxatlari", harmless["reason"])

    def test_a_full_sudo_rule_with_a_trailing_comment_is_never_a_policy_pass(self):
        base = "root ALL=(ALL:ALL) ALL\n"
        for line in ("alice ALL=(ALL) NOPASSWD: ALL # ops account", "alice ALL=(ALL) ALL # ops account", "alice ALL=(ALL) ALL#ops", "Cmnd_Alias ANY = ALL # all\nalice ALL=(ALL) ANY # ops"):
            with self.subTest(line=line):
                item = self.sudo_policy(base + line, ["bob"])
                self.assertEqual(item["outcome"], "finding")
                self.assertIn("alice", item["reason"])
                self.assertEqual(self.sudo_policy(base + line, ["root", "ALICE"])["outcome"], "pass")
        # a comment must not turn a restricted rule into a full one either
        self.assertEqual(self.sudo_policy(base + "alice ALL=(ALL) /usr/bin/systemctl status x # ALL", ["root"])["outcome"], "pass")
        # a line that cannot be read with confidence keeps the policy from passing
        for line in ("alice ALL=(ALL) ALL # note \\", "alice ALL=(ALL) ALL #1 note"):
            with self.subTest(line=line):
                item = self.sudo_policy(base + line, ["root", "alice"])
                self.assertEqual(item["outcome"], "observed")
                self.assertIn("o‘tdi berilmaydi", item["reason"])

    def test_a_user_given_by_number_is_judged_by_name(self):
        line = "#1001 ALL=(ALL) NOPASSWD: ALL"
        self.assertEqual(self.sudo_policy(line, ["alice"])["outcome"], "finding")
        self.assertIn("bob", self.sudo_policy(line, ["alice"])["reason"])
        item = self.sudo_policy(line, ["alice", "bob"])
        self.assertEqual(item["outcome"], "pass")
        self.assertIn("mahalliy", item["reason"])

    def test_many_members_are_all_judged_and_none_is_dropped_from_the_list(self):
        members = [f"user{index:03d}" for index in range(150)]
        group = F.GROUP.replace("sudo:x:27:alice", "sudo:x:27:" + ",".join(members))
        rule = "%sudo ALL=(ALL) ALL"
        item = self.sudo_policy(rule, ["alice", *members[:100]], group)
        self.assertEqual(item["outcome"], "finding")
        self.assertIn("va yana 42 ta", item["reason"])
        self.assertEqual(self.sudo_policy(rule, ["alice", *members], group)["outcome"], "pass")
        too_many = F.GROUP.replace("sudo:x:27:alice", "sudo:x:27:" + ",".join(f"u{index:03d}" for index in range(350)))
        item = self.sudo_policy(rule, ["alice"], too_many)
        self.assertEqual(item["outcome"], "finding", "the accounts that are listed and not allowed are still a finding")
        self.assertFalse(item["evidence"]["details"]["complete"])

    def test_tampered_unresolved_marker_blocks_the_pass_too(self):
        base = snapshot_for()
        for item in base["devices"][0]["checks"]:
            if item["id"] == "LNX-07":
                details = {**item["evidence"]["details"], "unresolvedPrincipals": ["%ad group"]}
                item["evidence"] = evidence(item["evidence"]["method"], item["evidence"]["target"], details)
        self.assertEqual(applied(base, allowedSudoUsers=["alice"])[1]["LNX-07"]["outcome"], "observed")

    def test_tampered_evidence_is_not_judged(self):
        base = snapshot_for()
        for item in base["devices"][0]["checks"]:
            if item["id"] == "LNX-07":
                item["evidence"]["details"]["effectiveFullUsers"] = ["root"]
        _, controls = applied(base, allowedSudoUsers=["nobody"])
        self.assertEqual(controls["LNX-07"]["outcome"], "observed")
        self.assertNotIn("policyCriterion", controls["LNX-07"])

    def test_demo_and_import_snapshots_are_not_judged_by_live_rules(self):
        base = snapshot_for()
        base["demo"] = True
        self.assertEqual(applied(base, allowedSudoUsers=["bob"])[1]["LNX-07"]["outcome"], "observed")


class ServicePolicyTests(unittest.TestCase):
    def test_forbidden_service_is_a_finding_and_allowed_list_flags_the_rest(self):
        _, controls = applied(snapshot_for(), forbiddenServices=["cron"])
        self.assertEqual((controls["LNX-10"]["outcome"], controls["LNX-11"]["outcome"]), ("finding", "finding"))
        _, controls = applied(snapshot_for(), allowedServices=["ssh", "cron", "systemd-*"])
        self.assertEqual((controls["LNX-10"]["outcome"], controls["LNX-11"]["outcome"]), ("pass", "pass"))
        result, controls = applied(snapshot_for(), allowedServices=["ssh"])
        self.assertEqual(controls["LNX-10"]["outcome"], "finding")
        self.assertIn("LNX-10-UNLISTED", [item["checkId"] for item in result["findings"]])

    def test_wildcard_and_suffix_forms_match_and_incomplete_lists_never_pass(self):
        _, controls = applied(snapshot_for(), forbiddenServices=["ssh.service"])
        self.assertEqual(controls["LNX-10"]["outcome"], "finding")
        snapshot = snapshot_for()
        for item in snapshot["devices"][0]["checks"]:
            if item["id"] == "LNX-10":
                item["evidence"]["details"]["complete"] = False
                body = {key: value for key, value in item["evidence"].items() if key != "sha256"}
                item["evidence"] = evidence(body["method"], body["target"], body["details"])  # re-hashed: not read as tampering
        _, controls = applied(snapshot, forbiddenServices=["nothing-here"])
        self.assertEqual(controls["LNX-10"]["outcome"], "observed")


class ServiceRuleTests(unittest.TestCase):
    def test_rules_that_name_another_unit_type_are_refused_with_a_plain_message(self):
        for name in ("forbiddenServices", "allowedServices"):
            for entry in ("telnet.socket", "rsh.SOCKET", "cups.socket*", "backup.timer", "multi-user.target", "x.path", "data.mount"):
                with self.subTest(name=name, entry=entry), self.assertRaises(ValueError) as caught:
                    validate_linux_policy({name: ["ssh", entry]})
                self.assertIn("faqat xizmat nomi", str(caught.exception))
                self.assertIn("Linux", str(caught.exception))
        validate_linux_policy({"forbiddenServices": ["telnet", "rsh.service", "tftp*", "sockets-helper", "a.b.service"], "allowedServices": ["ssh", "socket-activation"]})

    def test_a_stored_socket_rule_is_never_a_pass_because_a_damaged_policy_is_skipped(self):
        for entry in ("telnet.socket", "rsh.socket"):
            snapshot = snapshot_for(F.replace(F.host_checks("rhel-9", True), "LIN-UNITFILES", F.DEFAULT_ENABLED + "telnet.service enabled enabled\n"))
            result = deepcopy(snapshot)
            apply_linux_policy(result, {**DEFAULT_POLICY, "version": 3, "linuxPolicy": {"forbiddenServices": [entry]}})  # bypasses validate_policy, as a damaged file would
            controls = {item["id"]: item for item in result["devices"][0]["checks"] if item["id"].startswith("LNX-")}
            self.assertEqual((controls["LNX-10"]["outcome"], controls["LNX-11"]["outcome"]), ("observed", "finding"), entry)  # LNX-11 is the built-in legacy finding
            self.assertNotIn("policyCriterion", controls["LNX-10"])

    def test_bare_and_service_names_match_the_same_unit(self):
        for entry in ("cron", "cron.service", "CRON", "cr*"):
            _, controls = applied(snapshot_for(), forbiddenServices=[entry])
            self.assertEqual((controls["LNX-10"]["outcome"], controls["LNX-11"]["outcome"]), ("finding", "finding"), entry)
        _, controls = applied(snapshot_for(), forbiddenServices=["telnet"])
        self.assertEqual((controls["LNX-10"]["outcome"], controls["LNX-11"]["outcome"]), ("pass", "pass"))


class PasswordPolicyTests(unittest.TestCase):
    def test_rules_met_pass_and_violations_are_findings(self):
        _, controls = applied(snapshot_for(), passwordMinLength=12, passwordHistoryMin=5, lockoutThresholdMax=5, passwordMaxAgeDays=90)
        self.assertEqual(controls["LNX-13"]["outcome"], "finding")  # login.defs keeps new passwords unlimited (99999)
        self.assertIn("yangi parollar muddati", controls["LNX-13"]["reason"])
        _, controls = applied(snapshot_for(), passwordMinLength=12, passwordHistoryMin=5, lockoutThresholdMax=5)
        self.assertEqual(controls["LNX-13"]["outcome"], "pass")
        _, controls = applied(snapshot_for(), passwordMinLength=14)
        self.assertEqual(controls["LNX-13"]["outcome"], "finding")
        self.assertIn("eng kam uzunlik 12", controls["LNX-13"]["reason"])

    def test_positive_credits_may_lower_the_real_minimum_length_so_they_never_give_a_pass(self):
        def outcome(credits, minimum=12):
            checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-PWQUALITY", F.block("/etc/security/pwquality.conf", "minlen = 12", *credits))
            _, controls = applied(snapshot_for(checks), passwordMinLength=minimum, passwordHistoryMin=5, lockoutThresholdMax=5)
            return controls["LNX-13"]
        self.assertEqual(outcome([])["outcome"], "pass")
        self.assertEqual(outcome(["dcredit = -1", "ucredit = -1", "lcredit = 0"])["outcome"], "pass")  # negative credits are minimum counts: they never lower the length
        item = outcome(["dcredit = 1"])
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("ijobiy kredit", item["reason"])
        self.assertEqual(outcome(["dcredit = 1", "ucredit = 2"], minimum=9)["outcome"], "pass")  # 12 - 3 = 9: met even with every credit used
        self.assertEqual(outcome(["dcredit = 1", "ucredit = 2"], minimum=10)["outcome"], "observed")
        self.assertEqual(outcome(["dcredit = 1"], minimum=13)["outcome"], "finding")  # below the requirement even at minlen
        # a credit given as a PAM argument counts as well
        pam = F.block("/etc/pam.d/common-password", "password requisite pam_pwquality.so retry=3 minlen=12 ocredit=1")
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-PAM", pam)
        _, controls = applied(snapshot_for(checks), passwordMinLength=12)
        self.assertEqual(controls["LNX-13"]["outcome"], "observed")
        self.assertEqual(controls["LNX-13"]["evidence"]["details"]["creditRules"], {"ocredit": 1})

    def test_unknown_values_leave_the_control_observed_with_the_missing_names(self):
        checks = F.replace(F.replace(F.host_checks("ubuntu-24.04", True), "LIN-PAM", "", 64), "LIN-PWQUALITY", "", 64)
        _, controls = applied(snapshot_for(checks), passwordMinLength=12, lockoutThresholdMax=5)
        self.assertEqual(controls["LNX-13"]["outcome"], "observed")
        self.assertIn("eng kam uzunlik", controls["LNX-13"]["reason"])
        short = F.replace(F.host_checks("ubuntu-24.04", False), "LIN-LOGINDEFS", F.block("/etc/login.defs", "PASS_MAX_DAYS 90"))
        _, controls = applied(snapshot_for(short), passwordMaxAgeDays=365)
        self.assertEqual(controls["LNX-13"]["outcome"], "observed")
        self.assertIn("shadow o‘qilmadi", controls["LNX-13"]["reason"])

    def test_account_level_ageing_is_checked_when_shadow_was_read(self):
        checks = F.replace(F.host_checks("rhel-9", True), "LIN-LOGINDEFS", F.block("/etc/login.defs", "PASS_MAX_DAYS 60"))
        checks = F.replace(checks, "LIN-SHADOW", F.SHADOW.replace("alice:set:19900:1:90", "alice:set:19900:1:99999"))
        _, controls = applied(snapshot_for(checks), passwordMaxAgeDays=90)
        self.assertEqual(controls["LNX-13"]["outcome"], "finding")
        self.assertIn("alice", controls["LNX-13"]["reason"])


class OtherPolicyTests(unittest.TestCase):
    def test_disk_encryption_required_makes_plain_volumes_a_finding(self):
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-BLOCK", F.BLOCK_PLAIN)
        result, controls = applied(snapshot_for(checks), diskEncryptionRequired=True)
        self.assertEqual(controls["LNX-16"]["outcome"], "finding")
        self.assertEqual(applied(snapshot_for(checks), diskEncryptionRequired=False)[1]["LNX-16"]["outcome"], "observed")
        self.assertEqual(applied(snapshot_for(), diskEncryptionRequired=True)[1]["LNX-16"]["outcome"], "pass")

    def test_a_plain_swap_counts_as_unencrypted_when_encryption_is_required(self):
        plain_swap = F.BLOCK + 'NAME="sda4" KNAME="sda4" PKNAME="sda" TYPE="part" FSTYPE="swap" MOUNTPOINT="[SWAP]"\n'
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-BLOCK", plain_swap)
        self.assertEqual(applied(snapshot_for(checks))[1]["LNX-16"]["outcome"], "observed")
        _, controls = applied(snapshot_for(checks), diskEncryptionRequired=True)
        self.assertEqual(controls["LNX-16"]["outcome"], "finding")
        self.assertIn("swap (sda4)", controls["LNX-16"]["reason"])

    def test_auditd_and_remote_logging_requirements(self):
        _, controls = applied(snapshot_for(), auditdRequired=True)
        self.assertEqual(controls["LNX-14"]["outcome"], "finding")
        _, controls = applied(snapshot_for(), remoteLoggingRequired=True)
        self.assertEqual(controls["LNX-14"]["outcome"], "tentative")
        rhel = snapshot_for(F.host_checks("rhel-9", True))
        _, controls = applied(rhel, auditdRequired=True, remoteLoggingRequired=True)
        self.assertEqual(controls["LNX-14"]["outcome"], "pass")

    def test_an_unknown_auditd_state_is_never_a_finding_and_never_a_pass(self):
        logging = ("journal.persistentdir=yes\nunit.systemd-journald=active\nunit.rsyslog=active\nunit.syslog-ng=inactive\n%sauthlog=auth.log\nrsyslog.remote=1\n")
        for answer, outcome in (("unit.auditd=inactive\n", "finding"), ("unit.auditd=failed\n", "finding"), ("unit.auditd=active\n", "pass"),
                                ("unit.auditd=\n", "observed"), ("", "observed"), ("unit.auditd=activating\n", "observed"), ("unit.auditd=garbage\n", "observed")):
            with self.subTest(answer=answer):
                checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-LOGGING", logging % answer)
                base = snapshot_for(checks)
                self.assertEqual(applied(base)[1]["LNX-14"]["outcome"], "pass")
                _, controls = applied(base, auditdRequired=True)
                self.assertEqual(controls["LNX-14"]["outcome"], outcome)
                if outcome == "observed":
                    self.assertIn("auditd holati aniqlanmadi", controls["LNX-14"]["reason"])
                    self.assertIn("noma’lum", controls["LNX-14"]["reason"])
                result, controls = applied(base, auditdRequired=True)
                self.assertEqual(sum(item["checkId"] == "LNX-14-AUDITD" for item in result["findings"]), 1 if outcome == "finding" else 0)

    def test_an_unknown_auditd_state_still_lets_the_remote_logging_rule_speak(self):
        logging = ("journal.persistentdir=yes\nunit.systemd-journald=active\nunit.rsyslog=active\nunit.syslog-ng=inactive\nunit.auditd=\nauthlog=auth.log\nrsyslog.remote=0\n")
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-LOGGING", logging)
        _, controls = applied(snapshot_for(checks), auditdRequired=True, remoteLoggingRequired=True)
        self.assertEqual(controls["LNX-14"]["outcome"], "tentative")
        self.assertIn("auditd holati aniqlanmadi", controls["LNX-14"]["reason"])
        self.assertIn("uzoq serverga", controls["LNX-14"]["reason"])

    def test_time_servers_outside_the_allowed_list_are_a_finding_and_unreadable_sources_are_tentative(self):
        _, controls = applied(snapshot_for(), allowedTimeServers=["ntp1.example.uz"])
        self.assertEqual(controls["LNX-19"]["outcome"], "finding")
        _, controls = applied(snapshot_for(), allowedTimeServers=["ntp1.example.uz", "NTP2.example.uz"])
        self.assertEqual(controls["LNX-19"]["outcome"], "pass")
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-TIME-SOURCES", "", 64)
        self.assertEqual(applied(snapshot_for(checks), allowedTimeServers=["x"])[1]["LNX-19"]["outcome"], "tentative")

    def test_privileged_containers_follow_the_allowed_names(self):
        docker = ("docker.unit=active\ndocker.socket=660 root docker\ndocker.tcp=\ndocker.api=ok\ndocker.containers=1\n"
                  "container=/agent|true|host|host|private||false||/var/run/docker.sock:/var/run/docker.sock,|SYS_ADMIN,\ndaemon.json=absent\n")
        checks = F.replace(F.host_checks("ubuntu-24.04", True), "LIN-DOCKER", docker)
        self.assertEqual(applied(snapshot_for(checks), allowedPrivilegedContainers=["web"])[1]["LNX-20"]["outcome"], "finding")
        self.assertEqual(applied(snapshot_for(checks), allowedPrivilegedContainers=["Agent"])[1]["LNX-20"]["outcome"], "pass")
        self.assertEqual(applied(snapshot_for(checks), passwordMinLength=8)[1]["LNX-20"]["outcome"], "observed")

    def test_enrich_applies_the_policy_and_leaves_the_stored_snapshot_alone(self):
        base = snapshot_for()
        before = json.dumps(base, sort_keys=True)
        result = enrich(base, {"policy": policy_of(allowedSudoUsers=["bob"])})
        self.assertEqual(json.dumps(base, sort_keys=True), before)
        self.assertEqual(next(item for item in result["devices"][0]["checks"] if item["id"] == "LNX-07")["outcome"], "finding")



def import_file(linux):
    from arkon.imports import parse_import
    data = canonical({"format": "arkon-platform-evidence-v1", "devices": [{"ip": "192.0.2.2", "linux": linux}]})
    with (patch("socket.getaddrinfo", side_effect=AssertionError("resolution")), patch("socket.create_connection", side_effect=AssertionError("connect"))):
        return parse_import("platform.json", data, "192.0.2.0/24")


class BackupEvidenceTests(unittest.TestCase):
    def test_backup_record_is_observed_with_its_age_and_never_judged_without_policy(self):
        row = evaluate_backup({"tool": "restic", "lastSuccessfulBackupUtc": "2026-12-01T02:00:00Z", "collectedAtUtc": "2026-12-08T10:00:00Z"})
        self.assertEqual((row[0], row[2], row[3]["ageDays"]), ("LNX-18", "observed", 7))

    def test_invalid_records_are_not_checked(self):
        bad = [None, [], {"tool": "x"}, {"tool": "", "lastSuccessfulBackupUtc": "2026-12-01T02:00:00Z", "collectedAtUtc": "2026-12-08T10:00:00Z"},
               {"tool": "x", "lastSuccessfulBackupUtc": "2026-12-09T02:00:00Z", "collectedAtUtc": "2026-12-08T10:00:00Z"},
               {"tool": "x", "lastSuccessfulBackupUtc": "yesterday", "collectedAtUtc": "2026-12-08T10:00:00Z"}]
        for value in bad:
            with self.subTest(value=value):
                self.assertEqual(evaluate_backup(value)[2], "not_checked")


class ImportedBackupFlowTests(unittest.TestCase):
    RECORD = {"backup": {"tool": "restic", "lastSuccessfulBackupUtc": "2026-11-20T02:00:00Z", "collectedAtUtc": "2026-12-08T10:00:00Z"}}

    def control(self, linux, **rules):
        shot = enrich(import_file(linux), {"policy": policy_of(**rules)})
        return {item["id"]: item for item in shot["devices"][0]["checks"]}["LNX-18"], shot

    def test_the_import_stores_the_backup_age_and_judges_it_only_with_a_policy(self):
        item, shot = self.control(self.RECORD)
        self.assertEqual((item["outcome"], item["assessment"], item["evidence"]["source"]), ("observed", "observed", "import"))
        self.assertEqual(item["evidence"]["details"]["ageDays"], 18)
        self.assertEqual(shot["findings"], [])

    def test_age_limit_gives_pass_or_finding_and_names_the_file_as_the_source(self):
        item, _ = self.control(self.RECORD, backupMaxAgeDays=30)
        self.assertEqual(item["assessment"], "pass")
        item, _ = self.control(self.RECORD, backupMaxAgeDays=7)
        self.assertEqual(item["assessment"], "finding")
        self.assertIn("operator taqdim etgan fayl dalili", item["reason"])

    def test_invalid_backup_sections_stay_not_checked_even_with_a_policy(self):
        item, _ = self.control({"backup": {"tool": "restic"}}, backupMaxAgeDays=7)
        self.assertEqual(item["outcome"], "not_checked")
        self.assertNotIn("policyCriterion", item)

    def test_the_existing_apparmor_section_still_works_next_to_backup(self):
        shot = enrich(import_file({"appArmorEnabled": True, "appArmorEnforceProfiles": 3, "appArmorComplainProfiles": 0, **self.RECORD}), {})
        ids = {item["id"]: item["assessment"] for item in shot["devices"][0]["checks"]}
        self.assertEqual((ids["LIN-APPARMOR-ENABLED"], ids["LNX-18"]), ("pass", "observed"))


if __name__ == "__main__":
    unittest.main()
