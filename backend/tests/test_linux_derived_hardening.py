"""LNX-09 ... LNX-12, LNX-14, LNX-16, LNX-17, LNX-18 and LNX-20 on fixtures and edge cases."""
from __future__ import annotations

import unittest

from backend.tests import linux_fixtures as F
from arkon.linux_analysis import linux_checks
from arkon.linux_commands import ABSENT, DENIED


def run(checks):
    results, findings = linux_checks(F.HOST, checks, [])
    return {item["id"]: item for item in results}, findings


def codes(findings):
    return sorted(item["checkId"] for item in findings)


def firewall(text, **flags):
    return F.replace(F.host_checks("debian-12"), "LIN-FIREWALL", text, **flags)


UNITS = "unit.firewalld=inactive\nunit.ufw=inactive\nunit.nftables=inactive\nunit.iptables=inactive\nunit.netfilter-persistent=inactive\n"


class FirewallTests(unittest.TestCase):
    def test_active_manager_passes_on_each_family(self):
        for distro in ("ubuntu-24.04", "rhel-9", "rocky-9", "almalinux-9"):
            with self.subTest(distro=distro):
                self.assertEqual(run(F.host_checks(distro))[0]["LNX-09"]["outcome"], "pass")

    def test_open_defaults_are_findings(self):
        zone = "unit.firewalld=active\nfirewalld.state=running\nfirewalld.zone=trusted\nkernelrules=needs-root\n"
        controls, findings = run(firewall(zone))
        self.assertEqual((controls["LNX-09"]["outcome"], codes(findings)), ("finding", ["LNX-09-OPEN"]))
        ufw = "unit.ufw=active\nufw.ENABLED=yes\nufw.DEFAULT_INPUT_POLICY=\"ACCEPT\"\nkernelrules=needs-root\n"
        self.assertEqual(run(firewall(ufw))[0]["LNX-09"]["outcome"], "finding")

    def test_kernel_filter_alone_passes_only_when_input_policy_denies(self):
        self.assertEqual(run(firewall(UNITS + "iptables.input=DROP\niptables.rules=3\nnft=unreadable\n"))[0]["LNX-09"]["outcome"], "pass")
        self.assertEqual(run(firewall(UNITS + "iptables.input=ACCEPT\niptables.rules=5\nnft=unreadable\n"))[0]["LNX-09"]["outcome"], "observed")

    def test_no_manager_no_rules_and_accept_policy_is_a_finding_only_when_everything_was_read(self):
        controls, findings = run(firewall(UNITS + "iptables.input=ACCEPT\niptables.rules=0\nnft.input=\nnft.rules=0\n"))
        self.assertEqual((controls["LNX-09"]["outcome"], codes(findings)), ("finding", ["LNX-09-NONE"]))
        unknown_units = "unit.firewalld=\nunit.ufw=\niptables.input=ACCEPT\niptables.rules=0\nnft=unreadable\n"
        controls, findings = run(firewall(unknown_units))
        self.assertEqual((controls["LNX-09"]["outcome"], findings), ("observed", []))

    def test_a_running_manager_whose_default_policy_could_not_be_read_is_not_a_pass(self):
        ufw = run(firewall("unit.ufw=active\nufw.ENABLED=yes\nkernelrules=needs-root\n"))[0]["LNX-09"]
        self.assertEqual(ufw["outcome"], "observed")
        self.assertIn("DEFAULT_INPUT_POLICY", ufw["reason"])
        zone = run(firewall("unit.firewalld=active\nfirewalld.state=running\nfirewalld.zone=\nkernelrules=needs-root\n"))[0]["LNX-09"]
        self.assertEqual(zone["outcome"], "observed")
        self.assertIn("o‘tdi berilmaydi", zone["reason"])

    def test_rules_that_need_root_are_permission_denied_not_assumed(self):
        item = run(firewall(UNITS + "kernelrules=needs-root\n"))[0]["LNX-09"]
        self.assertEqual(item["outcome"], "permission_denied")
        self.assertIn("root huquqi", item["reason"])
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-FIREWALL", "", ABSENT))[0]["LNX-09"]["outcome"], "not_applicable")
        self.assertEqual(run(firewall("unit.ufw=active\nufw.ENABLED=yes\n", truncated=True))[0]["LNX-09"]["outcome"], "not_checked")


class ServiceTests(unittest.TestCase):
    def test_legacy_service_is_a_finding_for_running_and_enabled_lists(self):
        running = F.DEFAULT_SERVICES + "telnet.service loaded active running Telnet\n"
        enabled = F.DEFAULT_ENABLED + "rsh.service enabled enabled\n"
        checks = F.replace(F.replace(F.host_checks(), "LIN-SERVICES", running), "LIN-UNITFILES", enabled)
        controls, findings = run(checks)
        self.assertEqual((controls["LNX-10"]["outcome"], controls["LNX-11"]["outcome"]), ("finding", "finding"))
        self.assertEqual(codes(findings), ["LNX-10-LEGACY", "LNX-11-LEGACY"])

    def test_ordinary_services_are_observed_with_the_full_list_in_the_fact(self):
        controls, findings = run(F.host_checks())
        self.assertEqual((controls["LNX-10"]["outcome"], controls["LNX-11"]["outcome"], findings), ("observed", "observed", []))
        self.assertEqual(controls["LNX-10"]["evidence"]["details"]["unitCount"], 4)
        self.assertTrue(controls["LNX-10"]["evidence"]["details"]["complete"])

    def test_the_observation_says_that_only_service_units_are_read(self):
        controls, _findings = run(F.host_checks())
        for identifier in ("LNX-10", "LNX-11"):
            self.assertIn(".service birliklari", controls[identifier]["reason"])
            self.assertIn("socket", controls[identifier]["reason"])

    def test_enabled_but_not_running_units_are_listed(self):
        enabled = F.DEFAULT_ENABLED + "backup.service enabled enabled\n"
        details = run(F.replace(F.host_checks(), "LIN-UNITFILES", enabled))[0]["LNX-11"]["evidence"]["details"]
        self.assertEqual(details["enabledNotRunning"], ["backup.service"])

    def test_invalid_empty_cut_or_denied_lists_are_unknown(self):
        for text in ("this is not a unit list\n", "", F.DEFAULT_SERVICES + "x.service loaded failed failed y\n"):
            with self.subTest(text=text[:20]):
                self.assertEqual(run(F.replace(F.host_checks(), "LIN-SERVICES", text))[0]["LNX-10"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-SERVICES", F.DEFAULT_SERVICES, truncated=True))[0]["LNX-10"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-UNITFILES", "", DENIED))[0]["LNX-11"]["outcome"], "permission_denied")


class FileModeTests(unittest.TestCase):
    def test_expected_modes_pass_including_ssh_keys_group_on_rhel(self):
        self.assertEqual(run(F.host_checks())[0]["LNX-12"]["outcome"], "pass")
        rhel = F.FILEMODES.replace("600|root|root|regular file|/etc/ssh/ssh_host_ed25519_key", "640|root|ssh_keys|regular file|/etc/ssh/ssh_host_ed25519_key")
        self.assertEqual(run(F.replace(F.host_checks("rhel-9"), "LIN-FILEMODES", rhel))[0]["LNX-12"]["outcome"], "pass")

    def test_rhel_family_shadow_files_have_mode_000_which_stat_prints_as_0(self):
        # RHEL, Rocky and AlmaLinux: ``stat -c %a`` prints ``0`` for /etc/shadow and /etc/gshadow
        for distro in ("rhel-9", "rocky-9", "almalinux-9"):
            item = run(F.host_checks(distro))[0]["LNX-12"]
            self.assertEqual(item["outcome"], "pass", distro)
            self.assertEqual(item["evidence"]["details"]["checkedFiles"], 15)
        self.assertIn("0|root|root|regular empty file|/etc/shadow", F.RHEL_FILEMODES)
        wide = F.RHEL_FILEMODES.replace("0|root|root|regular empty file|/etc/shadow\n", "664|root|root|regular file|/etc/shadow\n").replace("0|root|root|regular empty file|/etc/gshadow\n", "644|root|root|regular file|/etc/gshadow\n")
        controls, findings = run(F.replace(F.host_checks("rhel-9"), "LIN-FILEMODES", wide))
        self.assertEqual((controls["LNX-12"]["outcome"], codes(findings)), ("finding", ["LNX-12-MODE"]))
        self.assertEqual({row["path"] for row in controls["LNX-12"]["evidence"]["details"]["problems"]}, {"/etc/shadow", "/etc/gshadow"})
        for odd in ("00|root|root|regular file|/etc/shadow", "0000|root|root|regular file|/etc/shadow"):
            self.assertEqual(run(F.replace(F.host_checks("rhel-9"), "LIN-FILEMODES", F.RHEL_FILEMODES.replace("0|root|root|regular empty file|/etc/shadow", odd)))[0]["LNX-12"]["outcome"], "pass")
        for bad in ("8|root|root|regular file|/etc/shadow", "|root|root|regular file|/etc/shadow", "12345|root|root|regular file|/etc/shadow"):
            self.assertEqual(run(F.replace(F.host_checks("rhel-9"), "LIN-FILEMODES", F.RHEL_FILEMODES.replace("0|root|root|regular empty file|/etc/shadow", bad)))[0]["LNX-12"]["outcome"], "not_checked", bad)

    def test_world_readable_shadow_and_wide_host_key_are_findings_with_the_worst_severity(self):
        bad = F.FILEMODES.replace("640|root|shadow|regular file|/etc/shadow\n", "644|root|root|regular file|/etc/shadow\n").replace("600|root|root|regular file|/etc/ssh/ssh_host_ed25519_key", "644|root|root|regular file|/etc/ssh/ssh_host_ed25519_key")
        controls, findings = run(F.replace(F.host_checks(), "LIN-FILEMODES", bad))
        self.assertEqual(controls["LNX-12"]["outcome"], "finding")
        self.assertEqual((codes(findings), findings[0]["severity"]), (["LNX-12-MODE"], "Yuqori"))
        paths = {row["path"] for row in controls["LNX-12"]["evidence"]["details"]["problems"]}
        self.assertEqual(paths, {"/etc/shadow", "/etc/ssh/ssh_host_ed25519_key"})

    def test_wrong_owner_is_a_finding(self):
        bad = F.FILEMODES.replace("644|root|root|regular file|/etc/passwd\n", "644|alice|root|regular file|/etc/passwd\n")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-FILEMODES", bad))[0]["LNX-12"]["outcome"], "finding")

    def test_missing_required_file_prevents_pass_and_bad_rows_are_unknown(self):
        partial = F.FILEMODES.replace("644|root|root|regular file|/etc/group\n", "")
        item = run(F.replace(F.host_checks(), "LIN-FILEMODES", partial))[0]["LNX-12"]
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("/etc/group", item["reason"])
        for text in (F.FILEMODES + "garbage\n", F.FILEMODES + "644|root|root|regular file|/etc/passwd\n", ""):
            with self.subTest(text=text[-14:]):
                self.assertEqual(run(F.replace(F.host_checks(), "LIN-FILEMODES", text))[0]["LNX-12"]["outcome"], "not_checked")


class LogTests(unittest.TestCase):
    def test_journald_with_persistent_storage_or_auth_log_passes(self):
        for distro in ("ubuntu-24.04", "debian-12", "rhel-9"):
            with self.subTest(distro=distro):
                self.assertEqual(run(F.host_checks(distro))[0]["LNX-14"]["outcome"], "pass")
        self.assertTrue(run(F.host_checks("rhel-9"))[0]["LNX-14"]["evidence"]["details"]["auditdActive"])

    def test_no_logging_service_and_volatile_journal_without_auth_log_are_findings(self):
        dead = "journal.persistentdir=yes\nunit.systemd-journald=inactive\nunit.rsyslog=inactive\nunit.syslog-ng=inactive\nunit.auditd=inactive\nauthlog=none\nrsyslog.remote=0\n"
        controls, findings = run(F.replace(F.host_checks(), "LIN-LOGGING", dead))
        self.assertEqual((controls["LNX-14"]["outcome"], codes(findings)), ("finding", ["LNX-14-NONE"]))
        volatile = dead.replace("persistentdir=yes", "persistentdir=no").replace("journald=inactive", "journald=active")
        controls, findings = run(F.replace(F.host_checks(), "LIN-LOGGING", volatile))
        self.assertEqual((controls["LNX-14"]["outcome"], codes(findings)), ("finding", ["LNX-14-VOLATILE"]))

    def test_unknown_unit_states_and_unreadable_output_are_not_a_verdict(self):
        unknown = "journal.persistentdir=no\nunit.systemd-journald=\nunit.rsyslog=\nunit.syslog-ng=\nunit.auditd=\nauthlog=none\nrsyslog.remote=\n"
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-LOGGING", unknown))[0]["LNX-14"]["outcome"], "observed")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-LOGGING", "", ABSENT))[0]["LNX-14"]["outcome"], "not_applicable")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-LOGGING", unknown, truncated=True))[0]["LNX-14"]["outcome"], "not_checked")


class EncryptionTests(unittest.TestCase):
    def test_luks_root_passes_and_boot_partitions_are_not_required_to_be_encrypted(self):
        item = run(F.host_checks())[0]["LNX-16"]
        self.assertEqual(item["outcome"], "pass")
        self.assertTrue(item["evidence"]["details"]["rootEncrypted"])

    def test_plain_volumes_are_observed_without_a_policy(self):
        item = run(F.replace(F.host_checks(), "LIN-BLOCK", F.BLOCK_PLAIN))[0]["LNX-16"]
        self.assertEqual(item["outcome"], "observed")
        self.assertEqual(item["evidence"]["details"]["unencryptedMounts"], ["/", "/data"])

    def test_plain_swap_next_to_an_encrypted_root_is_not_a_pass(self):
        plain_swap = F.BLOCK + 'NAME="sda4" KNAME="sda4" PKNAME="sda" TYPE="part" FSTYPE="swap" MOUNTPOINT="[SWAP]"\n'
        item = run(F.replace(F.host_checks(), "LIN-BLOCK", plain_swap))[0]["LNX-16"]
        self.assertEqual(item["outcome"], "observed")
        self.assertEqual(item["evidence"]["details"]["unencryptedSwap"], ["sda4"])
        self.assertIn("swap", item["reason"])
        no_swap = run(F.host_checks())[0]["LNX-16"]
        self.assertEqual((no_swap["outcome"], no_swap["evidence"]["details"]["unencryptedSwap"]), ("pass", []))
        self.assertIn("swap) hajmi topilmadi", no_swap["reason"])

    def test_lvm_on_luks_chain_is_followed(self):
        text = ('NAME="sda" KNAME="sda" PKNAME="" TYPE="disk" FSTYPE="" MOUNTPOINT=""\nNAME="sda2" KNAME="sda2" PKNAME="sda" TYPE="part" FSTYPE="crypto_LUKS" MOUNTPOINT=""\n'
                'NAME="luks" KNAME="dm-0" PKNAME="sda2" TYPE="crypt" FSTYPE="LVM2_member" MOUNTPOINT=""\nNAME="vg-root" KNAME="dm-1" PKNAME="dm-0" TYPE="lvm" FSTYPE="ext4" MOUNTPOINT="/"\n'
                'NAME="vg-swap" KNAME="dm-2" PKNAME="dm-0" TYPE="lvm" FSTYPE="swap" MOUNTPOINT="[SWAP]"\n')
        item = run(F.replace(F.host_checks(), "LIN-BLOCK", text))[0]["LNX-16"]
        self.assertEqual(item["outcome"], "pass")
        self.assertIn("swap", item["reason"])

    def test_missing_root_device_malformed_rows_and_denied_are_unknown(self):
        no_root = 'NAME="sda" KNAME="sda" PKNAME="" TYPE="disk" FSTYPE="" MOUNTPOINT=""\n'
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-BLOCK", no_root))[0]["LNX-16"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-BLOCK", F.BLOCK + "oops\n"))[0]["LNX-16"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-BLOCK", F.BLOCK + F.BLOCK.splitlines()[0] + "\n"))[0]["LNX-16"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-BLOCK", "", ABSENT))[0]["LNX-16"]["outcome"], "not_applicable")


class ScheduledTaskTests(unittest.TestCase):
    def test_cron_jobs_and_timers_are_listed_and_user_crontabs_need_root_is_stated(self):
        item = run(F.host_checks())[0]["LNX-17"]
        details = item["evidence"]["details"]
        self.assertEqual((item["outcome"], details["cronJobCount"], len(details["enabledTimers"]), details["complete"]), ("observed", 3, 3, False))
        self.assertIn("root huquqini", item["reason"])

    def test_program_in_a_world_writable_directory_is_a_finding(self):
        bad = F.CRON + F.block("/etc/cron.d/evil", "*/5 * * * * root /tmp/update.sh")
        controls, findings = run(F.replace(F.host_checks(), "LIN-CRON", bad))
        self.assertEqual((controls["LNX-17"]["outcome"], codes(findings)), ("finding", ["LNX-17-WRITABLE"]))
        home = F.CRON + F.block("/etc/cron.d/home", "0 1 * * * root /home/alice/job.sh")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-CRON", home))[0]["LNX-17"]["outcome"], "finding")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-CRON", F.CRON + F.block("/etc/cron.d/ok", "0 1 * * * alice /home/alice/job.sh")))[0]["LNX-17"]["outcome"], "observed")

    def test_unreadable_cron_still_reports_timers_but_is_never_complete(self):
        item = run(F.replace(F.host_checks(), "LIN-CRON", "", DENIED))[0]["LNX-17"]
        self.assertEqual(item["outcome"], "observed")
        self.assertFalse(item["evidence"]["details"]["cronReadable"])
        both = F.replace(F.replace(F.host_checks(), "LIN-CRON", "", DENIED), "LIN-TIMERS", "", DENIED)
        self.assertEqual(run(both)[0]["LNX-17"]["outcome"], "permission_denied")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-CRON", F.CRON + "not a cron line\n"))[0]["LNX-17"]["outcome"], "not_checked")
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-TIMERS", "garbage line here\n"))[0]["LNX-17"]["outcome"], "not_checked")

    def test_user_crontabs_read_as_root_are_judged_too(self):
        text = F.CRON.replace("usercron=needs-root\n", "") + "\n##ARKON-USERCRON alice\n*/10 * * * * /var/tmp/x.sh\n"
        controls, findings = run(F.replace(F.host_checks(), "LIN-CRON", text))
        self.assertEqual(controls["LNX-17"]["outcome"], "finding")
        self.assertEqual(controls["LNX-17"]["evidence"]["details"]["riskyJobs"][0]["user"], "alice")


class BackupTests(unittest.TestCase):
    def test_live_ssh_never_passes_backup_and_says_where_the_evidence_comes_from(self):
        item = run(F.host_checks("ubuntu-24.04"))[0]["LNX-18"]
        self.assertEqual(item["outcome"], "not_checked")
        self.assertIn("oflayn", item["reason"])
        packages = F.UBUNTU_PACKAGES + "dpkg\trestic\tinstalled\t0.16.4-1\trestic\t0.16.4-1\n"
        tool = run(F.replace(F.host_checks("ubuntu-24.04"), "LIN-PACKAGES", packages))[0]["LNX-18"]
        self.assertEqual(tool["outcome"], "observed")
        self.assertIn("restic", tool["reason"])
        self.assertFalse(tool["evidence"]["details"]["lastBackupKnown"])
        self.assertEqual(run(F.replace(F.host_checks(), "LIN-PACKAGES", "", 127))[0]["LNX-18"]["outcome"], "not_checked")


DOCKER = ("docker.unit=active\ndocker.socket=660 root docker\ndocker.tcp=\ndocker.api=ok\ndocker.info=[name=apparmor] live=true\ndocker.containers=2\n"
          "container=/web|false|bridge||private||false|1000||\ncontainer=/db|false|bridge||private||false|999|/srv/db:/var/lib/db|\n"
          "daemon.json=present\n##ARKON-FILE /etc/docker/daemon.json\n{\"live-restore\": true}\n\n")


class DockerTests(unittest.TestCase):
    def docker(self, text, **flags):
        return run(F.replace(F.host_checks(), "LIN-DOCKER", text, **flags))

    def test_clean_docker_passes(self):
        controls, findings = self.docker(DOCKER)
        self.assertEqual((controls["LNX-20"]["outcome"], findings), ("pass", []))
        self.assertEqual(controls["LNX-20"]["evidence"]["details"]["containersListed"], 2)

    def test_not_installed_is_not_applicable_and_denied_api_is_observation_only(self):
        self.assertEqual(run(F.host_checks())[0]["LNX-20"]["outcome"], "not_applicable")
        denied = "docker.unit=active\ndocker.socket=660 root docker\ndocker.tcp=\ndocker.api=denied\n"
        controls, _ = self.docker(denied)
        self.assertEqual(controls["LNX-20"]["outcome"], "observed")
        self.assertFalse(controls["LNX-20"]["evidence"]["details"]["complete"])

    def test_plain_tcp_api_and_world_writable_socket_are_findings(self):
        text = DOCKER.replace("docker.tcp=", "docker.tcp=0.0.0.0:2375,").replace("660 root docker", "666 root docker")
        controls, findings = self.docker(text)
        self.assertEqual((controls["LNX-20"]["outcome"], codes(findings)), ("finding", ["LNX-20-SOCKET", "LNX-20-TCP"]))
        self.assertEqual(next(item for item in findings if item["checkId"] == "LNX-20-TCP")["severity"], "Kritik")
        loopback = self.docker(DOCKER.replace("docker.tcp=", "docker.tcp=127.0.0.1:2375,"))[0]["LNX-20"]
        self.assertEqual(loopback["outcome"], "pass")

    def test_daemon_json_tcp_host_without_tls_is_a_finding_and_with_tls_on_2376_is_not(self):
        plain = DOCKER.replace('{"live-restore": true}', '{"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"]}')
        self.assertEqual(self.docker(plain)[0]["LNX-20"]["outcome"], "finding")
        tls = DOCKER.replace('{"live-restore": true}', '{"hosts": ["tcp://0.0.0.0:2376"], "tlsverify": true}')
        self.assertEqual(self.docker(tls)[0]["LNX-20"]["outcome"], "pass")

    def test_privileged_host_network_socket_mount_and_capabilities_are_listed_not_passed(self):
        text = DOCKER.replace("container=/web|false|bridge||private||false|1000||", "container=/agent|true|host|host|private||false||/var/run/docker.sock:/var/run/docker.sock,|SYS_ADMIN,")
        controls, findings = self.docker(text)
        item = controls["LNX-20"]
        self.assertEqual((item["outcome"], findings), ("observed", []))
        risky = item["evidence"]["details"]["riskyContainers"]
        self.assertEqual(risky[0]["name"], "agent")
        self.assertEqual(set(risky[0]["reasons"]) >= {"privileged", "host tarmog‘i", "host PID"}, True)
        self.assertTrue(any("xavfli ulash" in reason for reason in risky[0]["reasons"]))

    def test_incomplete_container_list_or_malformed_row_prevents_pass(self):
        self.assertEqual(self.docker(DOCKER.replace("docker.containers=2", "docker.containers=3"))[0]["LNX-20"]["outcome"], "observed")
        self.assertEqual(self.docker(DOCKER + "container=broken\n")[0]["LNX-20"]["outcome"], "observed")
        self.assertEqual(self.docker(DOCKER, truncated=True)[0]["LNX-20"]["outcome"], "not_checked")
        self.assertEqual(self.docker(DOCKER.replace("false|1000||", "false|1000||", 1) + "docker.containers=1\n")[0]["LNX-20"]["outcome"], "observed")

    def outcome(self, text):
        return self.docker(text)[0]["LNX-20"]

    def test_unparsable_daemon_json_is_not_a_pass_basis(self):
        # a broken file could hold ``"hosts": ["tcp://0.0.0.0:2375"]``: its content is unknown, so the control is never a pass
        item = self.outcome(DOCKER.replace('{"live-restore": true}', "{ broken"))
        self.assertEqual(item["outcome"], "observed")
        self.assertIs(item["evidence"]["details"]["daemonJsonRead"], False)
        self.assertIs(item["evidence"]["details"]["complete"], False)
        self.assertIn("daemon.json", item["reason"])
        for broken in ("[1, 2]", '"text"', '{"hosts": "tcp://0.0.0.0:2375"}', '{"hosts": [1]}', "", "{\"a\": 1} trailing"):
            self.assertEqual(self.outcome(DOCKER.replace('{"live-restore": true}', broken))["outcome"], "observed", broken)

    def test_every_missing_input_of_the_rule_prevents_a_pass(self):
        # ss missing: the listening ports are unknown (the command says so), not "no listener"
        no_ss = DOCKER.replace("docker.tcp=\n", "docker.tcp=unknown\n")
        item = self.outcome(no_ss)
        self.assertEqual(item["outcome"], "observed")
        self.assertIs(item["evidence"]["details"]["tcpListenersMeasured"], False)
        self.assertIn("ss vositasi", item["reason"])
        self.assertEqual(self.outcome(DOCKER.replace("docker.tcp=\n", ""))["outcome"], "observed")
        # stat of the socket failed: the line is printed empty (or is missing)
        self.assertEqual(self.outcome(DOCKER.replace("docker.socket=660 root docker\n", "docker.socket=\n"))["outcome"], "observed")
        self.assertEqual(self.outcome(DOCKER.replace("docker.socket=660 root docker\n", ""))["outcome"], "observed")
        self.assertEqual(self.outcome(DOCKER.replace("docker.socket=660 root docker", "docker.socket=rw root docker"))["outcome"], "observed")
        # daemon.json exists but cannot be read, or the answer does not say anything about it
        unreadable = self.outcome(DOCKER.replace("daemon.json=present\n##ARKON-FILE /etc/docker/daemon.json\n{\"live-restore\": true}\n", "daemon.json=unreadable\n"))
        self.assertEqual(unreadable["outcome"], "observed")
        self.assertEqual(unreadable["evidence"]["details"]["daemonJsonState"], "unreadable")
        self.assertEqual(self.outcome(DOCKER.replace("daemon.json=present\n##ARKON-FILE /etc/docker/daemon.json\n{\"live-restore\": true}\n", ""))["outcome"], "observed")
        # the file is announced but its block is missing
        self.assertEqual(self.outcome(DOCKER.replace("##ARKON-FILE /etc/docker/daemon.json\n{\"live-restore\": true}\n", ""))["outcome"], "observed")
        # all of it known: pass, with or without a daemon file
        self.assertEqual(self.outcome(DOCKER)["outcome"], "pass")
        absent = self.outcome(DOCKER.replace("daemon.json=present\n##ARKON-FILE /etc/docker/daemon.json\n{\"live-restore\": true}\n", "daemon.json=absent\n"))
        self.assertEqual((absent["outcome"], absent["evidence"]["details"]["daemonJsonState"]), ("pass", "absent"))

    def test_a_string_that_only_looks_like_true_does_not_switch_tls_on(self):
        text = DOCKER.replace('{"live-restore": true}', '{"hosts": ["tcp://0.0.0.0:2376"], "tlsverify": "false"}')
        self.assertEqual(self.outcome(text)["outcome"], "finding")

    def test_listeners_on_specific_addresses_and_bracketed_ipv6_are_exposed(self):
        for address in ("10.1.2.3:2375", "[2001:db8::1]:2375", "[::]:2375", "*:2375", "0.0.0.0:2375"):
            controls, findings = self.docker(DOCKER.replace("docker.tcp=", f"docker.tcp={address},"))
            self.assertEqual((controls["LNX-20"]["outcome"], codes(findings)), ("finding", ["LNX-20-TCP"]), address)
        for address in ("127.0.0.1:2375", "[::1]:2376"):
            self.assertEqual(self.outcome(DOCKER.replace("docker.tcp=", f"docker.tcp={address},"))["outcome"], "pass", address)


if __name__ == "__main__":
    unittest.main()
