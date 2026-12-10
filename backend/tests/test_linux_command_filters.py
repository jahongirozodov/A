"""The fixed read-only commands, run for real against sample files on this machine's shell, and their output read by the real controls.

A temporary tree stands in for ``/etc``, ``/root`` and ``/var/run`` (the command text is rewritten to point into it; nothing outside the
tree is read and nothing is written to it by a command). ``docker`` and ``ss`` are tiny stand-ins placed in a private ``PATH``; the
``PATH`` holds nothing else but the tools the commands use, so an absent ``ss`` is really absent. These tests prove what the commands
print: secrets are filtered on the target, ``stat`` prints mode 000 as ``0``, a ``#uid`` rule survives the sudoers filter and the
markers that tell "not read" from "nothing found" are present."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from backend.tests import linux_fixtures as F
from arkon.linux_analysis import linux_checks
from arkon.linux_commands import ABSENT, DENIED, SSH_COMMANDS
from arkon.linux_read import parse_group, parse_passwd, parse_shadow

COMMANDS = {identifier: command for identifier, _title, command, _limit in SSH_COMMANDS}
TOOLS = ("awk", "sed", "grep", "tr", "head", "stat", "cat", "id", "uname")
SH = shutil.which("sh")
AVAILABLE = os.name != "nt" and SH is not None and all(shutil.which(tool) for tool in TOOLS)
IS_ROOT = getattr(os, "geteuid", lambda: 1)() == 0

FAKE_DOCKER = """#!/bin/sh
case "$1" in
  info) [ "$2" = "--format" ] && echo "docker.info=[name=seccomp] live=false"; exit 0 ;;
  ps) exit 0 ;;
esac
exit 1
"""
DENIED_DOCKER = "#!/bin/sh\nexit 1\n"


def fake_systemctl(**states):
    """``systemctl is-active <unit>`` prints the state given for that unit (``inactive`` for any other); every other sub-command fails."""
    cases = "".join(f'  {unit}) echo "{state}" ;;\n' for unit, state in states.items())
    return f'#!/bin/sh\n[ "$1" = is-active ] || exit 1\ncase "$2" in\n{cases}  *) echo inactive ;;\nesac\nexit 0\n'


def recording_tool(marker, output=""):
    """A stand-in that appends one line per call to ``marker`` (the proof that it was, or was never, run) and prints ``output``."""
    return f'#!/bin/sh\necho "$0 $*" >> "{marker}"\nprintf \'%s\' \'{output}\'\nexit 0\n'


def fake_ss(listeners):
    rows = "".join(f"LISTEN 0 4096 {address} 0.0.0.0:*\n" for address in listeners)
    return f"#!/bin/sh\nprintf '%s' '{rows}'\n"


@unittest.skipUnless(AVAILABLE, "a POSIX shell with awk, sed, grep, tr, head and stat is required")
class CommandBase(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="arkon-cmd-"))
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for tool in TOOLS:
            (self.bin / tool).symlink_to(shutil.which(tool))
        self.addCleanup(shutil.rmtree, self.root, True)

    def put(self, path, text="", mode=0o644):
        target = self.root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        target.chmod(mode)
        return target

    def tool(self, name, script):
        path = self.bin / name
        path.write_text(script, encoding="utf-8")
        path.chmod(0o755)

    def run_command(self, identifier):
        """(exit code, output) of one command with the tree standing in for the host's file system."""
        command = re.sub(r"(?<![\w/.-])/(etc|boot|root|var|sys)(?=[/ \"]|$)", lambda match: f"{self.root}/{match.group(1)}", COMMANDS[identifier])
        done = subprocess.run([SH, "-c", command], capture_output=True, text=True, timeout=30, env={"PATH": str(self.bin), "LC_ALL": "C"}, cwd=self.root)
        return done.returncode, done.stdout.replace(str(self.root), "")

    def control(self, identifier, output, code=0, distro="ubuntu-24.04", **more):
        results, findings = linux_checks(F.HOST, F.replace(F.host_checks(distro, True, **more), identifier, output, code), [])
        return {item["id"]: item for item in results}, findings


class SecretFilterTests(CommandBase):
    CANARIES = ("PWHASH-CANARY", "GHASH-CANARY", "SHADOWHASH-CANARY", "hunter2", "SPLUNK-CANARY", "BASIC-CANARY", "CRONARG-CANARY", "Room 4", "555-0100")

    def test_passwd_and_group_are_printed_without_password_fields_or_comments(self):
        self.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nold:$1$abc$PWHASH-CANARY:1001:1001:Old User,Room 4,555-0100,:/home/old:/bin/sh\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n")
        self.put("/etc/group", "root:x:0:\nsudo:GHASH-CANARY:27:alice,old\nold:x:1001:\nalice:x:1000:\n")
        code, passwd = self.run_command("LIN-PASSWD")
        self.assertEqual(code, 0)
        code, group = self.run_command("LIN-GROUP")
        self.assertEqual(code, 0)
        for text in (passwd, group):
            for canary in self.CANARIES:
                self.assertNotIn(canary, text)
        rows, bad = parse_passwd(passwd)
        self.assertEqual((bad, [row[0] for row in rows], rows[1][4]), (0, ["root", "old", "alice"], "/bin/sh"))
        self.assertEqual(parse_group(group)[1], 0)
        self.assertIn("sudo:x:27:alice,old", group)

    def test_every_password_hash_stays_out_of_every_answer_that_reads_such_a_file(self):
        self.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nold:$1$abc$PWHASH-CANARY:1001:1001:Old User,Room 4,555-0100,:/home/old:/bin/sh\n")
        self.put("/etc/group", "root:x:0:\nsudo:GHASH-CANARY:27:old\n")
        self.put("/etc/shadow", "root:$6$x$SHADOWHASH-CANARY:19800:0:99999:7:::\nold:!:19800:0:99999:7:::\n", 0o600)
        self.put("/etc/pam.d/common-password", "password sufficient pam_mysql.so user=u passwd=hunter2 db=x\n")
        self.put("/etc/crontab", "17 * * * * root /opt/job.sh --token=CRONARG-CANARY\n")
        self.put("/etc/docker/daemon.json", '{"log-opts": {"splunk-token": "SPLUNK-CANARY"}, "proxies": {"http-proxy": "http://u:BASIC-CANARY@proxy:3128"}}')
        self.tool("docker", DENIED_DOCKER)
        self.tool("systemctl", fake_systemctl(docker="active"))
        for identifier in ("LIN-PASSWD", "LIN-GROUP", "LIN-SHADOW", "LIN-PAM", "LIN-CRON", "LIN-DOCKER"):
            _code, output = self.run_command(identifier)
            self.assertTrue(output.strip(), identifier)
            for canary in self.CANARIES:
                self.assertNotIn(canary, output, f"{identifier}: {canary}")

    def test_the_filtered_accounts_are_judged_by_the_real_control(self):
        self.put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:$6$x$PWHASH-CANARY:1000:1000:Alice,,,:/home/alice:/bin/bash\n")
        self.put("/etc/group", "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\n")
        _c, passwd = self.run_command("LIN-PASSWD")
        _c, group = self.run_command("LIN-GROUP")
        checks = F.replace(F.replace(F.host_checks("ubuntu-24.04", True), "LIN-PASSWD", passwd), "LIN-GROUP", group)
        results, _findings = linux_checks(F.HOST, checks, [])
        controls = {item["id"]: item for item in results}
        self.assertEqual(controls["LNX-06"]["outcome"], "pass")
        self.assertEqual(controls["LNX-07"]["evidence"]["details"]["effectiveFullUsers"], ["alice", "root"])
        self.assertNotIn("PWHASH-CANARY", repr(checks))

    def test_pam_arguments_that_may_hold_a_secret_are_redacted_and_the_policy_values_survive(self):
        self.put("/etc/pam.d/common-password", "# comment\npassword requisite pam_pwquality.so retry=3 minlen=12 dcredit=-1\n"
                 "password sufficient pam_mysql.so user=a PASSWD=hunter2 db=x Password=abc\n"
                 "password [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt remember=5\n"
                 "auth required pam_krb5.so keytab=/etc/k.tab use_first_pass token=zz\n")
        code, output = self.run_command("LIN-PAM")
        self.assertEqual(code, 0)
        self.assertNotIn("hunter2", output)
        self.assertNotIn("=abc", output)
        self.assertIn("PASSWD=[redacted]", output)
        self.assertIn("minlen=12 dcredit=-1", output)
        self.assertIn("remember=5", output)
        self.assertIn("use_first_pass", output)
        facts = self.control("LIN-PAM", output)[0]["LNX-13"]["evidence"]["details"]
        self.assertEqual((facts["minLength"], facts["history"]), (12, 5))

    def test_daemon_json_values_of_secret_like_keys_never_leave_the_host_and_the_file_stays_json(self):
        self.put("/etc/docker/daemon.json", '{\n  "hosts": ["tcp://0.0.0.0:2375", "unix:///var/run/docker.sock"],\n  "log-driver": "splunk",\n'
                 '  "log-opts": {"splunk-token": "SPLUNK-CANARY", "Splunk-Url": "https://u:BASIC-CANARY@splunk.example:8088"},\n'
                 '  "proxies": {"http-proxy": "http://bob:hunter2@proxy:3128"},\n  "tlsverify": false, "x-api-KEY":\n "SPLUNK-CANARY",\n  "authorization-plugins": ["a", "b"],\n'
                 '  "registry-auths": {"r": {"auth": "SPLUNK-CANARY"}}, "max-concurrent-downloads": 3\n}\n')
        self.tool("docker", DENIED_DOCKER)
        self.tool("systemctl", fake_systemctl(docker="active"))
        code, output = self.run_command("LIN-DOCKER")
        self.assertEqual(code, 0)
        for canary in ("SPLUNK-CANARY", "BASIC-CANARY", "hunter2"):
            self.assertNotIn(canary, output)
        self.assertIn('"splunk-token": "[redacted]"', output)
        self.assertEqual(output.count("\n##ARKON-FILE"), 1)
        # the keys the rule needs are still there: the exposed plain TCP host is still found
        controls, findings = self.control("LIN-DOCKER", output)
        self.assertEqual(controls["LNX-20"]["outcome"], "finding")
        self.assertEqual(controls["LNX-20"]["evidence"]["details"]["daemonJsonRead"], True)
        self.assertEqual(controls["LNX-20"]["evidence"]["details"]["daemonHosts"], ["tcp://0.0.0.0:2375", "unix:///var/run/docker.sock"])
        self.assertEqual([item["checkId"] for item in findings if item["checkId"].startswith("LNX-20")], ["LNX-20-TCP"])


    def test_flat_arrays_under_secret_like_keys_and_more_key_words_are_redacted_without_breaking_the_json(self):
        self.put("/etc/docker/daemon.json", '{"registry-auth-blob": ["ARR-CANARY", "x]y-CANARY", 7], "pw": "PW-CANARY", "splunk-hec-x": "HEC-CANARY", "login-name": "LOGIN-CANARY",\n'
                 '"hosts": ["unix:///var/run/docker.sock", "tcp://127.0.0.1:2376"], "tlsverify": true, "userns-remap": "default", "insecure-registries": ["registry.local:5000"]}')
        self.tool("docker", DENIED_DOCKER)
        self.tool("systemctl", fake_systemctl(docker="active"))
        code, output = self.run_command("LIN-DOCKER")
        self.assertEqual(code, 0)
        for canary in ("ARR-CANARY", "x]y-CANARY", "PW-CANARY", "HEC-CANARY", "LOGIN-CANARY"):
            self.assertNotIn(canary, output)
        self.assertIn('"registry-auth-blob": "[redacted]"', output)
        # everything the rule reads is still there and the file still parses
        controls, _findings = self.control("LIN-DOCKER", output)
        details = controls["LNX-20"]["evidence"]["details"]
        self.assertEqual((details["daemonJsonRead"], details["daemonHosts"], details["tlsVerify"], details["usernsRemap"]),
                         (True, ["unix:///var/run/docker.sock", "tcp://127.0.0.1:2376"], True, True))
        self.assertIn('"insecure-registries": ["registry.local:5000"]', output)


class SudoersFilterTests(CommandBase):
    def test_uid_rules_and_include_directives_survive_while_comments_do_not(self):
        self.put("/etc/sudoers", "# comment\n#\n#1001 ALL=(ALL) NOPASSWD: ALL\n  #includedir /etc/sudoers.d\n#include /opt/extra\n#ifxyz not a directive\nroot ALL=(ALL) ALL\n", 0o440)
        code, output = self.run_command("LIN-SUDOERS")
        self.assertEqual(code, 0)
        lines = [line for line in output.splitlines() if line.strip()]
        self.assertEqual(lines, ["##ARKON-FILE /etc/sudoers", "#1001 ALL=(ALL) NOPASSWD: ALL", "  #includedir /etc/sudoers.d", "#include /opt/extra", "root ALL=(ALL) ALL"])

    def test_the_uid_rule_reaches_the_control_and_the_policy_judges_the_account_it_names(self):
        self.put("/etc/sudoers", "#1001 ALL=(ALL) NOPASSWD: ALL\n#includedir /etc/sudoers.d\nroot ALL=(ALL) ALL\n", 0o440)
        _code, output = self.run_command("LIN-SUDOERS")
        details = self.control("LIN-SUDOERS", output)[0]["LNX-07"]["evidence"]["details"]
        self.assertEqual((details["effectiveFullUsers"], details["noPasswordFullPrincipals"], details["complete"]), (["bob", "root"], ["#1001"], True))

    def test_unreadable_and_absent_sudoers_use_the_exit_codes_of_the_convention(self):
        self.assertEqual(self.run_command("LIN-SUDOERS")[0], ABSENT)
        self.put("/etc/sudoers", "root ALL=(ALL) ALL\n", 0o000)
        self.assertEqual(self.run_command("LIN-SUDOERS")[0], 0 if IS_ROOT else DENIED)


class FileModeTests(CommandBase):
    def build(self, shadow_mode=0o000):
        self.put("/etc/passwd", "root:x:0:0::/root:/bin/sh\n", 0o644)
        self.put("/etc/group", "root:x:0:\n", 0o644)
        self.put("/etc/shadow", "", shadow_mode)
        self.put("/etc/gshadow", "", 0o000)
        self.put("/etc/ssh/sshd_config", "PermitRootLogin no\n", 0o600)
        self.put("/etc/sudoers", "", 0o440)
        (self.root / "root").mkdir(exist_ok=True)
        (self.root / "root").chmod(0o550)

    def owned_by_root(self, output):
        """The sample files belong to the user running the tests; the control judges owners, so they are written as root."""
        user, group = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip(), subprocess.run(["id", "-gn"], capture_output=True, text=True).stdout.strip()
        return output.replace(f"|{user}|{group}|", "|root|root|")

    def test_stat_prints_mode_000_as_0_and_the_control_reads_it_as_a_pass(self):
        self.build()
        code, output = self.run_command("LIN-FILEMODES")
        self.assertEqual(code, 0)
        self.assertRegex(output, r"(?m)^0\|[^|]+\|[^|]+\|regular empty file\|/etc/shadow$")
        self.assertRegex(output, r"(?m)^0\|[^|]+\|[^|]+\|regular empty file\|/etc/gshadow$")
        controls, findings = self.control("LIN-FILEMODES", self.owned_by_root(output), distro="rhel-9")
        self.assertEqual((controls["LNX-12"]["outcome"], findings), ("pass", []))
        self.assertNotIn("yaroqsiz", controls["LNX-12"]["reason"])

    def test_wide_group_or_other_bits_on_shadow_are_a_finding(self):
        self.build(shadow_mode=0o664)
        code, output = self.run_command("LIN-FILEMODES")
        self.assertEqual(code, 0)
        controls, findings = self.control("LIN-FILEMODES", self.owned_by_root(output), distro="rhel-9")
        self.assertEqual(controls["LNX-12"]["outcome"], "finding")
        self.assertEqual({row["path"] for row in controls["LNX-12"]["evidence"]["details"]["problems"]}, {"/etc/shadow"})
        self.assertEqual([item["checkId"] for item in findings if item["checkId"].startswith("LNX-12")], ["LNX-12-MODE"])


class ShadowTests(CommandBase):
    def test_lines_with_eight_or_nine_fields_are_read_and_shorter_ones_are_dropped(self):
        self.put("/etc/shadow", "a:$6$x$SHADOWHASH-CANARY:19000:0:99999:7:::\nb:!:19000:0:99999:7::\nc:*:1:2:3:4:5:6\nd:x:1\ne::19000:0:99999:7:::\n", 0o600)
        code, output = self.run_command("LIN-SHADOW")
        self.assertEqual(code, 0)
        self.assertNotIn("SHADOWHASH-CANARY", output)
        rows, bad = parse_shadow(output)
        self.assertEqual((bad, [(row["name"], row["state"]) for row in rows]), (0, [("a", "set"), ("b", "locked"), ("c", "locked"), ("e", "empty")]))


class DockerCommandTests(CommandBase):
    def docker_ready(self, listeners=None, socket_mode=0o660, daemon_json=None, unit="active"):
        """Docker is installed; ``unit`` is what ``systemctl is-active docker`` prints (None: there is no systemctl). Every call of the client is recorded."""
        self.calls = self.root / "docker-calls"
        self.tool("docker", FAKE_DOCKER.replace("case ", f'echo "$*" >> "{self.calls}"\ncase ', 1))
        if unit is not None:
            self.tool("systemctl", fake_systemctl(docker=unit))
        if listeners is not None:
            self.tool("ss", fake_ss(listeners))
        if socket_mode is not None:
            self.put("/var/run/docker.sock", "", socket_mode)
        if daemon_json is not None:
            self.put("/etc/docker/daemon.json", daemon_json)

    def answer(self):
        code, output = self.run_command("LIN-DOCKER")
        self.assertEqual(code, 0)
        return output

    def test_docker_that_is_not_installed_is_absent(self):
        self.assertEqual(self.run_command("LIN-DOCKER")[0], ABSENT)

    def test_everything_known_and_clean_is_a_pass(self):
        self.docker_ready(listeners=["127.0.0.1:631"], daemon_json='{"live-restore": true}')
        output = self.answer()
        self.assertIn("docker.tcp=\n", output)
        self.assertIn("daemon.json=present\n", output)
        controls, findings = self.control("LIN-DOCKER", output)
        self.assertEqual((controls["LNX-20"]["outcome"], findings), ("pass", []))

    def test_without_ss_the_listening_ports_are_reported_unknown_and_there_is_no_pass(self):
        self.docker_ready(listeners=None, daemon_json='{"live-restore": true}')
        output = self.answer()
        self.assertIn("docker.tcp=unknown\n", output)
        item = self.control("LIN-DOCKER", output)[0]["LNX-20"]
        self.assertEqual(item["outcome"], "observed")
        self.assertIn("ss vositasi", item["reason"])

    def test_a_failing_ss_is_unknown_too(self):
        self.docker_ready(listeners=None, daemon_json="{}")
        self.tool("ss", "#!/bin/sh\nexit 1\n")
        self.assertIn("docker.tcp=unknown\n", self.answer())

    def test_a_listener_on_2375_is_found_on_any_address(self):
        for address in ("0.0.0.0:2375", "[::]:2375", "*:2375", "10.1.2.3:2375", "[2001:db8::1]:2375"):
            self.docker_ready(listeners=[address, "0.0.0.0:22"], daemon_json="{}")
            output = self.answer()
            self.assertIn(f"docker.tcp={address},", output)
            controls, findings = self.control("LIN-DOCKER", output)
            self.assertEqual((controls["LNX-20"]["outcome"], [item["checkId"] for item in findings if item["checkId"] == "LNX-20-TCP"]), ("finding", ["LNX-20-TCP"]), address)

    def test_a_missing_socket_is_unknown_and_a_world_writable_one_is_a_finding(self):
        self.docker_ready(listeners=[], socket_mode=None, daemon_json="{}")
        output = self.answer()
        self.assertIn("docker.socket=\n", output)
        self.assertEqual(self.control("LIN-DOCKER", output)[0]["LNX-20"]["outcome"], "observed")
        self.docker_ready(listeners=[], socket_mode=0o666, daemon_json="{}")
        controls, findings = self.control("LIN-DOCKER", self.answer())
        self.assertEqual((controls["LNX-20"]["outcome"], [item["checkId"] for item in findings if item["checkId"] == "LNX-20-SOCKET"]), ("finding", ["LNX-20-SOCKET"]))

    def test_the_daemon_file_is_reported_absent_present_or_unreadable(self):
        self.docker_ready(listeners=[])
        absent = self.answer()
        self.assertIn("daemon.json=absent\n", absent)
        self.assertNotIn("##ARKON-FILE", absent)
        self.assertEqual(self.control("LIN-DOCKER", absent)[0]["LNX-20"]["outcome"], "pass")
        self.put("/etc/docker/daemon.json", "{ broken", 0o644)
        broken = self.answer()
        self.assertIn("daemon.json=present\n", broken)
        self.assertEqual(self.control("LIN-DOCKER", broken)[0]["LNX-20"]["outcome"], "observed")
        if not IS_ROOT:
            self.put("/etc/docker/daemon.json", '{"hosts": ["tcp://0.0.0.0:2375"]}', 0o000)
            hidden = self.answer()
            self.assertIn("daemon.json=unreadable\n", hidden)
            self.assertNotIn("##ARKON-FILE", hidden)
            item = self.control("LIN-DOCKER", hidden)[0]["LNX-20"]
            self.assertEqual((item["outcome"], item["evidence"]["details"]["daemonJsonState"]), ("observed", "unreadable"))


    def test_the_docker_client_runs_only_while_the_docker_service_is_active(self):
        """A stopped docker.service whose docker.socket still listens is started by the first connection: the client must not be contacted at all."""
        self.docker_ready(listeners=[], daemon_json='{"live-restore": true}', unit="active")
        output = self.answer()
        self.assertIn("docker.unit=active\n", output)
        self.assertIn("docker.api=ok\n", output)
        self.assertTrue(self.calls.exists(), "the client is used while the service runs")

    def test_a_stopped_or_unknown_docker_service_means_no_call_to_the_docker_client_at_all(self):
        for unit, api in (("inactive", "notrunning"), ("failed", "notrunning"), ("activating", "notrunning"), ("deactivating", "notrunning"), ("unknown", "notrunning"),
                          ("", "unknown"), (None, "unknown")):
            with self.subTest(unit=unit):
                self.docker_ready(listeners=[], daemon_json='{"live-restore": true}', unit=unit)
                self.calls.unlink(missing_ok=True)
                output = self.answer()
                self.assertFalse(self.calls.exists(), f"docker was run although the unit said {unit!r}: {self.calls.read_text() if self.calls.exists() else ''}")
                self.assertIn(f"docker.api={api}\n", output)
                self.assertNotIn("docker.containers=", output)
                self.assertNotIn("container=", output)
                # the rest of the answer is still read: the socket, the listening ports and the daemon file do not need the service
                self.assertIn("docker.tcp=\n", output)
                self.assertIn("daemon.json=present\n", output)
                item = self.control("LIN-DOCKER", output)[0]["LNX-20"]
                self.assertEqual(item["outcome"], "observed")
                self.assertNotEqual(item["outcome"], "pass")
                self.assertEqual((item["evidence"]["details"]["apiState"], item["evidence"]["details"]["apiReadable"]), (api, False))
                self.assertIn("so‘rov yuborilmadi", item["reason"])
                self.assertIn("ishlamayapti" if api == "notrunning" else "holati aniqlanmadi", item["reason"])

    def test_a_stopped_service_does_not_hide_a_finding_the_files_already_prove(self):
        self.docker_ready(listeners=["0.0.0.0:2375"], socket_mode=0o666, daemon_json='{"hosts": ["tcp://0.0.0.0:2375"]}', unit="inactive")
        output = self.answer()
        self.assertFalse(self.calls.exists())
        controls, findings = self.control("LIN-DOCKER", output)
        self.assertEqual(controls["LNX-20"]["outcome"], "finding")
        self.assertEqual(sorted(item["checkId"] for item in findings if item["checkId"].startswith("LNX-20")), ["LNX-20-SOCKET", "LNX-20-TCP"])

    def test_a_service_that_is_active_but_refuses_the_account_is_denied_not_not_running(self):
        self.docker_ready(listeners=[], daemon_json="{}", unit="active")
        self.tool("docker", DENIED_DOCKER)
        output = self.answer()
        self.assertIn("docker.api=denied\n", output)
        self.assertEqual(self.control("LIN-DOCKER", output)[0]["LNX-20"]["outcome"], "observed")


class FirewallCommandTests(CommandBase):
    def setUp(self):
        super().setUp()
        self.calls = self.root / "firewall-calls"

    def firewall(self, **units):
        self.tool("systemctl", fake_systemctl(**units))
        self.tool("firewall-cmd", recording_tool(self.calls, "running"))
        code, output = self.run_command("LIN-FIREWALL")
        self.assertEqual(code, 0)
        return output

    def test_firewall_cmd_is_not_run_while_firewalld_is_not_active(self):
        """firewall-cmd goes over D-Bus, where an enabled but stopped service can be started by the call."""
        for state in ("inactive", "failed", ""):
            with self.subTest(state=state):
                self.calls.unlink(missing_ok=True)
                output = self.firewall(firewalld=state)
                self.assertFalse(self.calls.exists(), f"firewall-cmd was run although firewalld said {state!r}")
                self.assertIn(f"unit.firewalld={state}\n", output)
                self.assertNotIn("firewalld.state=", output)
                item = self.control("LIN-FIREWALL", output)[0]["LNX-09"]
                self.assertNotEqual(item["outcome"], "pass")

    def test_firewall_cmd_answers_are_used_while_firewalld_is_active(self):
        output = self.firewall(firewalld="active")
        self.assertTrue(self.calls.exists())
        self.assertIn("firewalld.state=running\n", output)


class PermissionTests(CommandBase):
    @unittest.skipIf(IS_ROOT, "root can read every file")
    def test_files_the_account_may_not_read_are_denied_never_worked_around(self):
        self.put("/etc/passwd", "root:x:0:0::/root:/bin/sh\n", 0o000)
        self.put("/etc/shadow", "root:x:1::::::\n", 0o000)
        self.put("/etc/ssh/sshd_config", "PermitRootLogin no\n", 0o000)
        for identifier in ("LIN-PASSWD", "LIN-SHADOW", "LIN-SSH-FILES"):
            code, output = self.run_command(identifier)
            self.assertEqual((code, output.strip()), (DENIED, ""), identifier)
        self.assertEqual(self.run_command("LIN-GROUP")[0], ABSENT)


if __name__ == "__main__":
    unittest.main()
