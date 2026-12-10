"""The fixed Linux read-only command table, run against a real SSH server on 127.0.0.1 and on this machine's shell.

The server is a controlled local fake: it answers each fixed command from the per-distribution fixtures, records every command it
was asked to run and accepts nothing else. No other host is contacted."""
from __future__ import annotations

import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

import paramiko

from backend.tests import linux_fixtures as F
from arkon import collectors
from arkon.linux_analysis import linux_checks
from arkon.linux_commands import ABSENT, DENIED, SSH_COMMANDS, TITLES

USER, SECRET = "audit", "fixture-only-secret-value"
BANNED = re.compile(r"\bsudo\b|\bsu\b|\bapt(-get)?\b|\bdnf\b|\byum\b|\bzypper\b|\bapk\b|\bpip\b|\bcurl\b|\bwget\b|\bnc\b|\brm\b|\bmv\b|\bcp\b|\btee\b|\bchmod\b|\bchown\b"
                    r"|\bdd\b|\bmkdir\b|\btouch\b|\bkill\b|\bsystemctl +(start|stop|restart|enable|disable|mask|daemon-reload)\b|\bdocker +(run|exec|rm|stop|start|pull)\b|[^2]>\s*/(?!dev/null)|>>")


class FakeSshServer(paramiko.ServerInterface):
    def __init__(self, answers):
        self.answers, self.commands = answers, []
        self.lock = threading.Lock()

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if (username, password) == (USER, SECRET) else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        text = command.decode()
        with self.lock:
            self.commands.append(text)
        output, code = self.answers.get(text, ("", 127))
        threading.Thread(target=self._answer, args=(channel, output, code), daemon=True).start()
        return True

    @staticmethod
    def _answer(channel, output, code):
        time.sleep(0.03)  # the client's exec request is answered first
        try:
            channel.sendall(output.encode())
            channel.send_exit_status(code)
            channel.shutdown_write()
            channel.close()
        except OSError:
            pass  # the client stopped reading (output limit reached)


class Fixture:
    def __init__(self, answers, trusted=True):
        self.key = paramiko.ECDSAKey.generate()
        self.server = FakeSshServer(answers)
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(2)
        self.port = self.socket.getsockname()[1]
        self.temp = tempfile.mkdtemp()
        known = self.key if trusted else paramiko.ECDSAKey.generate()
        self.known_hosts = Path(self.temp) / "known_hosts"
        self.known_hosts.write_text(f"[127.0.0.1]:{self.port} {known.get_name()} {known.get_base64()}\n")
        self.threads = []
        self.acceptor = threading.Thread(target=self._accept, daemon=True)
        self.acceptor.start()

    def _accept(self):
        self.socket.settimeout(30)
        try:
            while True:
                connection, _ = self.socket.accept()
                transport = paramiko.Transport(connection)
                transport.add_server_key(self.key)
                self.threads.append(transport)
                try:
                    transport.start_server(server=self.server)
                except (paramiko.SSHException, EOFError, OSError):
                    pass
        except OSError:
            pass

    def credential(self):
        return {"username": USER, "password": SECRET, "knownHostsPath": str(self.known_hosts), "port": self.port}

    def close(self):
        self.socket.close()
        for transport in self.threads:
            transport.close()
        shutil.rmtree(self.temp, ignore_errors=True)


def answers_for(distro, privileged=False, **overrides):
    table = F.outputs(distro, privileged, **overrides)
    return {command: table[identifier] for identifier, _title, command, _limit in SSH_COMMANDS}


class CollectionTests(unittest.TestCase):
    @staticmethod
    def collect(answers, trusted=True):
        fixture = Fixture(answers, trusted)
        try:
            result = collectors.collect_ssh("127.0.0.1", fixture.credential(), timeout=60.0)
            return result, list(fixture.server.commands)
        finally:
            fixture.close()

    @classmethod
    def setUpClass(cls):
        cls.ubuntu = cls.collect(answers_for("ubuntu-24.04"))
        cls.ubuntu_root = cls.collect(answers_for("ubuntu-24.04", True))

    def test_every_distribution_is_read_over_a_real_ssh_session_and_judged(self):
        expected = {"ubuntu-24.04": {"LNX-01": "observed", "LNX-09": "pass", "LNX-15": "observed"}, "rhel-9": {"LNX-09": "pass", "LNX-15": "pass"},
                    "generic": {"LNX-04": "not_checked", "LNX-15": "observed"}}
        derived = {"LIN-SSH-ROOT", "LIN-SSH-EMPTY-PASSWORD", "LIN-SSH-MAX-AUTH-TRIES", "LIN-SSH-LOGIN-GRACE", "LIN-SSH-X11-FORWARDING", "LIN-SSH-PUBLIC-KEY", "LIN-TIME-NTP"}
        for distro, outcomes in expected.items():
            with self.subTest(distro=distro):
                result, commands = self.ubuntu if distro == "ubuntu-24.04" else self.collect(answers_for(distro))
                self.assertEqual({item["id"] for item in result["checks"] if item["id"].startswith("LIN-")} - {"LIN-CONNECT"}, set(TITLES) | derived)
                controls = {item["id"]: item for item in linux_checks("127.0.0.1", result["checks"], [])[0]}
                for identifier, outcome in outcomes.items():
                    self.assertEqual(controls[identifier]["outcome"], outcome, identifier)
                self.assertEqual(commands, [command for _i, _t, command, _l in SSH_COMMANDS])

    def test_only_the_fixed_read_only_commands_are_ever_sent(self):
        for _result, commands in (self.ubuntu, self.ubuntu_root):
            self.assertEqual(set(commands), {command for _i, _t, command, _l in SSH_COMMANDS})
            for command in commands:
                self.assertIsNone(BANNED.search(command), command)

    def test_exit_codes_map_to_denied_and_absent_and_everything_else_is_not_checked(self):
        by_id = {item["id"]: item for item in self.ubuntu[0]["checks"]}
        self.assertEqual(by_id["LIN-SHADOW"]["outcome"], "permission_denied")
        self.assertEqual(by_id["LIN-SELINUX"]["outcome"], "not_applicable")
        self.assertEqual(by_id["LIN-SSH"]["outcome"], "not_checked")
        self.assertIn("sudo ishlatilmaydi", by_id["LIN-SHADOW"]["reason"])
        self.assertEqual(by_id["LIN-OS"]["outcome"], "observed")
        self.assertEqual(by_id["LIN-SHADOW"]["evidence"]["details"]["exitCode"], DENIED)
        self.assertEqual(by_id["LIN-SELINUX"]["evidence"]["details"]["exitCode"], ABSENT)

    def test_oversized_answers_are_cut_marked_truncated_and_never_become_a_verdict(self):
        huge = F.UBUNTU_PACKAGES * 20000
        result, _ = self.collect(answers_for("ubuntu-24.04") | {next(c for i, _t, c, _l in SSH_COMMANDS if i == "LIN-PACKAGES"): (huge, 0)})
        by_id = {item["id"]: item for item in result["checks"]}
        self.assertTrue(by_id["LIN-PACKAGES"]["evidence"]["details"]["truncated"])
        self.assertIn("LIN-PACKAGES-COVERAGE", by_id)
        controls = {item["id"]: item for item in linux_checks("127.0.0.1", result["checks"], [])[0]}
        self.assertEqual(controls["LNX-04"]["outcome"], "not_checked")
        self.assertNotIn("LIN-PACKAGES", result["inventory"])

    def test_untrusted_host_key_stops_before_any_command_and_no_credential_is_stored(self):
        result, commands = self.collect(answers_for("ubuntu-24.04"), trusted=False)
        self.assertEqual(commands, [])
        self.assertEqual([item["id"] for item in result["checks"]], ["LIN-CONNECT"])
        self.assertNotEqual(result["checks"][0]["outcome"], "observed")
        self.assertNotIn(SECRET, repr(result))
        self.assertEqual(linux_checks("127.0.0.1", result["checks"], []), ([], []))

    def test_no_secret_reaches_the_stored_evidence(self):
        result = self.ubuntu_root[0]
        self.assertNotIn(SECRET, repr(result))
        self.assertNotIn(SECRET, repr(linux_checks("127.0.0.1", result["checks"], [])))


class CommandSafetyTests(unittest.TestCase):
    def test_table_shape_is_stable_and_every_command_has_a_title_and_a_bounded_limit(self):
        identifiers = [identifier for identifier, *_ in SSH_COMMANDS]
        self.assertEqual(len(identifiers), len(set(identifiers)))
        self.assertEqual(identifiers[:8], ["LIN-OS", "LIN-KERNEL", "LIN-IDENTITY", "LIN-SSH", "LIN-SERVICES", "LIN-TIME", "LIN-SELINUX", "LIN-PACKAGES"])
        for identifier, title, command, limit in SSH_COMMANDS:
            self.assertTrue(title.strip() and 0 < limit <= 1_000_000, identifier)
            self.assertIsNone(BANNED.search(command), identifier)

    @unittest.skipUnless(shutil.which("sh"), "POSIX shell required")
    def test_every_command_is_valid_shell_syntax(self):
        for identifier, _t, command, _l in SSH_COMMANDS:
            result = subprocess.run(["sh", "-n", "-c", command], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, f"{identifier}: {result.stderr}")

    @unittest.skipUnless(shutil.which("awk") and shutil.which("sh"), "awk required")
    def test_shadow_filter_never_prints_the_password_field(self):
        command = next(c for i, _t, c, _l in SSH_COMMANDS if i == "LIN-SHADOW")
        awk = re.search(r"(awk -F: '.*?')", command, re.S).group(1)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "shadow"
            path.write_text("alice:$6$saltsalt$HASHHASHHASH:19900:1:90:7:::\nbob:!:19900:0:99999:7:::\ncarol::19900:0:99999:7:::\ndave:*LK*:19900:0:99999:7:::\nshort:x:1\n")
            output = subprocess.run(["sh", "-c", awk + f" {path}"], capture_output=True, text=True, timeout=10).stdout
        self.assertNotIn("$6$", output)
        self.assertNotIn("HASH", output)
        self.assertEqual(output.splitlines(), ["alice:set:19900:1:90:7::", "bob:locked:19900:0:99999:7::", "carol:empty:19900:0:99999:7::", "dave:locked:19900:0:99999:7::"])

    @unittest.skipUnless(shutil.which("awk") and shutil.which("sh"), "awk required")
    def test_cron_filter_drops_arguments_and_environment_lines(self):
        command = next(c for i, _t, c, _l in SSH_COMMANDS if i == "LIN-CRON")
        awk = re.search(r"(awk '[^']*\{ if \(\$1 ~ /\^@/\).*?')", command, re.S)
        self.assertIsNotNone(awk)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "crontab"
            path.write_text("SHELL=/bin/sh\nMAILTO=root\n# comment\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n@reboot root /usr/local/bin/x --token=ABC\n*/5 * * * * MAILTO=x root /opt/job.sh password=hunter2\n")
            output = subprocess.run(["sh", "-c", awk.group(1) + f" {path}"], capture_output=True, text=True, timeout=10).stdout
        self.assertNotIn("hunter2", output)
        self.assertNotIn("ABC", output)
        self.assertIn("17 * * * * root cd", output)
        self.assertIn("@reboot root /usr/local/bin/x", output)


if __name__ == "__main__":
    unittest.main()
