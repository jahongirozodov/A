"""CON-09: every failed connection is explained in plain Uzbek with the cause and what to do, from controlled localhost servers and fixtures.

The servers are the ones in ``connection_fixtures``: a closed port, a port that accepts and says nothing, a port with another service, a TLS port whose
certificate nobody trusts and an SSH server with a known, a different or no host key. No other address is contacted. The raw text of an exception is never
stored: the tests look for a marker in the whole result.
"""
from __future__ import annotations

import json
import socket
import ssl
import sys
import unittest
from unittest.mock import patch

import ldap3
import paramiko
from ldap3.core.exceptions import LDAPBindError, LDAPInsufficientAccessRightsResult, LDAPInvalidCredentialsResult

from arkon import collectors, connection_errors as ce
from backend.tests import connection_fixtures as fx

MARKER = "UNIQUE-PASSWORD-MARKER-93172"


def by_id(result):
    return {item["id"]: item for item in result["checks"]}


def one(result):
    connection, = result["connections"]
    return connection


class CatalogueTests(unittest.TestCase):
    def test_every_cause_has_a_label_a_cause_and_advice_and_unknown_is_not_determinable(self):
        for code, (label, cause, advice) in ce.CAUSES.items():
            info = ce.describe(code)
            self.assertTrue(label and cause and advice, code)
            self.assertEqual(info["determinable"], code != "unknown")
            text = ce.reason_text(info)
            self.assertIn(label, text)
            self.assertIn("Tavsiya:", text)

    def test_the_advice_never_asks_arkon_to_guess_bypass_or_disable_protection(self):
        advice = " ".join(item[2] for item in ce.CAUSES.values()).lower()
        for banned in ("tekshiruvni o‘chiring", "o‘chirib qo‘ying", "parolni taxmin qiling", "verify=false", "sudo", "ruxsat bering va qayta"):
            self.assertNotIn(banned, advice)


class DirectoryCodeTests(unittest.TestCase):
    def bind_error(self, data, cls=LDAPInvalidCredentialsResult, result=49):
        message = f"80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data {data}, v4563"
        return cls(result=result, description="invalidCredentials", dn="", message=message, response=None, response_type="bindResponse")

    def test_the_directory_codes_are_told_apart_only_when_the_directory_said_so(self):
        expected = {"775": "account_locked", "532": "account_expired", "701": "account_expired", "533": "account_disabled", "52e": "auth_failed",
                    "525": "auth_failed", "530": "logon_restricted", "531": "logon_restricted"}
        for data, code in expected.items():
            info = ce.classify_ldap(self.bind_error(data))
            self.assertEqual(info["code"], code, data)
            self.assertEqual(info["ldapSubcode"], data)
            self.assertTrue(info["determinable"])

    def test_an_unlisted_or_missing_code_is_a_plain_failed_login_never_a_locked_account(self):
        self.assertEqual(ce.classify_ldap(self.bind_error("9999"))["code"], "auth_failed")
        plain = LDAPInvalidCredentialsResult(result=49, description="invalidCredentials", dn="", message="", response=None, response_type="bindResponse")
        info = ce.classify_ldap(plain)
        self.assertEqual(info["code"], "auth_failed")
        self.assertNotIn("ldapSubcode", info)
        self.assertEqual(ce.classify_ldap(LDAPBindError("automatic bind not successful - invalidCredentials"))["code"], "auth_failed")

    def test_insufficient_rights_is_access_denied(self):
        error = LDAPInsufficientAccessRightsResult(result=50, description="insufficientAccessRights", dn="", message="x", response=None, response_type="searchResDone")
        self.assertEqual(ce.classify_ldap(error)["code"], "access_denied")

    def test_an_unrecognised_error_stays_unknown(self):
        info = ce.classify_ldap(RuntimeError("something nobody has seen"))
        self.assertEqual((info["code"], info["determinable"]), ("unknown", False))


def hresult(win32_error: int) -> int:
    """The signed HRESULT of a Win32 error code (FACILITY_WIN32, severity error), as PowerShell prints ``$_.Exception.HResult``."""
    value = 0x80070000 | win32_error
    return value - (1 << 32)


class WindowsAnswerTests(unittest.TestCase):
    def test_documented_hresults_map_to_their_cause(self):
        for value, code in ((hresult(1326), "auth_failed"), (hresult(5), "access_denied"), (hresult(1909), "account_locked"), (hresult(1330), "account_expired"),
                            (hresult(1793), "account_expired"), (hresult(1331), "account_disabled"), (hresult(1328), "logon_restricted"),
                            (-2144108526, "winrm_unavailable")):
            info = ce.classify_windows({"errorHResult": value, "errorText": ""}, port=5986)
            self.assertEqual(info["code"], code, value)
            self.assertTrue(info["hresult"].startswith("0x8"))

    def test_the_message_is_used_only_when_there_is_no_known_code(self):
        cases = (("The SSL certificate is signed by an unknown certificate authority.", "tls_certificate"),
                 ("The user name or password is incorrect.", "auth_failed"),
                 ("WinRM cannot complete the operation. Verify that the specified computer name is valid", "winrm_unavailable"),
                 ("No such host is known", "dns"))
        for text, code in cases:
            self.assertEqual(ce.classify_windows({"errorHResult": 12345, "errorText": text}, port=5986)["code"], code, text)

    def test_an_answer_with_no_known_code_or_message_is_unknown_not_guessed(self):
        info = ce.classify_windows({"errorHResult": 424242, "errorText": "some other text"}, port=5986)
        self.assertEqual((info["code"], info["determinable"]), ("unknown", False))
        self.assertEqual(ce.classify_windows(None, port=5986)["code"], "unknown")
        self.assertEqual(ce.classify_windows("not a dict", port=5986)["code"], "unknown")

    def test_the_audits_own_tcp_observation_comes_first(self):
        answer = {"errorHResult": hresult(1326), "errorText": "x"}
        refused = ce.classify_windows(answer, port=5986, reachability={"refusedPorts": [5986], "openPorts": [], "timedOutPorts": []})
        self.assertEqual((refused["code"], refused["observedBy"]), ("tcp_refused", "audit_tcp_probe"))
        silent = ce.classify_windows(answer, port=5986, reachability={"timedOutPorts": [5986]})
        self.assertEqual(silent["code"], "tcp_timeout")
        opened = ce.classify_windows(answer, port=5986, reachability={"openPorts": [5986]})
        self.assertEqual(opened["code"], "auth_failed")
        elsewhere = ce.classify_windows(answer, port=5986, reachability={"refusedPorts": [22]})
        self.assertEqual(elsewhere["code"], "auth_failed")

    def test_the_probe_sees_closed_and_open_ports_without_sending_data(self):
        server = fx.SilentServer()
        try:
            self.assertEqual(ce.probe_tcp(fx.HOST, server.port)["openPorts"], [server.port])
        finally:
            server.close()
        closed = fx.closed_port()
        self.assertEqual(ce.probe_tcp(fx.HOST, closed)["refusedPorts"], [closed])

    def test_the_raw_message_is_never_part_of_the_result(self):
        info = ce.classify_windows({"errorHResult": 1, "errorText": f"The user name or password is incorrect. {MARKER}"}, port=5986)
        self.assertNotIn(MARKER, json.dumps(info))


class SshFailureTests(unittest.TestCase):
    def collect(self, host=None, port=None, timeout=4.0, **extra):
        credential = host.credential(**extra) if host else {"id": "cred-fixture", "kind": "ssh", "username": fx.USER, "password": MARKER, "port": port, "scope": fx.HOST,
                                                              "knownHostsPath": extra["knownHostsPath"]}
        return collectors.collect_ssh(fx.HOST, credential, timeout=timeout)

    def known_hosts(self):
        host = fx.SshHost(trust="empty")
        self.addCleanup(host.close)
        return host

    def assert_failure(self, result, code, outcome="error"):
        connection = one(result)
        check = by_id(result)["LIN-CONNECT"]
        self.assertEqual((connection["status"], connection["failure"]["code"]), ("failed", code))
        self.assertEqual(check["outcome"], outcome)
        self.assertNotEqual(check["outcome"], "observed")
        self.assertIn(connection["failure"]["label"], check["reason"])
        self.assertIn("Tavsiya:", check["reason"])
        self.assertNotIn(MARKER, json.dumps(result))
        self.assertEqual(one(result)["privilege"]["level"], "unknown")

    def test_closed_port(self):
        host = self.known_hosts()
        result = self.collect(port=fx.closed_port(), knownHostsPath=str(host.known_hosts))
        self.assert_failure(result, "tcp_refused")
        self.assertEqual(one(result)["failure"]["stage"], "tcp")

    def test_a_port_that_accepts_and_stays_silent_is_not_reported_as_a_bad_password(self):
        silent = fx.SilentServer()
        self.addCleanup(silent.close)
        host = self.known_hosts()
        result = self.collect(port=silent.port, knownHostsPath=str(host.known_hosts), timeout=2.0)
        code = one(result)["failure"]["code"]
        self.assertIn(code, {"protocol", "timeout", "tcp_timeout"})
        self.assert_failure(result, code)

    def test_another_service_on_the_port(self):
        other = fx.GarbageServer()
        self.addCleanup(other.close)
        host = self.known_hosts()
        result = self.collect(port=other.port, knownHostsPath=str(host.known_hosts))
        self.assert_failure(result, "protocol")

    def test_a_changed_host_key_is_a_mismatch_and_nothing_is_sent(self):
        host = fx.SshHost(trust="other")
        self.addCleanup(host.close)
        result = collectors.collect_ssh(fx.HOST, host.credential(), timeout=10.0)
        self.assert_failure(result, "host_key_mismatch")
        self.assertEqual(host.server.attempts, [])

    def test_an_unknown_host_key_is_refused_and_nothing_is_sent(self):
        host = fx.SshHost(trust="empty")
        self.addCleanup(host.close)
        result = collectors.collect_ssh(fx.HOST, host.credential(), timeout=10.0)
        self.assert_failure(result, "host_key_unknown")
        self.assertEqual(host.server.attempts, [])

    def test_a_wrong_password_is_an_authentication_failure(self):
        host = fx.SshHost()
        self.addCleanup(host.close)
        result = collectors.collect_ssh(fx.HOST, host.credential(password=MARKER), timeout=10.0)
        self.assert_failure(result, "auth_failed", "permission_denied")

    def test_a_server_that_only_accepts_keys_says_so(self):
        host = fx.SshHost(allowed=("publickey",))
        self.addCleanup(host.close)
        result = collectors.collect_ssh(fx.HOST, host.credential(password=MARKER), timeout=10.0)
        self.assert_failure(result, "auth_method_rejected", "permission_denied")

    def test_missing_configuration_is_reported_before_anything_is_sent(self):
        no_hosts = collectors.collect_ssh(fx.HOST, {"id": "c", "username": "u", "password": MARKER})
        self.assertEqual(one(no_hosts)["failure"]["code"], "known_hosts_missing")
        self.assertEqual(by_id(no_hosts)["LIN-CONNECT"]["outcome"], "not_checked")
        host = self.known_hosts()
        no_user = collectors.collect_ssh(fx.HOST, {"id": "c", "password": MARKER, "knownHostsPath": str(host.known_hosts)})
        self.assertEqual(one(no_user)["failure"]["code"], "credential_incomplete")
        no_secret = collectors.collect_ssh(fx.HOST, {"id": "c", "username": "u", "knownHostsPath": str(host.known_hosts)})
        self.assertEqual(one(no_secret)["failure"]["code"], "method_unavailable")
        bad_key = collectors.collect_ssh(fx.HOST, {"id": "c", "username": "u", "privateKey": "not a key " + MARKER, "knownHostsPath": str(host.known_hosts)})
        self.assertEqual(one(bad_key)["failure"]["code"], "key_unreadable")
        self.assertEqual(by_id(bad_key)["LIN-CONNECT"]["outcome"], "error")
        self.assertNotIn(MARKER, json.dumps([no_hosts, no_user, no_secret, bad_key]))


class LdapsFailureTests(unittest.TestCase):
    def collect(self, port, timeout=4.0, **extra):
        credential = {"id": "cred-ad", "kind": "ad", "username": "svc@corp.example.test", "password": MARKER, "port": port, "scope": fx.HOST,
                      "expectedHostname": "dc.corp.example.test", **extra}
        return collectors.collect_ad(fx.HOST, credential, timeout=timeout)

    def assert_failure(self, result, code, outcome="error"):
        connection = one(result)
        check = by_id(result)["AD-CONNECT"]
        self.assertEqual((connection["status"], connection["failure"]["code"]), ("failed", code))
        self.assertEqual(check["outcome"], outcome)
        self.assertIn("Tavsiya:", check["reason"])
        self.assertNotIn(MARKER, json.dumps(result))
        self.assertEqual(connection["environment"], None) if "environment" in connection else None

    def test_closed_port(self):
        self.assert_failure(self.collect(fx.closed_port()), "tcp_refused")

    def test_an_untrusted_certificate_is_never_accepted_and_is_named(self):
        server = fx.TlsServer()
        self.addCleanup(server.close)
        result = self.collect(server.port)
        self.assert_failure(result, "tls_certificate")
        self.assertEqual(one(result)["failure"]["stage"], "tls")

    def test_a_plain_service_on_the_ldaps_port_is_a_tls_failure(self):
        other = fx.GarbageServer()
        self.addCleanup(other.close)
        self.assert_failure(self.collect(other.port), "tls_handshake")

    def test_a_silent_port_is_a_timeout_not_a_credential_problem(self):
        silent = fx.SilentServer()
        self.addCleanup(silent.close)
        result = self.collect(silent.port, timeout=2.0)
        code = one(result)["failure"]["code"]
        self.assertIn(code, {"tcp_timeout", "tls_handshake", "timeout"})
        self.assert_failure(result, code)

    def test_bind_failures_with_directory_codes_reach_the_check(self):
        for data, code, outcome in (("775", "account_locked", "permission_denied"), ("532", "account_expired", "permission_denied"),
                                    ("533", "account_disabled", "permission_denied"), ("52e", "auth_failed", "permission_denied")):
            error = LDAPInvalidCredentialsResult(result=49, description="invalidCredentials", dn="",
                                                 message=f"80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data {data}, v4563",
                                                 response=None, response_type="bindResponse")
            with patch.object(ldap3.Connection, "bind", side_effect=error):
                result = self.collect(fx.closed_port())
            self.assert_failure(result, code, outcome)
            self.assertEqual(one(result)["failure"]["ldapSubcode"], data)

    def test_incomplete_configuration_is_not_attempted(self):
        result = collectors.collect_ad(fx.HOST, {"id": "c", "username": "svc@corp.example.test", "scope": fx.HOST})
        self.assertEqual(one(result)["failure"]["code"], "credential_incomplete")
        invalid = collectors.collect_ad(fx.HOST, {"id": "c", "username": "u@d", "password": MARKER, "scope": fx.HOST, "expectedHostname": "*.example.test"})
        self.assertEqual(one(invalid)["failure"]["code"], "tls_name_invalid")
        self.assertNotIn(MARKER, json.dumps(invalid))


class WindowsFailureTests(unittest.TestCase):
    def run_collector(self, answer, outcome="", reason="", port=None):
        listener = None if port else fx.SilentServer()
        try:
            with patch.object(sys, "platform", "win32"), patch.object(collectors, "_windows_process", return_value=(answer, outcome, reason)):
                return collectors.collect_windows(fx.HOST, {"id": "cred-win", "username": "svc", "password": MARKER, "port": port or listener.port})
        finally:
            if listener:
                listener.close()

    def test_a_refused_login_is_a_permission_failure_with_its_cause(self):
        result = self.run_collector({"connected": False, "errorHResult": hresult(1326), "errorText": f"The user name or password is incorrect. {MARKER}", "records": []})
        check = by_id(result)["WIN-CONNECT"]
        self.assertEqual((check["outcome"], one(result)["failure"]["code"]), ("permission_denied", "auth_failed"))
        self.assertIn("Hisob ma’lumotlari qabul qilinmadi", check["reason"])
        self.assertNotIn(MARKER, json.dumps(result))

    def test_a_locked_account_is_named_only_when_windows_said_so(self):
        locked = self.run_collector({"connected": False, "errorHResult": hresult(1909), "errorText": "", "records": []})
        self.assertEqual(one(locked)["failure"]["code"], "account_locked")
        plain = self.run_collector({"connected": False, "errorHResult": hresult(1326), "errorText": "", "records": []})
        self.assertNotEqual(one(plain)["failure"]["code"], "account_locked")

    def test_winrm_not_enabled_on_an_open_port_and_a_closed_port_are_different_causes(self):
        unavailable = self.run_collector({"connected": False, "errorHResult": -2144108526, "errorText": "", "records": []})
        self.assertEqual(one(unavailable)["failure"]["code"], "winrm_unavailable")
        closed = self.run_collector({"connected": False, "errorHResult": -2144108526, "errorText": "", "records": []}, port=fx.closed_port())
        self.assertEqual(one(closed)["failure"]["code"], "tcp_refused")

    def test_the_process_timing_out_is_a_timeout(self):
        result = self.run_collector(None, "error", collectors.WINDOWS_TIMEOUT_REASON)
        self.assertEqual(one(result)["failure"]["code"], "timeout")

    def test_an_unreadable_answer_is_unknown_and_says_so(self):
        result = self.run_collector({"connected": False, "errorHResult": 31337, "errorText": "unrecognised", "records": []})
        failure = one(result)["failure"]
        self.assertEqual((failure["code"], failure["determinable"]), ("unknown", False))

    def test_a_failure_is_never_an_observed_check_and_the_device_stays_not_covered(self):
        result = self.run_collector({"connected": False, "errorHResult": hresult(1326), "errorText": "", "records": []})
        self.assertFalse([item for item in result["checks"] if item["outcome"] in {"observed", "pass", "finding"}])
        self.assertEqual(one(result)["privilege"]["level"], "unknown")

    def test_a_missing_password_is_not_attempted(self):
        with patch.object(sys, "platform", "win32"):
            result = collectors.collect_windows(fx.HOST, {"id": "c", "username": "svc"})
        self.assertEqual(one(result)["failure"]["code"], "credential_incomplete")
        self.assertEqual(by_id(result)["WIN-CONNECT"]["outcome"], "not_checked")


class GenericTests(unittest.TestCase):
    def test_socket_and_tls_exceptions_are_classified(self):
        self.assertEqual(ce.classify_exception(ssl.SSLCertVerificationError("x"))["code"], "tls_certificate")
        self.assertEqual(ce.classify_exception(ssl.SSLError("x"))["code"], "tls_handshake")
        self.assertEqual(ce.classify_exception(ConnectionRefusedError())["code"], "tcp_refused")
        self.assertEqual(ce.classify_exception(socket.timeout())["code"], "tcp_timeout")
        self.assertEqual(ce.classify_exception(socket.gaierror(-2, "x"))["code"], "dns")
        self.assertEqual(ce.classify_exception(ValueError("x"))["code"], "unknown")

    def test_paramiko_wrappers_are_unwrapped(self):
        wrapped = paramiko.ssh_exception.NoValidConnectionsError({(fx.HOST, 22): ConnectionRefusedError()})
        self.assertEqual(ce.classify_ssh(wrapped)["code"], "tcp_refused")


if __name__ == "__main__":
    unittest.main()
