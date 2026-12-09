"""CON-02, CON-03, CON-05, CON-06, CON-08: the allowed methods, the single chosen method, no downgrade, account types and the stored record."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from unittest.mock import patch

from arkon import collectors, connection_methods as cm
from arkon.collectors import WINDOWS_CIM_SCRIPT
from arkon.storage import Store
from arkon.windows_extended import WINDOWS_EXTENDED_SCRIPT
from arkon.windows_dc_scripts import WINDOWS_DC_SCRIPT
from arkon.windows_hardening_scripts import WINDOWS_CLASSES_SCRIPT, WINDOWS_SETTINGS_SCRIPT
from backend.tests import connection_fixtures as fx

PASSWORD = "Testing-only-long-password-27"


class SelectionTests(unittest.TestCase):
    def test_windows_defaults_to_negotiate_and_picks_the_strongest_allowed(self):
        chosen = cm.select("windows", {"password": "x"})
        self.assertEqual((chosen["chosen"], chosen["wire"], chosen["defaulted"]), ("negotiate", "Negotiate", True))
        both = cm.select("windows", {"password": "x", "allowedMethods": ["ntlm", "kerberos", "negotiate"]})
        self.assertEqual((both["chosen"], both["wire"]), ("kerberos", "Kerberos"))
        self.assertEqual(cm.select("windows", {"password": "x", "allowedMethods": ["ntlm"]})["wire"], "NtlmDomain")

    def test_the_selection_offers_exactly_one_method_and_no_fallback_list(self):
        result = cm.select("windows", {"password": "x", "allowedMethods": ["kerberos", "negotiate", "ntlm"]})
        self.assertNotIn("fallback", json.dumps(result).lower())
        self.assertEqual(result["allowed"], ["kerberos", "negotiate", "ntlm"])
        self.assertIsInstance(result["chosen"], str)

    def test_a_refused_method_is_never_chosen_even_if_a_stored_record_asks_for_it(self):
        result = cm.select("windows", {"password": "x", "allowedMethods": ["basic", "credssp", "ntlm"]})
        self.assertEqual(result["chosen"], "ntlm")
        self.assertEqual({item["id"] for item in result["refused"]}, {"basic", "credssp"})
        only_basic = cm.select("windows", {"password": "x", "allowedMethods": ["basic"]})
        self.assertIsNone(only_basic["chosen"])
        self.assertIn("qolmadi", only_basic["problem"])

    def test_ssh_uses_the_key_first_and_never_both(self):
        self.assertEqual(cm.select("ssh", {"password": "p", "privateKey": "k"})["chosen"], "publickey")
        self.assertEqual(cm.select("ssh", {"password": "p"})["chosen"], "password")
        self.assertEqual(cm.select("ssh", {"privateKey": "k"})["chosen"], "publickey")
        restricted = cm.select("ssh", {"password": "p", "privateKey": "k", "allowedMethods": ["password"]})
        self.assertEqual(restricted["chosen"], "password")

    def test_ssh_does_not_switch_method_when_the_allowed_one_has_no_secret(self):
        result = cm.select("ssh", {"password": "p", "allowedMethods": ["publickey"]})
        self.assertIsNone(result["chosen"])
        self.assertIn("almashtirilmaydi", result["problem"])
        self.assertIsNone(cm.select("ssh", {"username": "u"})["chosen"])

    def test_ad_is_always_ldaps_and_needs_a_password(self):
        self.assertEqual(cm.select("ad", {"password": "p"})["chosen"], "ldaps_simple")
        self.assertIsNone(cm.select("ad", {})["chosen"])
        self.assertTrue(cm.REFUSED["ad"]["ldap"])


class VaultValidationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.store = Store(self.directory.name)
        self.store.setup("admin", PASSWORD)

    def tearDown(self):
        self.store.close()
        self.directory.cleanup()

    def save(self, **fields):
        return self.store.vault_put({"kind": "windows", "scope": "192.0.2.10", "username": "svc-audit", "password": "fixture-password", **fields})

    def test_basic_digest_credssp_and_http_are_refused_when_saved(self):
        for method in ("basic", "digest", "credssp", "Basic"):
            with self.assertRaises(ValueError) as caught:
                self.save(allowedMethods=[method])
            self.assertIn("qabul qilinmaydi", str(caught.exception))
        with self.assertRaises(ValueError) as caught:
            self.save(transport="http")
        self.assertIn("HTTPS", str(caught.exception))
        with self.assertRaises(ValueError):
            self.save(allowedMethods=["ntlm", "telnet"])
        with self.assertRaises(ValueError):
            self.save(allowedMethods="ntlm")  # not a list
        self.assertNotIn("allowedMethods", self.save(allowedMethods=[]))  # an empty list clears the setting: the default applies

    def test_allowed_methods_are_stored_normalised_and_clearable(self):
        saved = self.save(allowedMethods=["NTLM", "negotiate", "ntlm"], transport="https")
        self.assertEqual(saved["allowedMethods"], ["ntlm", "negotiate"])
        again = self.store.vault_put({"id": saved["id"], "kind": "windows", "allowedMethods": None})
        self.assertNotIn("allowedMethods", again)
        self.assertEqual(self.store.vault_get(saved["id"])["username"], "svc-audit")

    def test_settings_only_belong_to_windows_ssh_and_ad(self):
        with self.assertRaises(ValueError):
            self.store.vault_put({"kind": "snmp", "scope": "192.0.2.10", "username": "u", "accountType": "local"})
        with self.assertRaises(ValueError):
            self.store.vault_put({"kind": "ssh", "scope": "192.0.2.10", "username": "u", "password": "p", "allowedMethods": ["ntlm"]})
        with self.assertRaises(ValueError):
            self.store.vault_put({"kind": "ssh", "scope": "192.0.2.10", "username": "u", "password": "p", "transport": "https"})
        ssh = self.store.vault_put({"kind": "ssh", "scope": "192.0.2.10", "username": "u", "password": "p", "allowedMethods": ["password", "publickey"]})
        self.assertEqual(ssh["allowedMethods"], ["password", "publickey"])

    def test_domain_and_local_account_forms_are_checked(self):
        with self.assertRaises(ValueError) as caught:
            self.save(username="svc-audit", accountType="domain")
        self.assertIn("DOMEN", str(caught.exception))
        with self.assertRaises(ValueError):
            self.save(username="svc@example.test", accountType="local")
        self.assertEqual(self.save(username="CORP\\svc-audit", accountType="domain")["accountType"], "domain")
        self.assertEqual(self.save(username="svc@corp.example.test", accountType="domain")["accountType"], "domain")
        self.assertEqual(self.save(username=".\\svc-audit", accountType="local")["accountType"], "local")
        self.assertEqual(self.save(username="svc-audit", accountType="local")["accountType"], "local")
        with self.assertRaises(ValueError):
            self.save(accountType="admin")
        with self.assertRaises(ValueError):
            self.store.vault_put({"kind": "ad", "scope": "192.0.2.10", "username": "svc@corp.example.test", "password": "p", "accountType": "local"})

    def test_ssh_domain_account_needs_a_domain_form(self):
        with self.assertRaises(ValueError):
            self.store.vault_put({"kind": "ssh", "scope": "192.0.2.10", "username": "svc", "password": "p", "accountType": "domain"})
        saved = self.store.vault_put({"kind": "ssh", "scope": "192.0.2.10", "username": "svc@corp.example.test", "password": "p", "accountType": "domain"})
        self.assertEqual(saved["accountType"], "domain")

    def test_the_listing_never_carries_the_secrets_but_keeps_the_settings(self):
        self.save(allowedMethods=["ntlm"], accountType="local")
        listing = json.dumps(self.store.vault_list())
        self.assertNotIn("fixture-password", listing)
        self.assertIn('"allowedMethods": ["ntlm"]', listing)


class AccountTests(unittest.TestCase):
    def test_declared_type_wins_then_the_form_of_the_name(self):
        self.assertEqual(cm.declared_account_type("windows", {"accountType": "local", "username": "CORP\\x"}), ("local", "operator"))
        self.assertEqual(cm.declared_account_type("windows", {"username": "x@corp.test"}), ("domain", "username_form"))
        self.assertEqual(cm.declared_account_type("windows", {"username": "x"}), ("local", "username_form"))
        self.assertEqual(cm.declared_account_type("windows", {"username": "CORP\\x"}), ("unknown", "unresolved"))
        self.assertEqual(cm.declared_account_type("ad", {"username": "x"}), ("domain", "protocol"))

    def test_machine_evidence_resolves_a_down_level_name_only_when_it_matches(self):
        computer = {"Name": "SRV01", "Domain": "corp.example.test", "PartOfDomain": True, "DomainRole": 3}
        self.assertEqual(cm.windows_account({"username": "SRV01\\admin"}, computer)[:2], ("local", "evidence"))
        self.assertEqual(cm.windows_account({"username": "CORP\\admin"}, computer)[:2], ("domain", "evidence"))
        unknown = cm.windows_account({"username": "OTHER\\admin"}, computer)
        self.assertEqual(unknown[:2], ("unknown", "unresolved"))
        self.assertIn("tasdiqlanmadi", unknown[2])
        self.assertEqual(cm.windows_account({"username": "CORP\\admin"}, None)[:2], ("unknown", "unresolved"))

    def test_a_declared_type_that_contradicts_the_machine_is_flagged_not_overridden(self):
        computer = {"Name": "SRV01", "Domain": "WORKGROUP", "PartOfDomain": False, "DomainRole": 2}
        kind, source, note = cm.windows_account({"username": "SRV01\\admin", "accountType": "domain"}, computer)
        self.assertEqual((kind, source), ("domain", "operator"))
        self.assertIn("tekshiring", note)

    def test_environment_is_read_from_the_computer_record_and_never_guessed(self):
        domain = cm.windows_environment({"Domain": "corp.example.test", "PartOfDomain": True, "DomainRole": 5})
        self.assertEqual((domain["kind"], domain["name"], domain["controller"]), ("domain", "corp.example.test", True))
        workgroup = cm.windows_environment({"Domain": "WORKGROUP", "PartOfDomain": False, "DomainRole": 2})
        self.assertEqual((workgroup["kind"], workgroup["name"], workgroup["controller"]), ("workgroup", "WORKGROUP", False))
        for missing in (None, {}, {"PartOfDomain": "yes"}, {"Domain": "x"}):
            self.assertEqual(cm.windows_environment(missing)["kind"], "unknown")


class EntryTests(unittest.TestCase):
    def test_the_stored_record_has_evidence_and_no_secret_or_user_name(self):
        credential = {"id": "cred-1", "username": "CORP\\very-secret-user", "password": "very-secret-password", "privateKey": "very-secret-key", "accountType": "domain"}
        selection = cm.select("windows", credential)
        record = cm.entry("windows", "192.0.2.10", credential, selection, status="connected", port=5986)
        text = json.dumps(record)
        for secret in ("very-secret-user", "very-secret-password", "very-secret-key"):
            self.assertNotIn(secret, text)
        self.assertEqual(record["evidence"]["method"], "connection_method")
        self.assertEqual(len(record["evidence"]["sha256"]), 64)
        self.assertEqual(record["evidence"]["details"]["method"], "negotiate")
        self.assertTrue(record["noDowngrade"])
        self.assertIn("basic", record["neverUsed"])
        self.assertEqual(record["accountTypeLabel"], "Domen hisobi")
        self.assertEqual(record["credentialId"], "cred-1")

    def test_public_summary_drops_the_nested_evidence(self):
        record = cm.entry("ssh", "192.0.2.10", {"password": "p"}, cm.select("ssh", {"password": "p"}), status="failed")
        self.assertNotIn("evidence", cm.public_summary([record])[0])


class WindowsCollectorTests(unittest.TestCase):
    """The collector runs only on Windows; here the PowerShell process is replaced so the payload that would reach it can be inspected."""

    def run_collector(self, credential, answers):
        calls = []

        def process(script, payload, timeout, cred):
            calls.append({key: value for key, value in payload.items() if key != "password"})
            return answers.pop(0) if answers else (None, "error", "yo‘q")

        listener = None if "port" in credential else fx.SilentServer()  # an open port: the audit's own probe then does not override the answer of the script
        try:
            with patch.object(sys, "platform", "win32"), patch.object(collectors, "_windows_process", side_effect=process):
                result = collectors.collect_windows("127.0.0.1", {"id": "cred-1", "username": "svc", "password": "fixture-password",
                                                                  "port": listener.port if listener else credential["port"], **{k: v for k, v in credential.items() if k != "port"}})
        finally:
            if listener:
                listener.close()
        return result, calls

    def test_the_chosen_method_reaches_the_script_and_a_failure_is_not_retried_with_another(self):
        failure = ({"connected": False, "errorType": "CimException", "errorHResult": -2147023570, "errorText": "x", "records": []}, "", "")
        result, calls = self.run_collector({"allowedMethods": ["kerberos", "negotiate", "ntlm"]}, [failure])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["authentication"], "Kerberos")
        connection, = result["connections"]
        self.assertEqual((connection["status"], connection["method"], connection["failure"]["code"]), ("failed", "kerberos", "auth_failed"))

    def test_a_closed_port_is_reported_as_closed_not_as_a_bad_password(self):
        failure = ({"connected": False, "errorType": "CimException", "errorHResult": -2147023570, "errorText": "x", "records": []}, "", "")
        result, _calls = self.run_collector({"port": fx.closed_port()}, [failure])
        connection, = result["connections"]
        self.assertEqual((connection["failure"]["code"], connection["failure"]["observedBy"]), ("tcp_refused", "audit_tcp_probe"))

    def test_a_refused_only_list_never_connects(self):
        result, calls = self.run_collector({"allowedMethods": ["basic"]}, [])
        self.assertEqual(calls, [])
        connection, = result["connections"]
        self.assertEqual(connection["failure"]["code"], "method_unavailable")
        self.assertIsNone(connection["method"])

    def test_every_session_of_every_pass_uses_the_same_method(self):
        for script in (WINDOWS_CIM_SCRIPT, WINDOWS_EXTENDED_SCRIPT, WINDOWS_SETTINGS_SCRIPT, WINDOWS_CLASSES_SCRIPT, WINDOWS_DC_SCRIPT):
            self.assertIn(cm.POWERSHELL_AUTHENTICATION, script)
            self.assertIn(cm.POWERSHELL_FAILURE, script)
            self.assertIn("-Authentication $authentication", script)
            self.assertIn("-UseSsl", script)
            self.assertNotIn("Basic", script.replace("-UseSsl", ""))
            self.assertNotIn("Credssp", script)
            self.assertNotIn("-UseSsl:$false", script)
        for name in ("Kerberos", "Negotiate", "NtlmDomain"):
            self.assertIn(name, cm.POWERSHELL_AUTHENTICATION)
        self.assertNotIn("Basic", cm.POWERSHELL_AUTHENTICATION)
        self.assertNotIn("Password", cm.POWERSHELL_FAILURE)


class SshCollectorTests(unittest.TestCase):
    def collect(self, host, **extra):
        return collectors.collect_ssh(fx.HOST, host.credential(**extra), timeout=20.0)

    def test_key_is_offered_alone_and_a_rejected_key_does_not_fall_back_to_the_password(self):
        host = fx.SshHost()
        try:
            wrong_key = fx.paramiko.RSAKey.generate(2048)
            import io
            buffer = io.StringIO()
            wrong_key.write_private_key(buffer)
            result = self.collect(host, privateKey=buffer.getvalue())
            self.assertEqual(host.server.attempts.count("password"), 0)
            self.assertLessEqual(host.server.attempts.count("publickey"), 1)
            connection, = result["connections"]
            self.assertEqual((connection["status"], connection["method"], connection["failure"]["code"]), ("failed", "publickey", "auth_failed"))
        finally:
            host.close()

    def test_a_working_key_connects_with_the_key_and_records_it(self):
        host = fx.SshHost()
        try:
            result = self.collect(host, privateKey=host.private_key_pem())
            self.assertEqual(host.server.attempts, ["publickey"])
            connection, = result["connections"]
            self.assertEqual((connection["status"], connection["method"]), ("connected", "publickey"))
            observed = next(item for item in result["checks"] if item["id"] == "LIN-CONNECT")
            self.assertEqual((observed["outcome"], observed["evidence"]["details"]["method"]), ("observed", "publickey"))
            self.assertEqual(connection["evidence"]["details"]["method"], "publickey")
        finally:
            host.close()

    def test_password_only_when_the_key_is_not_allowed(self):
        host = fx.SshHost()
        try:
            result = self.collect(host, privateKey=host.private_key_pem(), allowedMethods=["password"])
            self.assertEqual(host.server.attempts, ["password"])
            self.assertEqual(result["connections"][0]["method"], "password")
        finally:
            host.close()

    def test_a_wrong_password_is_tried_exactly_once(self):
        host = fx.SshHost()
        try:
            result = self.collect(host, password="wrong-password")
            self.assertEqual(host.server.attempts, ["password"])
            self.assertEqual(result["connections"][0]["failure"]["code"], "auth_failed")
        finally:
            host.close()

    def test_account_type_comes_from_the_operator_or_the_form(self):
        host = fx.SshHost()
        try:
            local = self.collect(host)
            self.assertEqual((local["connections"][0]["accountType"], local["connections"][0]["accountTypeSource"]), ("local", "username_form"))
        finally:
            host.close()


if __name__ == "__main__":
    unittest.main()
