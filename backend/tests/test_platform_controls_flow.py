"""Platform evidence reaches the audit and compliance outputs through their normal path."""
from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import ldap3
from ldap3.core.exceptions import LDAPInsufficientAccessRightsResult
from ldap3.utils.ciDict import CaseInsensitiveDict
import paramiko

from arkon import collectors
from arkon.analysis import enrich, validate_policy


HOST = "192.0.2.17"


def by_id(result):
    return {item["id"]: item for item in result["checks"]}


class PlatformControlFlowTests(unittest.TestCase):
    def collect_ssh_evidence(self, outputs):
        readings = [(outputs.get(identifier, ""), 0, False) for identifier, _, _, _ in collectors.SSH_COMMANDS]
        client = Mock()
        client.exec_command.return_value = (None, Mock(), None)
        with TemporaryDirectory() as temp:
            known_hosts = Path(temp) / "known_hosts"
            known_hosts.touch()
            with (patch.object(paramiko, "SSHClient", return_value=client),
                  patch.object(collectors, "_ssh_read", side_effect=readings)):
                return collectors.collect_ssh(HOST, {"username": "test", "password": "fixture-only-value", "knownHostsPath": str(known_hosts)})

    def test_linux_findings_and_compliance_use_the_same_control_evidence(self):
        result = self.collect_ssh_evidence({"LIN-OS": "ID=test\nPRETTY_NAME=Test Linux",
                                            "LIN-SSH": "permitrootlogin no\npermitemptypasswords no",
                                            "LIN-TIME": "NTPSynchronized=no\nNTP=yes", "LIN-SELINUX": "Enforcing"})
        checks = by_id(result)
        self.assertEqual(checks["LIN-TIME"]["outcome"], "finding")
        self.assertEqual(checks["LIN-SSH-EMPTY-PASSWORD"]["outcome"], "pass")
        self.assertEqual(checks["LIN-SELINUX"]["outcome"], "pass")
        time_finding, = [item for item in result["findings"] if item["checkId"] == "LIN-TIME"]
        self.assertEqual(time_finding["evidence"]["sha256"], checks["LIN-TIME"]["evidence"]["sha256"])
        spec = {"version": 1, "requirements": [
            {"id": "TEST-TIME", "title": "Vaqt sinxronizatsiyasi", "checkIds": ["LIN-TIME"]},
            {"id": "TEST-SELINUX", "title": "SELinux tizim rejimi", "checkIds": ["LIN-SELINUX"]},
        ]}
        snapshot = {"devices": [{"id": time_finding["deviceId"], "checks": result["checks"]}], "findings": result["findings"],
                    "coverage": {"planned": 1}}
        report = enrich(snapshot, {"compliance": spec})
        self.assertEqual({item["id"]: item["status"] for item in report["compliance"]["requirements"]},
                         {"TEST-TIME": "finding", "TEST-SELINUX": "compliant"})

    def test_malformed_ssh_output_cannot_become_valid_by_removing_control_characters(self):
        result = self.collect_ssh_evidence({"LIN-SSH": "permitrootlogin n\x00o"})
        control = by_id(result)["LIN-SSH-ROOT"]
        self.assertEqual(control["outcome"], "not_checked")
        self.assertNotIn("\x00", control["evidence"]["details"]["output"])

    def test_ssh_deadline_cannot_report_unread_stdout_as_complete(self):
        channel = Mock(eof_received=True, closed=False)
        channel.recv_ready.return_value = True
        channel.recv.return_value = b"permitrootlogin no\n"
        channel.recv_stderr_ready.return_value = False
        channel.exit_status_ready.return_value = True
        channel.recv_exit_status.return_value = 0
        with patch.object(collectors.time, "monotonic", side_effect=[0, 2]):
            output, _status, partial = collectors._ssh_read(channel, 2048, 1)
        self.assertEqual(output, "permitrootlogin no\n")
        self.assertTrue(partial)

    def collect_ad_policy(self, policy, raw_attributes=None, root_attributes=None, policy_search_ok=True):
        connection = Mock()
        connection.bind.return_value = True

        def search(base, _filter, **_options):
            if base and isinstance(policy, Exception):
                raise policy
            if not base and isinstance(root_attributes, Exception):
                raise root_attributes
            root = {"defaultNamingContext": "DC=test,DC=example"} if root_attributes is None else root_attributes
            attributes = policy if base else root
            connection.response = [{"type": "searchResEntry", "attributes": attributes, "raw_attributes": raw_attributes}]
            connection.result = {"result": 0}
            return policy_search_ok if base else True

        connection.search.side_effect = search
        # ``advanced: False`` keeps the directory read (AD-001 ... AD-024, see test_ad_directory) out of these tests of the two basic reads.
        credential = {"scope": HOST, "username": "test", "password": "test-only", "advanced": False}
        with (patch.object(ldap3, "Tls"), patch.object(ldap3, "Server"),
              patch.object(ldap3, "Connection", return_value=connection)):
            result = collectors.collect_ad(HOST, credential)
        return result, connection

    def test_rootdse_levels_and_ldaps_verification_use_existing_responses(self):
        root = CaseInsensitiveDict({"defaultNamingContext": "DC=test,DC=example", "DOMAINFUNCTIONALITY": ["7"],
                                    "forestFunctionality": "6"})
        result, connection = self.collect_ad_policy({"pwdProperties": "1", "minPwdLength": 12}, root_attributes=root)
        checks = by_id(result)
        self.assertEqual(checks["AD-LDAPS-VERIFIED"]["outcome"], "pass")
        self.assertEqual(checks["AD-DOMAIN-FUNCTIONAL-LEVEL"]["measurement"], {"value": 7, "unit": "level"})
        self.assertEqual(checks["AD-FOREST-FUNCTIONAL-LEVEL"]["measurement"], {"value": 6, "unit": "level"})
        self.assertEqual(connection.search.call_count, 2)

    def test_rootdse_denial_is_distinct_from_successful_audit_connection(self):
        result, connection = self.collect_ad_policy({}, root_attributes=LDAPInsufficientAccessRightsResult(result=50))
        checks = by_id(result)
        self.assertEqual(checks["AD-CONNECT"]["outcome"], "observed")
        self.assertEqual(checks["AD-LDAPS-VERIFIED"]["outcome"], "pass")
        self.assertEqual(checks["AD-ROOTDSE"]["outcome"], "permission_denied")
        self.assertEqual(checks["AD-FOREST-FUNCTIONAL-LEVEL"]["outcome"], "not_checked")
        self.assertEqual(connection.search.call_count, 1)

    def test_ad_domain_policy_exposes_controls_without_extra_queries(self):
        result, connection = self.collect_ad_policy({"pwdProperties": ["1"], "minPwdLength": "12",
                                                     "unicodePwd": "FIXTURE-MUST-NOT-BE-STORED"})
        checks = by_id(result)
        self.assertEqual(checks["AD-PASSWORD-COMPLEXITY"]["outcome"], "pass")
        self.assertEqual(checks["AD-REVERSIBLE"]["outcome"], "pass")
        self.assertEqual(checks["AD-PASSWORD-MIN-LENGTH"]["outcome"], "observed")
        self.assertEqual(checks["AD-LOCKOUT-THRESHOLD"]["outcome"], "not_checked")
        self.assertNotIn("FIXTURE-MUST-NOT-BE-STORED", str(result))
        self.assertEqual(connection.search.call_count, 2)

    def test_ad_policy_permission_denial_keeps_successful_bind_evidence(self):
        result, _connection = self.collect_ad_policy(LDAPInsufficientAccessRightsResult(result=50))
        checks = by_id(result)
        binds = [item["outcome"] for item in result["checks"] if item["id"] == "AD-CONNECT"]
        self.assertEqual(binds, ["observed"])
        self.assertEqual(checks["AD-PASSWORD-POLICY"]["outcome"], "permission_denied")
        self.assertEqual(checks["AD-REVERSIBLE"]["outcome"], "permission_denied")
        self.assertEqual(result["findings"], [])

    def test_ad_policy_does_not_assess_a_failed_search_with_returned_attributes(self):
        result, _connection = self.collect_ad_policy({"pwdProperties": "1"}, policy_search_ok=False)
        controls = by_id(result)
        self.assertEqual(controls["AD-PASSWORD-POLICY"]["outcome"], "not_checked")
        self.assertEqual(controls["AD-PASSWORD-COMPLEXITY"]["outcome"], "not_checked")

    def test_ad_policy_accepts_ldap3_mappings_and_preserves_wire_intervals(self):
        attrs = CaseInsensitiveDict({"PWDPROPERTIES": "1", "lockoutDuration": "0"})
        raw = CaseInsensitiveDict({"LOCKOUTDURATION": [b"-18000000000"]})
        result, _connection = self.collect_ad_policy(attrs, raw)
        checks = by_id(result)
        self.assertEqual(checks["AD-PASSWORD-COMPLEXITY"]["outcome"], "pass")
        self.assertEqual(checks["AD-LOCKOUT-DURATION"]["outcome"], "observed")
        self.assertIn("30 daqiqa", checks["AD-LOCKOUT-DURATION"]["reason"])

    def test_ambiguous_or_malformed_ldap_flags_remain_unassessed(self):
        for attributes in ({"pwdProperties": "1\x00"}, {"pwdProperties;lang-en": "1"},
                           {"pwdProperties": "16", "PWDPROPERTIES;lang-en": "1"},
                           {"pwdProperties": "1", "PWDPROPERTIES": "16"}):
            with self.subTest(attributes=attributes):
                result, _connection = self.collect_ad_policy(attributes)
                checks = by_id(result)
                self.assertEqual(checks["AD-PASSWORD-COMPLEXITY"]["outcome"], "not_checked")
                self.assertEqual(checks["AD-REVERSIBLE"]["outcome"], "not_checked")
                self.assertFalse(result["findings"])

    def test_policy_assesses_measurements_from_all_three_platform_collectors(self):
        with patch("arkon.network.utc_now", return_value="2026-12-08T00:00:00.000Z"):
            windows = collectors._interpret_windows_records(HOST, 5986, [{
                "key": "defender", "status": "observed", "truncated": False,
                "data": [{"AntivirusSignatureLastUpdated": "2026-12-01T00:00:00Z"}],
            }])
        linux = self.collect_ssh_evidence({"LIN-SSH": "maxauthtries 4\nlogingracetime 60"})
        ad, _connection = self.collect_ad_policy({"pwdProperties": 1, "minPwdLength": 12, "lockoutThreshold": 0})
        detected = [item for value in (windows, linux, ad) for item in value["checks"]]
        snapshot = {"source": "network", "demo": False, "devices": [{"id": "fixture-device", "ip": HOST,
                      "checks": detected, "findings": []}], "findings": [], "coverage": {"planned": 1}}
        policy = validate_policy({"platformThresholds": {"windowsDefenderSignatureAgeMaxDays": 7,
                                  "linuxSshAuthTriesMax": 3, "adPasswordLengthMin": 12, "adLockoutThresholdMax": 5}})
        result = enrich(snapshot, {"policy": policy})
        by_control = by_id(result["devices"][0])
        self.assertEqual(by_control["WIN-DEFENDER-SIGNATURE-AGE"]["outcome"], "pass")
        self.assertEqual(by_control["LIN-SSH-MAX-AUTH-TRIES"]["outcome"], "finding")
        self.assertEqual(by_control["AD-PASSWORD-MIN-LENGTH"]["outcome"], "pass")
        self.assertEqual(by_control["AD-LOCKOUT-THRESHOLD"]["outcome"], "finding")
        self.assertEqual({item["checkId"] for item in result["findings"]}, {"LIN-SSH-MAX-AUTH-TRIES", "AD-LOCKOUT-THRESHOLD"})
        self.assertEqual(enrich(result, {"policy": policy}), result)


if __name__ == "__main__":
    unittest.main()
