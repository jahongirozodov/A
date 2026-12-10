"""AD-001 ... AD-024 inside a real audit run: the LDAPS collector against the fake directory, stored checks, module status, panel numbers, policy, API and reports."""
from __future__ import annotations

from copy import deepcopy
from datetime import date
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ldap3

from backend.arkon import collectors
from backend.arkon.ad_controls import CONTROL_IDS, RAW_IDS, ad_checks as derive_ad_checks
from backend.arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from backend.arkon.engine import AuditEngine
from backend.arkon.reports import render_report
from backend.tests import ad_fixtures as fx
from backend.tests.test_engine import authorized, until

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

SECRET = "vault-secret-for-the-ad-flow"
CREDENTIAL = {"kind": "ad", "scope": ["127.0.0.1"], "username": "audit@corp.example.test", "password": SECRET, "expectedHostname": "dc01.corp.example.test"}


FIXTURE_DAY = date(2026, 12, 9)  # the day the directory fixture's dates (replication, certificates) are written for; the controls must not depend on the real clock


def by_id(device):
    return {item["id"]: item for item in device["checks"]}


class FlowBase(unittest.TestCase):
    def setUp(self):
        self.engines = []
        self.addCleanup(lambda: [engine.shutdown() for engine in self.engines])

    def audit(self, directory=None, hook=None, credential=None, bind=True, edit=None):
        """One audit run: the real AD collector reads a fake LDAPS server; ``edit`` may change the collector's result before the engine sees it."""
        fixture = fx.Connection(directory or fx.forest(), hook)
        if not bind:
            fixture.bind = lambda *args, **kwargs: False
        used = {**CREDENTIAL, **(credential or {})}

        def collect(ip, credentials, timeout=15, gate=lambda: True):
            result = collectors.collect_ad(ip, used, timeout, gate)
            return edit(result) if edit else result

        engine = AuditEngine(credential_lookup=lambda _id: {"scope": ["127.0.0.1"], "protocol": "ad"})
        self.engines.append(engine)
        with patch.object(ldap3, "Server") as self.servers, patch.object(ldap3, "Tls"), patch.object(ldap3, "Connection", return_value=fixture), \
                patch("backend.arkon.engine.collect_for_host", side_effect=collect), \
                patch("backend.arkon.engine.ad_checks", side_effect=lambda ip, checks, knowledge=None: derive_ad_checks(ip, checks, knowledge, today=FIXTURE_DAY)):
            started = engine.start(authorized(ports=[65534], credentialIds=["cred"], concurrency=1))
            snapshot = until(engine, timeout=20)
        return snapshot, snapshot["devices"][0], fixture


class AuditFlowTests(FlowBase):
    def test_a_directory_audit_stores_the_raw_sections_and_every_derived_control(self):
        snapshot, device, fixture = self.audit()
        checks = by_id(device)
        self.assertTrue(set(CONTROL_IDS) <= set(checks))
        self.assertTrue(set(RAW_IDS) <= set(checks))
        self.assertEqual({identifier: checks[identifier]["outcome"] for identifier in CONTROL_IDS},
                         {"AD-001": "observed", "AD-002": "observed", "AD-003": "observed", "AD-004": "pass", "AD-005": "observed", "AD-006": "finding",
                          "AD-007": "pass", "AD-008": "pass", "AD-009": "not_checked", "AD-010": "not_checked", "AD-011": "observed", "AD-012": "observed",
                          "AD-013": "observed", "AD-014": "observed", "AD-015": "observed", "AD-016": "observed", "AD-017": "observed", "AD-018": "observed",
                          "AD-019": "finding", "AD-020": "finding", "AD-021": "observed", "AD-022": "tentative", "AD-023": "observed", "AD-024": "observed",
                          # AD-025 ... AD-044: the lab domain head and PSO are read; the controller's registry and Windows checks are not (no WinRM in this audit)
                          "AD-025": "observed", "AD-026": "finding", "AD-027": "observed", "AD-028": "observed", "AD-029": "observed", "AD-030": "observed",
                          "AD-031": "observed", "AD-032": "finding", "AD-033": "not_checked", "AD-034": "not_checked", "AD-035": "finding", "AD-036": "not_checked",
                          "AD-037": "not_checked", "AD-038": "not_checked", "AD-039": "tentative", "AD-040": "observed", "AD-041": "not_checked", "AD-042": "observed",
                          "AD-043": "not_checked", "AD-044": "not_checked"})
        codes = sorted(item["checkId"] for item in snapshot["findings"])
        self.assertEqual(codes, ["AD-006", "AD-019", "AD-020", "AD-026", "AD-032", "AD-039"])
        for item in snapshot["findings"]:
            self.assertEqual((item["deviceId"], item["device"]), (device["id"], device["name"]))
        self.assertGreater(len(fixture.calls), 20)

    def test_the_panel_numbers_are_counted_from_the_stored_sections(self):
        _snapshot, device, _fixture = self.audit()
        summary = device["inventory"]["activeDirectory"]
        self.assertEqual((summary["domain"], summary["domainControllers"], summary["sites"], summary["trusts"]), ("corp.example.test", 2, 2, 2))
        self.assertEqual((summary["users"], summary["enabledUsers"], summary["computers"], summary["groups"], summary["serviceAccounts"], summary["privilegedAccounts"]),
                         (13, 11, 7, 15, 1, 5))
        raw = by_id(device)["AD-DIR-USERS"]["evidence"]["details"]
        self.assertEqual((raw["total"], raw["enabled"]), (summary["users"], summary["enabledUsers"]))

    def test_a_truncated_directory_gives_unknown_and_never_invents_a_number(self):
        def endless(base, query, kwargs):
            if "objectCategory=person" in query and kwargs.get("paged_size") and "primaryGroupID" not in query:
                entry = {"type": "searchResEntry", "dn": "CN=u,CN=Users," + fx.BASE, "raw_attributes": {},
                         "attributes": {"sAMAccountName": "u", "userAccountControl": 512, "lastLogonTimestamp": fx.ticks(1)}}
                return {"response": [dict(entry) for _ in range(kwargs["paged_size"])],
                        "result": {"result": 0, "controls": {"1.2.840.113556.1.4.319": {"value": {"cookie": b"more"}}}}}
            return None
        snapshot, device, fixture = self.audit(hook=endless)
        checks = by_id(device)
        self.assertEqual(checks["AD-DIR-USERS"]["outcome"], "not_checked")
        self.assertEqual(checks["AD-016"]["outcome"], "not_checked")
        self.assertEqual(checks["AD-022"]["outcome"], "not_checked")
        summary = device["inventory"]["activeDirectory"]
        self.assertEqual((summary["users"], summary["enabledUsers"], summary["serviceAccounts"]), (None, None, None))
        self.assertEqual(summary["computers"], 7)
        self.assertLessEqual(len(fixture.calls), 400)

    def test_a_denied_directory_section_is_permission_denied_in_the_control(self):
        def deny(base, query, kwargs):
            return fx.LDAPInsufficientAccessRightsResult() if "MicrosoftDNS" in base else None
        _snapshot, device, _fixture = self.audit(hook=deny)
        checks = by_id(device)
        self.assertEqual((checks["AD-DIR-DNS"]["outcome"], checks["AD-008"]["outcome"]), ("permission_denied", "permission_denied"))
        self.assertEqual(checks["AD-012"]["outcome"], "observed")

    def test_a_refused_bind_gives_permission_denied_for_every_control_and_no_finding(self):
        snapshot, device, fixture = self.audit(bind=False)
        checks = by_id(device)
        self.assertEqual({checks[identifier]["outcome"] for identifier in CONTROL_IDS}, {"permission_denied"})
        self.assertFalse([item for item in snapshot["findings"] if item["checkId"].startswith("AD-")])
        self.assertEqual(fixture.calls, [])
        self.assertNotIn("activeDirectory", device.get("inventory", {}))

    def test_switching_the_directory_read_off_leaves_the_controls_not_checked(self):
        snapshot, device, fixture = self.audit(credential={"advanced": False})
        checks = by_id(device)
        self.assertEqual({checks[identifier]["outcome"] for identifier in CONTROL_IDS}, {"not_checked"})
        self.assertEqual(checks["AD-ADVANCED"]["outcome"], "not_checked")
        self.assertEqual(len(fixture.calls), 2)
        self.assertFalse([item for item in snapshot["findings"] if item["checkId"].startswith("AD-0")])

    def test_a_device_without_the_directory_collector_gets_no_ad_control(self):
        snapshot, device, _fixture = self.audit(edit=lambda result: {"checks": [], "findings": [], "inventory": {}, "limitations": []})
        self.assertFalse([item for item in device["checks"] if item["id"].startswith("AD-")])
        self.assertNotIn("activeDirectory", device.get("inventory", {}))

    def test_derived_controls_do_not_change_the_authenticated_module_status(self):
        def only_directory(result):
            result["checks"] = [item for item in result["checks"] if item["id"] == "AD-CONNECT" or item["id"].startswith("AD-DIR-")]
            return result
        snapshot, device, _fixture = self.audit(edit=only_directory)
        self.assertEqual(by_id(device)["AD-009"]["outcome"], "not_checked")
        self.assertEqual(snapshot["modules"][2]["status"], "complete")

        def damaged(result):
            result = only_directory(result)
            result["checks"] = [item if item["id"] != "AD-DIR-DNS" else {**item, "outcome": "error", "status": "error"} for item in result["checks"]]
            return result
        snapshot, _device, _fixture = self.audit(edit=damaged)
        self.assertEqual(snapshot["modules"][2]["status"], "limited")

    def test_the_stored_snapshot_has_no_credential_or_secret_text(self):
        snapshot, _device, _fixture = self.audit()
        text = json.dumps(snapshot)
        for secret in list(fx.SECRET_VALUES.values()) + ["TRUST-SECRET", SECRET]:
            self.assertNotIn(secret, text)
        for name in ("unicodepwd", "ms-mcs-admpwd", "mslaps-password", "supplementalcredentials", "trustauthincoming"):
            self.assertNotIn(name, text.lower())

    def test_the_audit_only_connects_to_the_pinned_server_and_asks_for_no_secret_attribute(self):
        _snapshot, _device, fixture = self.audit()
        self.assertEqual([call.args[0] for call in self.servers.call_args_list], ["127.0.0.1"])
        self.assertTrue(all(call.kwargs["use_ssl"] for call in self.servers.call_args_list))
        requested = {name.casefold() for _base, _query, options in fixture.calls for name in options["attributes"]}
        for secret in ("unicodepwd", "ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword", "msds-managedpassword", "supplementalcredentials", "dbcspwd",
                       "ntpwdhistory", "lmpwdhistory", "trustauthincoming", "trustauthoutgoing"):
            self.assertNotIn(secret, requested)
        for _base, _query, options in fixture.calls:
            self.assertEqual(options["dereference_aliases"], ldap3.DEREF_NEVER)
        self.assertGreater(len(fixture.calls), 20)


class PolicyAndReportTests(FlowBase):
    def test_policy_judges_the_stored_evidence_and_survives_a_storage_round_trip(self):
        snapshot, _device, _fixture = self.audit()
        stored = json.loads(json.dumps(snapshot, ensure_ascii=False))
        rules = {"minDomainLevel": 10, "inactiveUserDays": 90, "approvedPrivileged": {"any": ["Administrator", "alice.admin", "stale.admin", "svc-sql"]}, "approvedDelegates": ["Helpdesk"]}
        policy = validate_policy({**DEFAULT_POLICY, "version": 5, "adPolicy": rules})
        result = enrich(stored, {"policy": policy})
        checks = by_id(result["devices"][0])
        self.assertEqual(checks["AD-002"]["outcome"], "finding")
        self.assertEqual(checks["AD-016"]["outcome"], "finding")
        self.assertEqual(checks["AD-012"]["outcome"], "finding")
        self.assertIn("bob.ops", checks["AD-012"]["reason"])
        self.assertEqual(checks["AD-023"]["outcome"], "pass")
        self.assertEqual(checks["AD-002"]["policyCriterion"]["policyVersion"], 5)
        self.assertEqual(by_id(stored["devices"][0])["AD-012"]["outcome"], "observed")
        self.assertEqual(result["policy"]["adPolicy"], rules)
        policy_codes = {item["checkId"] for item in result["findings"] if item["checkId"].startswith("AD-POLICY-")}
        self.assertTrue({"AD-POLICY-LEVEL", "AD-POLICY-INACTIVE-USERS", "AD-POLICY-ADMIN-UNAPPROVED"} <= policy_codes)
        again = enrich(result, {"policy": policy})
        self.assertEqual(len(again["findings"]), len(result["findings"]))

    def test_the_compliance_page_counts_only_judged_ad_controls(self):
        snapshot, _device, _fixture = self.audit()
        spec = {"requirements": [{"id": "R1", "title": "FSMO", "checkIds": ["AD-004"]}, {"id": "R2", "title": "Parollar", "checkIds": ["AD-019"]},
                                 {"id": "R3", "title": "Administratorlar", "checkIds": ["AD-012"]}, {"id": "R4", "title": "Vaqt", "checkIds": ["AD-009"]},
                                 {"id": "R5", "title": "Takrorlar", "checkIds": ["AD-022"]}]}
        result = enrich(snapshot, {"compliance": spec})
        status = {item["id"]: item["status"] for item in result["compliance"]["requirements"]}
        self.assertEqual(status, {"R1": "compliant", "R2": "finding", "R3": "not_checked", "R4": "not_checked", "R5": "not_checked"})
        metrics = result["checkMetrics"]
        self.assertGreaterEqual(metrics["executed"], metrics["known"])
        self.assertLess(metrics["compliancePercent"], 100)

    def test_the_compliance_page_counts_only_judged_policy_and_protection_controls(self):
        snapshot, device, _fixture = self.audit(fx.forest(pso=True, adcs=True, laps_schema=True))
        outcomes = {item["id"]: item["outcome"] for item in device["checks"] if item["id"].startswith("AD-0")}
        self.assertEqual([outcomes[name] for name in ("AD-026", "AD-032", "AD-035")], ["finding"] * 3)
        self.assertEqual([outcomes[name] for name in ("AD-025", "AD-040", "AD-042")], ["observed"] * 3)
        self.assertEqual(outcomes["AD-039"], "tentative")
        self.assertEqual([outcomes[name] for name in ("AD-033", "AD-043")], ["not_checked"] * 2)  # no WinRM result for this controller, and SYSVOL is never read
        spec = {"requirements": [{"id": f"R{name[3:]}", "title": name, "checkIds": [name]} for name in outcomes if int(name[3:]) >= 25]}
        status = {item["title"]: item["status"] for item in enrich(snapshot, {"compliance": spec})["compliance"]["requirements"]}
        self.assertEqual({name for name, value in status.items() if value == "finding"}, {"AD-026", "AD-032", "AD-035"})
        self.assertEqual({name for name, value in status.items() if value == "compliant"}, set(), "no new control passes without a complete reading and a criterion")
        self.assertEqual(status["AD-039"], "not_checked", "a candidate is not a verdict")
        self.assertEqual(status["AD-043"], "not_checked")

    def test_the_report_lists_the_ad_controls_and_findings_without_secrets(self):
        snapshot, _device, _fixture = self.audit()
        policy = validate_policy({**DEFAULT_POLICY, "version": 2, "adPolicy": {"minDomainLevel": 10}})
        result = enrich(snapshot, {"policy": policy})
        html = render_report(result, "html")[0].decode()
        for identifier in ("AD-004", "AD-006", "AD-012", "AD-019", "AD-020"):
            self.assertIn(identifier, html)
        document = json.loads(render_report(result, "json")[0].decode())
        text = json.dumps(document)
        for secret in list(fx.SECRET_VALUES.values()) + ["TRUST-SECRET", SECRET]:
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, html)


class ApiTests(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        from arkon.api import create_app
        self.tmp = tempfile.TemporaryDirectory()
        self.app = create_app(self.tmp.name, allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        response = self.client.post("/api/setup", json={"username": "admin", "password": "Test-password-42!"}, headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = response.json()["csrf"]

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.tmp.cleanup()

    def test_the_ad_policy_is_validated_before_saving(self):
        headers = {"X-CSRF-Token": self.csrf}
        policy = self.client.get("/api/policy").json()
        self.assertEqual(policy["adPolicy"], {})
        rules = {"minDomainLevel": 7, "approvedDomainControllers": ["dc01"], "approvedTrusts": ["partner.test"], "approvedPrivileged": {"domainAdmins": ["alice"], "any": []},
                 "approvedDelegates": ["Helpdesk"], "inactiveUserDays": 90, "inactiveComputerDays": 180, "inactiveAdminDays": 60, "maxPrivilegedAccounts": 8}
        saved = self.client.put("/api/policy", json={**policy, "adPolicy": rules}, headers=headers)
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(saved.json()["adPolicy"], rules)
        self.assertGreater(saved.json()["version"], policy["version"])
        for broken in ({"unknown": 1}, {"inactiveUserDays": 100}, {"approvedTrusts": ["a", "A"]}, {"approvedPrivileged": {"nobody": []}}, {"minDomainLevel": "7"}, []):
            rejected = self.client.put("/api/policy", json={**policy, "adPolicy": broken}, headers=headers)
            self.assertEqual(rejected.status_code, 400, broken)
        self.assertEqual(self.client.get("/api/policy").json()["adPolicy"], rules)

    def test_the_security_criteria_of_ad_025_to_044_are_saved_and_range_checked_through_the_api(self):
        headers = {"X-CSRF-Token": self.csrf}
        policy = self.client.get("/api/policy").json()
        rules = {"maxPasswordAgeDays": 90, "minPasswordAgeDays": 1, "lockoutDurationMinutes": 15, "krbtgtMaxAgeDays": 180, "lmCompatibilityMin": 5, "lapsCoverageMinPercent": 95,
                 "requiredGpos": ["Default Domain Policy", "Firewall siyosati"]}
        saved = self.client.put("/api/policy", json={**policy, "adPolicy": rules}, headers=headers)
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(self.client.get("/api/policy").json()["adPolicy"], rules)
        for broken in ({"maxPasswordAgeDays": 0}, {"maxPasswordAgeDays": 5000}, {"krbtgtMaxAgeDays": 3651}, {"lmCompatibilityMin": 6}, {"lmCompatibilityMin": "5"},
                       {"lapsCoverageMinPercent": 0}, {"lapsCoverageMinPercent": 101}, {"lockoutDurationMinutes": -1}, {"requiredGpos": "Default Domain Policy"},
                       {"requiredGpos": ["a", "A"]}, {"requiredGpos": [""]}, {"maxPasswordAgeDays": True}):
            rejected = self.client.put("/api/policy", json={**policy, "adPolicy": broken}, headers=headers)
            self.assertEqual(rejected.status_code, 400, broken)
        self.assertEqual(self.client.get("/api/policy").json()["adPolicy"], rules, "a rejected policy changes nothing")

    def test_the_directory_option_of_an_ad_credential_is_a_plain_boolean(self):
        headers = {"X-CSRF-Token": self.csrf}
        base = {"kind": "ad", "scope": "127.0.0.1", "username": "audit@corp.example.test", "password": SECRET}
        for value in (True, False):
            saved = self.client.post("/api/vault", json={**base, "advanced": value}, headers=headers)
            self.assertEqual(saved.status_code, 200, saved.text)
            self.assertNotIn(SECRET, saved.text)
        for value in ("false", 0, None, "yes"):
            rejected = self.client.post("/api/vault", json={**base, "advanced": value}, headers=headers)
            self.assertEqual(rejected.status_code, 400, value)
        other = self.client.post("/api/vault", json={"kind": "ssh", "scope": "127.0.0.1", "username": "auditor", "password": SECRET, "advanced": False}, headers=headers)
        self.assertEqual(other.status_code, 400, other.text)
        listing = self.client.get("/api/vault")
        self.assertNotIn(SECRET, listing.text)
        self.assertEqual(sorted(item.get("advanced") for item in listing.json()["items"] if item["kind"] == "ad"), [False, True])


class PackagingTests(unittest.TestCase):
    """The new directory modules must ship with the portable rebuild and be reachable by the frozen build's import analysis."""

    ROOT = Path(__file__).resolve().parents[2]
    MODULES = ("ad_values", "ad_reader", "ad_directory", "ad_controls", "ad_org_policy")

    def test_portable_rebuild_selects_every_ad_module(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("rebuild_portable_under_test", self.ROOT / "scripts" / "rebuild_portable.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        selected = set(module.app_files(self.ROOT))
        for name in self.MODULES:
            self.assertIn(f"backend/arkon/{name}.py", selected, name)

    def test_every_ad_module_is_imported_by_plain_statements(self):
        import ast
        imported = set()
        for source in (self.ROOT / "backend" / "arkon").glob("*.py"):
            for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
                if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
                    imported.add(node.module.split(".")[0])
        for name in self.MODULES:
            self.assertIn(name, imported, f"{name} is never imported with a plain relative import")
        build = (self.ROOT / "scripts" / "build_windows.ps1").read_text(encoding="utf-8")
        self.assertIn("--paths (Join-Path $sourceRoot 'backend')", build)


if __name__ == "__main__":
    unittest.main()
