"""WIN-02 ... WIN-17 inside a real audit run: collection result, signed knowledge, stored checks, CVE candidates, policy, API and reports."""
from __future__ import annotations

from copy import deepcopy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.arkon import collectors
from backend.arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from backend.arkon.engine import AuditEngine, _windows_software_observations
from backend.arkon.knowledge import KnowledgeStore
from backend.arkon.reports import render_report
from backend.arkon.windows_extended import interpret_extended_records
from backend.tests import windows_fixtures as fx
from backend.tests.test_engine import authorized, until
from backend.tests.test_windows_knowledge import ADVISORY, BINDING, LIFECYCLE, PRODUCT, UPDATES, Package

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

ADVISORY_TWO = {**ADVISORY, "id": "CVE-2026-7002", "versions": ["9.9.9"]}
KNOWLEDGE = [{**LIFECYCLE, "captionContains": None}, {**UPDATES, "updates": [{"kb": "KB5031356", "releasedOn": "2026-10-10", "minimumRevision": 3570},
                                                                         {"kb": "KB5032189", "releasedOn": "2026-11-14", "minimumRevision": 3999}]},
             PRODUCT, BINDING, ADVISORY, ADVISORY_TWO]


def collected(*, software=None, services=None):
    """What ``collect_for_host`` returns for a Windows device, built by the real interpreters of both passes."""
    base = fx.base_records(services=services if services is not None else [{"Name": "FixtureEdrAgent", "DisplayName": "Fixture", "StartMode": "Auto", "State": "Running"}],
                           defender=[{"AntivirusEnabled": True, "AMServiceEnabled": True, "RealTimeProtectionEnabled": True, "AntivirusSignatureLastUpdated": f"/Date({fx.logon_ms(1)})/"}],
                           shares=[{"Name": "Data", "Type": 0, "Description": ""}])
    extended = [fx.rdp(nla=0), fx.admins(fx.member("Administrator", "S-1-5-21-1-2-3-500"), fx.member("Everyone", "S-1-1-0", domain="")),
                fx.share_acl(fx.share("Data", fx.ace(fx.EVERYONE, fx.FULL))),
                software if software is not None else fx.software(fx.software_row("Fixture Reader", "1.2.3"), fx.software_row("Other Tool", "4.0")),
                fx.observed("antivirus", [{"displayName": "Windows Defender", "productState": 266240, "timestamp": None}]),
                fx.observed("loginProfiles", [fx.profile("PC1\\alice", 200)])]
    first = collectors._interpret_windows_records(fx.IP, 5986, base)
    second = interpret_extended_records(fx.IP, extended)
    return {"checks": first["checks"] + second["checks"], "findings": list(first["findings"]), "inventory": {**first["inventory"], **second["inventory"]},
            "limitations": list(first["limitations"])}


class FlowBase(unittest.TestCase):
    def setUp(self):
        self.engines = []
        self.addCleanup(lambda: [engine.shutdown() for engine in self.engines])

    def catalogue(self, records=KNOWLEDGE):
        package = Package(self)
        return package.install(deepcopy(records))[1]

    def audit(self, result=None, catalogue=None):
        engine = AuditEngine(credential_lookup=lambda _id: {"scope": ["127.0.0.1"], "protocol": "windows"})
        self.engines.append(engine)
        with patch("backend.arkon.engine.collect_for_host", return_value=result or collected()):
            started = engine.start(authorized(ports=[65534], credentialIds=["cred"], concurrency=1),
                                   knowledge_matcher=catalogue.match_inventory if catalogue else None, windows_knowledge=catalogue)
            snapshot = until(engine, timeout=10)
        return engine, started["auditId"], snapshot, snapshot["devices"][0]


def by_id(device):
    return {item["id"]: item for item in device["checks"]}


class AuditFlowTests(FlowBase):
    def test_a_windows_audit_stores_every_derived_control_with_its_findings(self):
        _engine, _id, snapshot, device = self.audit(catalogue=self.catalogue())
        checks = by_id(device)
        expected = {"WIN-02": "finding", "WIN-03": "finding", "WIN-04": "observed", "WIN-05": "observed", "WIN-06": "pass", "WIN-09": "pass",
                    "WIN-11": "finding", "WIN-12": "observed", "WIN-13": "not_checked", "WIN-15": "finding", "WIN-17": "finding"}
        for identifier, outcome in expected.items():
            self.assertEqual(checks[identifier]["outcome"], outcome, identifier)
        codes = {item["checkId"] for item in snapshot["findings"]}
        self.assertTrue({"WIN-02", "WIN-03", "WIN-11", "WIN-15", "WIN-17"} <= codes)
        self.assertTrue(all(item["deviceId"] == device["id"] and item["device"] == device["name"] for item in snapshot["findings"] if item["checkId"].startswith("WIN-")))
        self.assertEqual(checks["WIN-02"]["evidence"]["details"]["knowledgeSequence"], 1)

    def test_program_versions_become_candidates_only_and_never_a_pass(self):
        _engine, _id, snapshot, device = self.audit(catalogue=self.catalogue())
        candidates = [item for item in snapshot["advisories"] if item["evidenceKind"] == "windows-software"]
        self.assertEqual([item["advisoryId"] for item in candidates], ["CVE-2026-7001"])
        candidate = candidates[0]
        self.assertEqual((candidate["matchStatus"], candidate["confidence"], candidate["manualValidationRequired"], candidate["observedProduct"], candidate["observedVersion"]),
                         ("candidate", "tentative", True, "Fixture Reader", "1.2.3"))
        self.assertEqual(candidate["evidence"]["details"]["inventoryCheckId"], "WIN-SOFTWARE")
        self.assertFalse(candidate["evidence"]["details"]["patchOrBackportValidated"])
        self.assertIn("o‘rnatuvchisi", candidate["limitation"])
        control = by_id(device)["WIN-05"]
        self.assertEqual(control["outcome"], "observed")
        self.assertEqual(control["evidence"]["details"]["confirmedVulnerabilities"], 0)
        self.assertEqual(control["evidence"]["details"]["coveredByKnowledge"], 1)
        self.assertIn("zaiflik tasdig‘i emas", control["reason"])
        self.assertFalse([item for item in snapshot["findings"] if item["checkId"] == "WIN-05"])

    def test_a_program_without_a_rule_or_in_a_cut_list_is_not_matched(self):
        clean = collected(software=fx.software(fx.software_row("Other Tool", "4.0")))
        _e, _i, _snapshot, device = self.audit(clean, self.catalogue())
        self.assertEqual(by_id(device)["WIN-05"]["outcome"], "not_checked")
        self.assertEqual(device["advisories"], [])
        cut = collected(software=fx.software(fx.software_row("Fixture Reader", "1.2.3"), truncated=True))
        _e, _i, _snapshot, device = self.audit(cut, self.catalogue())
        self.assertEqual(by_id(device)["WIN-05"]["outcome"], "not_checked")
        self.assertEqual(device["advisories"], [])
        invalid = collected(software=fx.observed("software", [fx.software_row("Fixture Reader", "1.2.3"), {"Hive": "64", "Key": "x", "DisplayName": ""}], readErrors=0, hivesRead=2))
        _e, _i, _snapshot, device = self.audit(invalid, self.catalogue())
        self.assertEqual(device["advisories"], [])

    def test_the_other_versions_of_the_same_program_do_not_match(self):
        other = collected(software=fx.software(fx.software_row("Fixture Reader", "1.2.4")))
        _e, _i, _snapshot, device = self.audit(other, self.catalogue())
        self.assertEqual(device["advisories"], [])
        self.assertEqual(by_id(device)["WIN-05"]["outcome"], "not_checked")
        self.assertIn("tasdiqlanmadi", by_id(device)["WIN-05"]["reason"])

    def test_without_a_package_the_signed_controls_are_unknown_and_nothing_else_changes(self):
        _engine, _id, snapshot, device = self.audit()
        checks = by_id(device)
        for identifier in ("WIN-02", "WIN-03", "WIN-05"):
            self.assertEqual(checks[identifier]["outcome"], "not_checked", identifier)
        self.assertEqual(checks["WIN-09"]["outcome"], "observed")
        self.assertEqual(checks["WIN-17"]["outcome"], "finding")
        self.assertEqual([item["checkId"] for item in snapshot["findings"] if item["checkId"] in {"WIN-02", "WIN-03"}], [])

    def test_derived_controls_do_not_change_the_authenticated_module_status(self):
        _engine, _id, snapshot, device = self.audit()
        self.assertEqual(snapshot["modules"][2]["status"], "complete")
        self.assertEqual(device["status"], "checked")
        raw_failed = collected()
        raw_failed["checks"] = [item for item in raw_failed["checks"] if item["id"] != "WIN-RDP"] + [
            {"id": "WIN-RDP", "title": "x", "outcome": "error", "status": "error", "evidence": None, "reason": "x", "confidence": "not_assessed"}]
        _engine, _id, snapshot, device = self.audit(raw_failed)
        self.assertEqual(snapshot["modules"][2]["status"], "limited")

    def test_the_pinned_package_is_released_when_the_audit_ends(self):
        engine, audit_id, _snapshot, _device = self.audit(catalogue=self.catalogue())
        self.assertIsNone(engine._runs[audit_id].windows_knowledge)

    def test_a_device_without_windows_evidence_gets_no_windows_control(self):
        result = {"checks": [], "findings": [], "inventory": {}, "limitations": []}
        _engine, _id, _snapshot, device = self.audit(result, self.catalogue())
        self.assertFalse([item for item in device["checks"] if item["id"].startswith("WIN-")])

    def test_the_stored_snapshot_has_no_credential_or_secret_text(self):
        _engine, _id, snapshot, _device = self.audit(catalogue=self.catalogue())
        text = json.dumps(snapshot).lower()
        for forbidden in ("test-password", "audit-password", "recoverypassword", "recovery key", "lapspassword", "ntlm", "unicodepwd"):
            self.assertNotIn(forbidden, text)

    def test_policy_judges_the_stored_evidence_and_survives_a_storage_round_trip(self):
        _engine, _id, snapshot, _device = self.audit(catalogue=self.catalogue())
        stored = json.loads(json.dumps(snapshot, ensure_ascii=False))
        rules = {"deniedSoftware": ["Other Tool"], "allowedAdministrators": ["Administrator"], "inactiveAccountDays": 90}
        policy = validate_policy({**DEFAULT_POLICY, "version": 4, "windowsPolicy": rules})
        result = enrich(stored, {"policy": policy})
        checks = by_id(result["devices"][0])
        self.assertEqual((checks["WIN-04"]["outcome"], checks["WIN-12"]["outcome"]), ("finding", "finding"))
        self.assertEqual(checks["WIN-11"]["outcome"], "finding")  # Everyone in the group stays a finding whatever the list says
        self.assertEqual(checks["WIN-04"]["policyCriterion"]["policyVersion"], 4)
        self.assertEqual(by_id(stored["devices"][0])["WIN-04"]["outcome"], "observed")
        self.assertEqual(result["policy"]["windowsPolicy"], rules)
        html = render_report(result, "html")[0].decode()
        for identifier in ("WIN-02", "WIN-03", "WIN-04", "WIN-05", "WIN-11", "WIN-15", "WIN-17"):
            self.assertIn(identifier, html)

    def test_the_compliance_page_counts_only_judged_windows_controls(self):
        _engine, _id, snapshot, _device = self.audit(catalogue=self.catalogue())
        spec = {"requirements": [{"id": "R1", "title": "RDP", "checkIds": ["WIN-17"]}, {"id": "R2", "title": "Dasturlar", "checkIds": ["WIN-04"]},
                                 {"id": "R3", "title": "Parol", "checkIds": ["WIN-13"]}]}
        result = enrich(snapshot, {"compliance": spec})
        status = {item["id"]: item["status"] for item in result["compliance"]["requirements"]}
        self.assertEqual(status, {"R1": "finding", "R2": "not_checked", "R3": "not_checked"})
        self.assertEqual(result["checkMetrics"]["unknown"] >= 3, True)


class ObservationTests(unittest.TestCase):
    def test_only_complete_lists_and_plain_text_versions_are_compared(self):
        checks = collected()["checks"]
        self.assertEqual([(item.product, item.version, item.kind, item.check_id) for item in _windows_software_observations(checks)],
                         [("Fixture Reader", "1.2.3", "windows-software", "WIN-SOFTWARE"), ("Other Tool", "4.0", "windows-software", "WIN-SOFTWARE")])
        rows = [fx.software_row("A", "1.0"), fx.software_row("B", None), fx.software_row("A", "1.0", key="Other"),
                fx.software_row("D", "1.0", key="D", hive="32")]
        checks = fx.device_checks(extended=[fx.software(*rows)])
        names = [(item.product, item.version) for item in _windows_software_observations(checks)]
        self.assertEqual(names, [("A", "1.0"), ("D", "1.0")])
        self.assertEqual(_windows_software_observations(fx.device_checks(extended=[fx.software(*rows, truncated=True)])), [])
        self.assertEqual(_windows_software_observations(fx.device_checks()), [])
        self.assertEqual(_windows_software_observations([]), [])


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

    def test_the_windows_policy_is_validated_before_saving(self):
        headers = {"X-CSRF-Token": self.csrf}
        policy = self.client.get("/api/policy").json()
        self.assertEqual(policy["windowsPolicy"], {})
        rules = {"deniedSoftware": ["TeamViewer*"], "allowedSoftware": ["7-Zip|23"], "specialSoftware": ["TeamViewer*@PC1"], "allowedAdministrators": ["Administrator"],
                 "inactiveAccountDays": 90, "passwordMinLength": 12, "passwordMaxAgeDays": 90, "passwordHistoryMin": 24, "lockoutThresholdMax": 5, "passwordComplexityRequired": True}
        saved = self.client.put("/api/policy", json={**policy, "windowsPolicy": rules}, headers=headers)
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(saved.json()["windowsPolicy"], rules)
        self.assertGreater(saved.json()["version"], policy["version"])
        for broken in ({"unknown": 1}, {"inactiveAccountDays": 0}, {"deniedSoftware": ["a*b"]}, {"passwordComplexityRequired": "yes"}, {"specialSoftware": ["NoDevice"]}):
            rejected = self.client.put("/api/policy", json={**policy, "windowsPolicy": broken}, headers=headers)
            self.assertEqual(rejected.status_code, 400, broken)
        self.assertEqual(self.client.get("/api/policy").json()["windowsPolicy"], rules)

    def test_the_pinned_package_reaches_the_audit_engine(self):
        context = self.app.state.arkon
        catalogue = MagicMock()
        from datetime import datetime, timedelta, timezone
        expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        with patch.object(context.knowledge, "pin", return_value=({"loaded": True}, catalogue)), patch.object(context.engine, "start", wraps=context.engine.start) as start:
            response = self.client.post("/api/audits", json={"scope": "127.0.0.1", "ports": [65534], "timeoutMs": 200, "concurrency": 1,
                                                             "authorization": {"confirmed": True, "expiresAt": expires}}, headers={"X-CSRF-Token": self.csrf})
            self.assertEqual(response.status_code, 200, response.text)
        self.assertIs(start.call_args.kwargs["windows_knowledge"], catalogue)
        self.assertIs(start.call_args.kwargs["knowledge_matcher"], catalogue.match_inventory)


class PackagingTests(unittest.TestCase):
    """The new Windows modules must ship with the portable rebuild and be reachable by the frozen build's import analysis."""

    ROOT = Path(__file__).resolve().parents[2]
    MODULES = ("windows_controls", "windows_policy", "windows_extended", "windows_knowledge", "windows_time")

    def test_portable_rebuild_selects_every_windows_module(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("rebuild_portable_under_test", self.ROOT / "scripts" / "rebuild_portable.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        selected = set(module.app_files(self.ROOT))
        for name in self.MODULES:
            self.assertIn(f"backend/arkon/{name}.py", selected, name)

    def test_every_windows_module_is_imported_by_plain_statements(self):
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
