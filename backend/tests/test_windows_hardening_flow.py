"""WIN-18 ... WIN-33 inside a real audit run: raw collection of the hardening passes, derived controls, findings, policy and storage."""
from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

from backend.arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from backend.arkon.windows_hardening import HARDENING_CONTROL_IDS
from backend.arkon.engine import WINDOWS_DERIVED_IDS
from backend.arkon.windows_hardening_read import OPTIONAL_RAW_IDS
from backend.tests import windows_fixtures as fx
from backend.tests.test_windows_flow import KNOWLEDGE, FlowBase, by_id, collected
from backend.tests.test_windows_hardening import SERVICE_RULES, service

PROGRAM = "C:\\Program Files\\Vendor\\run.exe"


def hardened(*, settings=None, extra=(), services=None, bitlocker=True):
    """First two passes plus the hardening passes built by the real interpreters, as ``collect_for_host`` returns them."""
    result = collected(services=services)
    base_bitlocker = fx.bitlocker_pair() if bitlocker else None
    records = [settings or fx.settings(uac_enableLua=1, uac_adminPrompt=2, boot_secureBoot=1, lock_inactivity=300),
               *(base_bitlocker[1] if base_bitlocker else []),
               fx.observed("tpm", [fx.tpm_row()]),
               fx.observed("scheduledTasks", [fx.task("Backup", programs=[PROGRAM])]),
               fx.observed("autorunKeys", [fx.autorun_key("Updater", PROGRAM)]), fx.observed("startupCommands", []),
               *extra]
    result["checks"] = result["checks"] + fx.hardening_checks_for(*records)
    if base_bitlocker:
        result["checks"] = result["checks"] + [item for item in fx.device_checks(fx.base_records() + [base_bitlocker[0]], ()) if item["id"] == "WIN-BITLOCKER"]
    return result


class HardeningFlowTests(FlowBase):
    def test_a_windows_audit_stores_the_raw_hardening_checks_and_every_derived_control(self):
        _engine, _id, snapshot, device = self.audit(hardened())
        checks = by_id(device)
        self.assertTrue(set(HARDENING_CONTROL_IDS) <= set(checks))
        for identifier in HARDENING_CONTROL_IDS:
            proof = checks[identifier]["evidence"]
            if proof is not None:  # a control with nothing to judge keeps no evidence rather than a made-up one
                self.assertEqual((proof["method"], proof["details"]["control"]), ("windows_control_analysis", identifier), identifier)
            else:
                self.assertEqual(checks[identifier]["outcome"], "not_checked", identifier)
        self.assertEqual((checks["WIN-22"]["outcome"], checks["WIN-26"]["outcome"], checks["WIN-27"]["outcome"]), ("pass", "pass", "pass"))
        self.assertEqual(checks["WIN-18"]["outcome"], "pass")
        self.assertEqual(checks["WIN-32"]["outcome"], "observed")  # needs an organisation limit
        self.assertEqual(checks["WIN-24"]["outcome"], "observed")  # a program in Program Files is not a verdict without a policy
        self.assertEqual(checks["WIN-25"]["outcome"], "observed")
        for identifier in ("WIN-29", "WIN-30"):
            self.assertNotEqual(checks[identifier]["outcome"], "pass", identifier)
        self.assertEqual([item["checkId"] for item in snapshot["findings"] if item["checkId"] in {"WIN-22", "WIN-26", "WIN-27", "WIN-18"}], [])

    def test_optional_raw_hardening_checks_do_not_change_the_authenticated_module_status(self):
        _engine, _id, snapshot, device = self.audit(hardened())
        self.assertEqual(snapshot["modules"][2]["status"], "complete")
        self.assertEqual(device["status"], "checked")
        optional = hardened()
        optional["checks"] = [item if item["id"] != "WIN-TPM" else {**item, "outcome": "not_checked", "status": "not_checked", "evidence": None,
                                                                    "reason": "Win32_Tpm klassi mavjud emas."} for item in optional["checks"]]
        _engine, _id, snapshot, _device = self.audit(optional)
        self.assertEqual(snapshot["modules"][2]["status"], "complete")

    def test_a_failed_hardening_pass_limits_the_module_and_leaves_its_controls_without_a_verdict(self):
        failed = hardened()
        failed["checks"] = [item for item in failed["checks"] if item["id"] not in {"WIN-SETTINGS"}] + [
            {"id": "WIN-HARDENING-SETTINGS", "title": "x", "outcome": "error", "status": "error", "evidence": None,
             "reason": "Xavfsizlik sozlamalarini o‘qish bajarilmadi.", "confidence": "not_assessed"}]
        _engine, _id, snapshot, device = self.audit(failed)
        self.assertEqual(snapshot["modules"][2]["status"], "limited")
        derived = by_id(device)
        for identifier in ("WIN-22", "WIN-26"):
            self.assertEqual(derived[identifier]["outcome"], "error", identifier)  # the failed pass's own outcome, never a pass
            self.assertIn("Xavfsizlik sozlamalarini o‘qish bajarilmadi", derived[identifier]["reason"])
        self.assertEqual([item["checkId"] for item in snapshot["findings"] if item["checkId"] in {"WIN-22", "WIN-26"}], [])

    def test_a_weak_configuration_gives_findings_attached_to_the_device(self):
        weak = hardened(settings=fx.settings(uac_enableLua=0, uac_adminPrompt=0, boot_secureBoot=0), extra=[fx.observed("tpm", [fx.tpm_row(enabled=False)])],
                        services=[service("RemoteRegistry")])
        # A second hardening record of the same key would be a duplicate, so the weak case builds its own list.
        weak["checks"] = [item for item in weak["checks"] if item["id"] != "WIN-TPM"] + [item for item in fx.hardening_checks_for(fx.observed("tpm", [fx.tpm_row(enabled=False)]))]
        _engine, _id, snapshot, device = self.audit(weak)
        codes = {item["checkId"] for item in snapshot["findings"]}
        self.assertTrue({"WIN-22", "WIN-26", "WIN-27"} <= codes, codes)
        for item in snapshot["findings"]:
            if item["checkId"] in {"WIN-22", "WIN-26", "WIN-27"}:
                self.assertEqual((item["deviceId"], item["device"]), (device["id"], device["name"]))
                self.assertTrue(item["title"] and item["remediation"])

    def test_a_signed_service_rule_judges_a_running_service_and_without_it_nothing_is_judged(self):
        catalogue = self.catalogue(KNOWLEDGE + SERVICE_RULES)
        risky = hardened(services=[service("RemoteRegistry"), service("FixtureEdrAgent")])
        _engine, _id, snapshot, device = self.audit(risky, catalogue)
        item = by_id(device)["WIN-23"]
        self.assertEqual(item["outcome"], "finding")
        self.assertIn("WIN-23", {finding["checkId"] for finding in snapshot["findings"]})
        _engine, _id, snapshot, device = self.audit(risky)
        self.assertEqual(by_id(device)["WIN-23"]["outcome"], "observed")
        self.assertNotIn("WIN-23", {finding["checkId"] for finding in snapshot["findings"]})

    def test_a_device_without_hardening_evidence_keeps_all_sixteen_controls_unjudged(self):
        _engine, _id, snapshot, device = self.audit()
        checks = by_id(device)
        for identifier in HARDENING_CONTROL_IDS:
            self.assertIn(identifier, checks)
            self.assertNotIn(checks[identifier]["outcome"], ("pass", "finding"), identifier)
        self.assertEqual(snapshot["modules"][2]["status"], "complete")

    def test_the_optional_raw_ids_are_the_ones_the_engine_ignores_for_module_status(self):
        self.assertTrue(set(OPTIONAL_RAW_IDS) <= WINDOWS_DERIVED_IDS)
        self.assertTrue(set(HARDENING_CONTROL_IDS) <= WINDOWS_DERIVED_IDS)

    def test_policy_judges_the_stored_hardening_evidence_and_the_snapshot_is_not_changed(self):
        _engine, _id, snapshot, _device = self.audit(hardened())
        stored = json.loads(json.dumps(snapshot, ensure_ascii=False))
        before = deepcopy(stored)
        rules = {"screenLockMaxSeconds": 600, "allowedAutoruns": ["C:\\Program Files\\Vendor\\*"], "allowedScheduledTasks": ["\\Vendor\\Backup"], "tpmRequired": True}
        policy = validate_policy({**DEFAULT_POLICY, "version": 5, "windowsPolicy": rules})
        result = enrich(stored, {"policy": policy})
        checks = by_id(result["devices"][0])
        self.assertEqual((checks["WIN-32"]["outcome"], checks["WIN-24"]["outcome"], checks["WIN-25"]["outcome"], checks["WIN-27"]["outcome"]), ("pass", "pass", "pass", "pass"))
        self.assertEqual(checks["WIN-32"]["policyCriterion"]["policyVersion"], 5)
        self.assertEqual(stored, before)
        self.assertEqual(by_id(stored["devices"][0])["WIN-32"]["outcome"], "observed")
        strict = validate_policy({**DEFAULT_POLICY, "version": 6, "windowsPolicy": {"screenLockMaxSeconds": 120}})
        self.assertEqual(by_id(enrich(stored, {"policy": strict})["devices"][0])["WIN-32"]["outcome"], "finding")

    def test_the_stored_snapshot_has_no_secret_text(self):
        extra = [fx.observed("scheduledTasks", [fx.task("Backup", programs=['"C:\\Tools\\b.exe" /password:hunter2'])])]
        result = hardened()
        result["checks"] = [item for item in result["checks"] if item["id"] != "WIN-SCHEDULEDTASKS"] + fx.hardening_checks_for(*extra)
        _engine, _id, snapshot, _device = self.audit(result)
        text = json.dumps(snapshot).lower()
        for forbidden in ("hunter2", "recoverypassword", "keyprotector", "lapspassword", "unicodepwd"):
            self.assertFalse(forbidden in text, forbidden)


class PackagingTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[2]
    MODULES = ("windows_hardening", "windows_hardening_policy", "windows_hardening_read", "windows_hardening_scripts", "windows_import_evidence")

    def test_the_portable_source_set_contains_every_hardening_module(self):
        """``rebuild_portable.py`` collects ``backend/arkon/*.py``; a new module must be in that set (read only, nothing is written)."""
        spec = importlib.util.spec_from_file_location("rebuild_portable_probe", self.ROOT / "scripts" / "rebuild_portable.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        names = set(module.app_files(self.ROOT))
        for name in self.MODULES:
            self.assertIn(f"backend/arkon/{name}.py", names, name)

    def test_the_modules_import_and_the_lazy_imports_resolve(self):
        import backend.arkon.collectors as collectors
        import backend.arkon.windows_policy as policy
        for name in self.MODULES:
            self.assertTrue(importlib.util.find_spec(f"backend.arkon.{name}"), name)
        self.assertTrue(callable(collectors._windows_hardening_pass))
        self.assertTrue(callable(policy.apply_windows_policy))


if __name__ == "__main__":
    unittest.main()
