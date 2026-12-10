"""A Linux audit stores the derived LNX controls and CVE candidates through the engine, and the organisation policy reaches them on read."""
from __future__ import annotations

import json
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from backend.arkon.analysis import DEFAULT_POLICY, enrich, validate_policy
from backend.arkon.engine import AuditEngine
from backend.arkon.knowledge_catalog import InventoryMatches
from backend.tests import linux_fixtures as F
from backend.tests.test_engine import authorized, until

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

ADDRESS = "127.0.0.1"


def collected(distro="ubuntu-24.04", privileged=True):
    checks = F.host_checks(distro, privileged)
    return {"checks": checks, "findings": [], "inventory": {item["id"]: item["evidence"]["details"]["output"] for item in checks
                                                            if item["id"] in {"LIN-OS", "LIN-PACKAGES"} and item.get("outcome") == "observed"}, "limitations": []}


def matcher(below=True):
    """A signed-package stand-in: openssh-server on Ubuntu is below its fix; bash has a met fix threshold."""
    def match(products):
        result = InventoryMatches(checked=set(range(len(products))))
        for index, product in enumerate(products):
            if product.kind != "linux-package":
                continue
            if product.product == "openssh-server" and below:
                result.candidates[index] = [{"id": "CVE-2026-1001", "provider": "Ubuntu", "fixedVersion": "1:9.6p1-3ubuntu13.9", "sourcePackage": "openssh",
                                             "matchBasis": "ubuntu_package_version", "knowledgeSequence": 5, "knowledgeSha256": "b" * 64, "dataSchemaVersion": "1.4"}]
            if product.product == "bash":
                result.backports.append({"id": "CVE-2026-1002", "provider": "Ubuntu", "fixedVersion": "5.2.21-2ubuntu1", "sourcePackage": "bash", "matchBasis": "ubuntu_fixed_threshold",
                                         "observedProduct": "bash", "inventoryEvidenceSha256": product.sha256})
        return result
    return match


class LinuxFlowTests(unittest.TestCase):
    def audit(self, result, knowledge=None):
        engine = AuditEngine(credential_lookup=lambda _id: {"kind": "ssh", "scope": ADDRESS, "username": "audit", "password": "fixture-only"})
        self.addCleanup(engine.shutdown)
        with patch("backend.arkon.engine.collect_for_host", return_value=result):
            engine.start(authorized(ports=[65534], credentialIds=["cred"], concurrency=1), knowledge_matcher=knowledge)
            snapshot = until(engine, timeout=10)
        return snapshot, snapshot["devices"][0]

    def test_the_engine_stores_every_control_and_the_findings_point_at_the_device(self):
        broken = F.FILEMODES.replace("640|root|shadow|regular file|/etc/shadow\n", "666|root|root|regular file|/etc/shadow\n")
        result = collected()
        result["checks"] = F.replace(result["checks"], "LIN-FILEMODES", broken)
        snapshot, device = self.audit(result)
        controls = {item["id"]: item for item in device["checks"] if item["id"].startswith("LNX-")}
        self.assertEqual(list(controls), [f"LNX-{number:02d}" for number in range(1, 21)])
        self.assertEqual(controls["LNX-12"]["outcome"], "finding")
        finding = next(item for item in snapshot["findings"] if item["checkId"] == "LNX-12-MODE")
        self.assertEqual((finding["deviceId"], finding["device"]), (device["id"], device["name"]))
        self.assertEqual(finding["evidence"]["sha256"], controls["LNX-12"]["evidence"]["sha256"])
        self.assertNotIn("fixture-only", json.dumps(snapshot))

    def test_cve_candidates_and_update_state_come_from_the_signed_matcher_and_stay_candidates(self):
        snapshot, device = self.audit(collected(), matcher())
        controls = {item["id"]: item for item in device["checks"]}
        self.assertEqual(controls["LNX-03"]["outcome"], "tentative")
        self.assertEqual(controls["LNX-03"]["evidence"]["details"]["packages"], ["openssh-server"])
        self.assertEqual(controls["LNX-05"]["outcome"], "tentative")
        candidates = [item for item in snapshot["advisories"] if item["evidenceKind"] == "linux-package"]
        self.assertEqual([item["advisoryId"] for item in candidates], ["CVE-2026-1001"])
        self.assertFalse([item for item in snapshot["findings"] if item["checkId"] in {"LNX-03", "LNX-05"}])

    def test_without_a_signed_package_updates_and_cves_are_unknown(self):
        _snapshot, device = self.audit(collected())
        controls = {item["id"]: item for item in device["checks"]}
        self.assertEqual((controls["LNX-03"]["outcome"], controls["LNX-05"]["outcome"]), ("not_checked", "not_checked"))

    def test_a_device_without_an_ssh_session_has_no_linux_controls(self):
        result = collected()
        result["checks"] = [item for item in result["checks"] if item["id"] != "LIN-CONNECT"]
        _snapshot, device = self.audit(result)
        self.assertFalse([item for item in device["checks"] if item["id"].startswith("LNX-")])

    def test_policy_is_applied_when_the_result_is_read_and_the_stored_audit_is_unchanged(self):
        snapshot, _device = self.audit(collected())
        before = json.dumps(snapshot, sort_keys=True)
        policy = validate_policy({**DEFAULT_POLICY, "version": 7, "linuxPolicy": {"allowedSudoUsers": ["bob"], "forbiddenServices": ["cron"]}})
        read = enrich(deepcopy(snapshot), {"policy": policy})
        controls = {item["id"]: item for item in read["devices"][0]["checks"]}
        self.assertEqual((controls["LNX-07"]["outcome"], controls["LNX-10"]["outcome"]), ("finding", "finding"))
        self.assertEqual({"LNX-07-POLICY", "LNX-10-POLICY"} <= {item["checkId"] for item in read["findings"]}, True)
        self.assertEqual(json.dumps(snapshot, sort_keys=True), before)
        plain = enrich(deepcopy(snapshot), {"policy": validate_policy(deepcopy(DEFAULT_POLICY))})
        self.assertEqual({item["id"]: item["outcome"] for item in plain["devices"][0]["checks"] if item["id"] in {"LNX-07", "LNX-10"}}, {"LNX-07": "observed", "LNX-10": "observed"})


if __name__ == "__main__":
    unittest.main()
