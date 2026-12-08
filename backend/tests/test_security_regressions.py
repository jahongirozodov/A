"""Independent regressions for authorization and restore/start serialization.

All HTTP calls stay inside TestClient. The concurrency test mocks engine.start
so even a failed security regression cannot initiate a network audit.
"""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fastapi.testclient import TestClient
from arkon.api import create_app
from arkon.analysis import compliance_for
from arkon.security import COOKIE

PASSWORD = "Regression-test-password-47"


class SecurityRegressions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = create_app(self.temp.name, allow_test_host=True)
        self.context = self.app.state.arkon
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        created = self.post("/api/setup", {"username": "admin", "password": PASSWORD})
        self.assertEqual(created.status_code, 200, created.text)
        self.csrf = created.json()["csrf"]

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def post(self, path, payload):
        return self.client.post(path, json=payload, headers={"X-CSRF-Token": self.csrf})

    def update(self, path, payload):
        return self.client.patch(path, json=payload, headers={"X-CSRF-Token": self.csrf})

    def login(self, username, password=PASSWORD):
        self.post("/api/logout", {})
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        response = self.post("/api/login", {"username": username, "password": password})
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = response.json()["csrf"]

    def finding_fixture(self):
        source = {"devices": [{"ip": "192.0.2.19", "name": "Imported evidence"}],
                  "findings": [{"ip": "192.0.2.19", "title": "Test control", "severity": "medium", "evidence": "Source observation"}]}
        response = self.post("/api/import", {"filename": "fixture.json", "contentBase64": base64.b64encode(json.dumps(source).encode()).decode()})
        self.assertEqual(response.status_code, 200, response.text)
        run = response.json()
        return f"/api/audits/{run['auditId']}/findings/{run['findings'][0]['id']}"

    def test_auditor_workflow_allowed_but_risk_acceptance_is_admin_only(self):
        self.assertEqual(self.post("/api/users", {"username": "auditor", "password": PASSWORD, "role": "auditor"}).status_code, 200)
        endpoint = self.finding_fixture()
        self.login("auditor")
        allowed = self.update(endpoint, {"status": "reviewed", "owner": "Auditor", "note": "Evidence reviewed", "evidence": "Source reference", "dueDate": None})
        self.assertEqual(allowed.status_code, 200, allowed.text)
        self.assertEqual(allowed.json()["status"], "reviewed")
        expiry = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
        denied = self.update(endpoint, {"status": "risk_accepted", "note": "Accept", "riskExpiresAt": expiry})
        self.assertEqual(denied.status_code, 403)
        self.login("admin")
        accepted = self.update(endpoint, {"status": "risk_accepted", "note": "Approved exception", "riskExpiresAt": expiry})
        self.assertEqual(accepted.status_code, 200, accepted.text)
        self.login("auditor")
        self.assertEqual(self.update(endpoint, {"note": "Alter acceptance without status"}).status_code, 403)
        self.assertEqual(self.update(endpoint, {"riskExpiresAt": (datetime.now(timezone.utc) + timedelta(days=365)).isoformat()}).status_code, 403)

    def test_restore_revokes_a_start_already_authenticated_and_waiting(self):
        changed = self.client.put("/api/settings", json={"sessionMinutes": 5}, headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(changed.status_code, 200)
        backup = self.post("/api/backup", {"password": PASSWORD})
        self.assertEqual(backup.status_code, 200, backup.text[:200])
        self.client.put("/api/settings", json={"sessionMinutes": 15}, headers={"X-CSRF-Token": self.csrf})
        token, csrf = self.client.cookies.get(COOKIE), self.csrf
        headers = {"Cookie": f"{COOKIE}={token}", "X-CSRF-Token": csrf}
        restore_entered, release_restore, start_authenticated = threading.Event(), threading.Event(), threading.Event()
        original_restore, original_get = self.context.store.restore, self.context.sessions.get

        def held_restore(*args, **kwargs):
            restore_entered.set()
            if not release_restore.wait(10):
                raise RuntimeError("Test restore barrier timed out")
            return original_restore(*args, **kwargs)

        def observed_session_get(token_value, touch=False):
            result = original_get(token_value, touch=touch)
            if restore_entered.is_set() and touch and result is not None:
                start_authenticated.set()
            return result

        payload = {"scope": "127.0.0.1", "ports": [65534], "timeoutMs": 100, "concurrency": 1,
                   "authorization": {"confirmed": True, "expiresAt": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat()}}
        with patch.object(self.context.store, "restore", side_effect=held_restore), \
             patch.object(self.context.sessions, "get", side_effect=observed_session_get), \
             patch.object(self.context.engine, "start", side_effect=AssertionError("A revoked session must never reach the engine")) as engine_start, \
             ThreadPoolExecutor(max_workers=2) as workers:
            restoration = workers.submit(self.client.post, "/api/restore", json={"password": PASSWORD, "contentBase64": base64.b64encode(backup.content).decode()}, headers=headers)
            try:
                self.assertTrue(restore_entered.wait(5), "Restore worker did not enter")
                pending_start = workers.submit(self.client.post, "/api/audits", json=payload, headers=headers)
                self.assertTrue(start_authenticated.wait(5), "Start was not authenticated before restore completed")
                self.assertFalse(pending_start.done())
            finally:
                release_restore.set()
            restored_response = restoration.result(timeout=10)
            start_response = pending_start.result(timeout=10)
            self.assertEqual(restored_response.status_code, 200, restored_response.text)
            self.assertEqual(start_response.status_code, 401, start_response.text)
            engine_start.assert_not_called()
        self.assertEqual(self.context.sessions.idle_seconds, 300)
        self.assertIsNone(self.context.sessions.get(token))
        self.assertEqual(self.client.get("/api/audits").status_code, 401)

    def test_setting_limits_match_engine_instead_of_saving_unusable_values(self):
        for payload in ({"timeoutMs": 10001}, {"timeoutMs": 99}, {"concurrency": 65}, {"concurrency": 0}):
            with self.subTest(payload=payload):
                result = self.client.put("/api/settings", json=payload, headers={"X-CSRF-Token": self.csrf})
                self.assertEqual(result.status_code, 400, result.text)
        result = self.client.put("/api/settings", json={"timeoutMs": 10000, "concurrency": 64}, headers={"X-CSRF-Token": self.csrf})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["concurrency"], 64)

    def test_account_changes_invalidate_http_sessions_and_last_admin_is_kept(self):
        blocked = self.update("/api/users/admin", {"disabled": True})
        self.assertEqual(blocked.status_code, 400)
        self.assertEqual(self.client.get("/api/users").status_code, 200)
        changed = self.post("/api/password", {"currentPassword": PASSWORD, "newPassword": PASSWORD + "-updated"})
        self.assertEqual(changed.status_code, 200, changed.text)
        self.assertTrue(changed.json()["reauthenticate"])
        self.assertEqual(self.client.get("/api/users").status_code, 401)
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        self.assertEqual(self.post("/api/login", {"username": "admin", "password": PASSWORD}).status_code, 401)
        self.login("admin", PASSWORD + "-updated")
        self.assertEqual(self.post("/api/users", {"username": "auditor", "password": PASSWORD, "role": "auditor"}).status_code, 200)
        demotion = self.update("/api/users/auditor", {"role": "viewer"})
        self.assertEqual(demotion.status_code, 200, demotion.text)
        self.assertEqual(self.client.get("/api/users").status_code, 401)
        self.login("auditor")
        self.assertEqual(self.post("/api/audits", {}).status_code, 403)


class CoverageRegressions(unittest.TestCase):
    def test_only_complete_mapped_target_coverage_can_be_compliant(self):
        requirement = {"requirements": [{"id": "ORG-1", "title": "A and B on each host", "checkIds": ["A", "B"]}]}
        checked = {"id": "host-1", "checks": [{"id": "A", "outcome": "pass"}, {"id": "B", "outcome": "pass"}]}
        cases = [
            ({"devices": [{"id": "host-1", "checks": [{"id": "A", "outcome": "pass"}]}], "coverage": {"planned": 1}}, "not_checked", False),
            ({"devices": [checked], "coverage": {"planned": 2}}, "not_checked", False),
            ({"devices": [checked], "coverage": {"planned": 1}}, "compliant", True),
            ({"devices": [{"id": "host-1", "checks": [{"id": "A", "outcome": "finding"}, {"id": "B", "outcome": "permission_denied"}]}], "coverage": {"planned": 1}}, "finding", False),
        ]
        for data, status, complete in cases:
            with self.subTest(expected=status, complete=complete):
                result = compliance_for(data, requirement)
                self.assertEqual(result["requirements"][0]["status"], status)
                self.assertEqual(result["requirements"][0]["coverageComplete"], complete)
                if status == "not_checked":
                    self.assertIsNone(result["percentage"])


if __name__ == "__main__":
    unittest.main()
