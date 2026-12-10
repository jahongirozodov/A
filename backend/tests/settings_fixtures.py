"""A logged-in local API client for the Settings tests (SET-01 ... SET-22). Nothing here touches the network: the app runs in-process on a temporary data folder."""
from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from arkon.api import create_app

PASSWORD = "Test-password-42!"
REPOSITORY = Path(__file__).resolve().parents[2]


class SettingsApiCase(unittest.TestCase):
    """Admin session on an empty store. ``root`` is the real repository, so the shipped baselines and the built page are the ones tested."""
    root = REPOSITORY

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data_dir = Path(self.tmp.name) / "data"
        self.app = create_app(self.data_dir, self.root, allow_test_host=True)
        self.client = TestClient(self.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.store = self.app.state.arkon.store
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        made = self.post("/api/setup", {"username": "admin", "password": PASSWORD})
        self.assertEqual(made.status_code, 200, made.text)
        self.csrf = made.json()["csrf"]

    def headers(self):
        return {"X-CSRF-Token": self.csrf}

    def get(self, path, **kwargs):
        return self.client.get(path, **kwargs)

    def post(self, path, value=None):
        return self.client.post(path, json=value if value is not None else {}, headers=self.headers())

    def put(self, path, value):
        return self.client.put(path, json=value, headers=self.headers())

    def patch(self, path, value):
        return self.client.patch(path, json=value, headers=self.headers())

    def delete(self, path):
        return self.client.delete(path, headers=self.headers())

    def login_as(self, username, role):
        """Create a user with ``role`` (as the admin) and switch the client to that user."""
        self.assertEqual(self.post("/api/users", {"username": username, "password": PASSWORD, "role": role}).status_code, 200)
        self.post("/api/logout", {})
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        made = self.post("/api/login", {"username": username, "password": PASSWORD})
        self.assertEqual(made.status_code, 200, made.text)
        self.csrf = made.json()["csrf"]

    def login_admin(self):
        self.post("/api/logout", {})
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        made = self.post("/api/login", {"username": "admin", "password": PASSWORD})
        self.assertEqual(made.status_code, 200, made.text)
        self.csrf = made.json()["csrf"]

    def policy(self):
        return self.get("/api/policy").json()

    def save_policy(self, changes=None, reason=None, **fields):
        value = {**self.policy(), **(changes or {}), **fields}
        if reason is not None:
            value["changeReason"] = reason
        return self.put("/api/policy", value)

    def import_run(self, findings=None, devices=None):
        """A finished imported audit (evidence source stays 'import'); returns the stored run."""
        payload = {"devices": devices or [{"ip": "192.0.2.10", "name": "srv-1", "services": [{"port": 80, "name": "HTTP"}]}],
                   "findings": findings or [{"id": "f1", "ip": "192.0.2.10", "title": "Sinov topilmasi", "severity": "Yuqori"}]}
        made = self.post("/api/import", {"filename": "lab.json", "contentBase64": base64.b64encode(json.dumps(payload).encode()).decode()})
        self.assertEqual(made.status_code, 200, made.text)
        return made.json()
