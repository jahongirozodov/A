"""Local API for the knowledge base: install, delta, rollback, Nuclei settings and status (VUL-09, VUL-07)."""
import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from arkon.api import create_app
from backend.tests.nuclei_fixtures import binary_of, calls, install_fake, pinned as fake_pin, sha256_of
from backend.tests.package_fixtures import build_package, cvss_document, epss_document, kev_document, nuclei_files


class KnowledgeApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / "root"
        (root / "trust").mkdir(parents=True)
        (root / "index.html").write_text("<!doctype html><html lang=\"uz\"><head></head><body></body></html>", encoding="utf-8")
        self.signer = Ed25519PrivateKey.generate()  # test-only key
        (root / "trust" / "knowledge-public.pem").write_bytes(self.signer.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.client = TestClient(create_app(Path(self.tmp.name) / "data", root, allow_test_host=True))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        response = self.post("/api/setup", {"username": "admin", "password": "Test-password-42!"})
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = response.json()["csrf"]
        self.sequence = 0

    def post(self, path, value):
        return self.client.post(path, json=value, headers={"X-CSRF-Token": self.csrf})

    def put(self, path, value):
        return self.client.put(path, json=value, headers={"X-CSRF-Token": self.csrf})

    def upload(self, **kwargs):
        self.sequence += 1
        kwargs.setdefault("sequence", self.sequence)
        blob = build_package(self.signer, **kwargs)
        return self.post("/api/knowledge", {"filename": "update.arkupd", "contentBase64": base64.b64encode(blob).decode()})

    def test_install_shows_dated_datasets_and_sources(self):
        response = self.upload(files={"kev.json": kev_document(), "epss.json": epss_document(), "cvss.json": cvss_document()})
        self.assertEqual(response.status_code, 200, response.text)
        status = self.client.get("/api/knowledge").json()
        self.assertEqual((status["dataSchemaVersion"], status["updateType"]), ("1.6", "full"))
        self.assertEqual({key: value["records"] for key, value in status["datasets"].items()}, {"cvss": 2, "kev": 1, "epss": 2})
        self.assertIn("redistribution", status["sources"][0])
        self.assertFalse(status["hasPrevious"])

    def test_unsigned_or_tampered_package_is_refused_and_changes_nothing(self):
        self.assertEqual(self.upload().status_code, 200)
        before = self.client.get("/api/knowledge").json()
        for blob in (build_package(Ed25519PrivateKey.generate(), sequence=9), build_package(self.signer, sequence=9, tamper=("advisories.json",))):
            response = self.post("/api/knowledge", {"filename": "x.arkupd", "contentBase64": base64.b64encode(blob).decode()})
            self.assertEqual(response.status_code, 400)
        self.assertEqual(self.client.get("/api/knowledge").json()["sha256"], before["sha256"])

    def test_delta_install_then_rollback_and_roll_forward(self):
        first = self.upload(files={"kev.json": kev_document(), "epss.json": epss_document()})
        self.assertEqual(first.status_code, 200)
        base = first.json()
        second = self.upload(files={"kev.json": kev_document(), "epss.json": epss_document(model_age=0)}, update_type="delta",
                             base=(1, base["contentSha256"]), omit=("advisories.json", "kev.json"))
        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual((second.json()["sequence"], second.json()["updateType"], second.json()["hasPrevious"]), (2, "delta", True))
        back = self.post("/api/knowledge/rollback", {})
        self.assertEqual(back.status_code, 200, back.text)
        self.assertEqual((back.json()["sequence"], back.json()["sha256"]), (1, base["sha256"]))
        forward = self.post("/api/knowledge/rollback", {})
        self.assertEqual(forward.json()["sequence"], 2)
        actions = [item["action"] for item in self.client.get("/api/logs").json()["items"]]
        self.assertEqual(actions.count("knowledge.rolled_back"), 2)

    def test_rollback_without_a_backup_is_refused_and_needs_the_csrf_token(self):
        self.assertEqual(self.post("/api/knowledge/rollback", {}).status_code, 400)
        self.assertEqual(self.upload().status_code, 200)
        self.assertEqual(self.post("/api/knowledge/rollback", {}).status_code, 400, "one package has no backup")
        self.assertIn(self.client.post("/api/knowledge/rollback", json={}).status_code, (401, 403))

    def test_nuclei_settings_are_validated_and_stored_normalised(self):
        bad = self.put("/api/settings", {"nuclei": {"enabled": True, "rateLimit": 500}})
        self.assertEqual(bad.status_code, 400)
        good = self.put("/api/settings", {"nuclei": {"enabled": True, "rateLimit": 3}})
        self.assertEqual(good.status_code, 200, good.text)
        self.assertEqual(good.json()["nuclei"], {"enabled": True, "rateLimit": 3, "concurrency": 2, "timeoutSeconds": 120, "requestTimeoutSeconds": 10,
                                                 "binaryPath": "", "binarySha256": ""})

    def test_nuclei_binary_path_and_hash_are_pinned_together_and_validated(self):
        fake = install_fake(Path(self.tmp.name) / "fake-bin")
        pin = fake_pin(fake)
        for bad in ({"binaryPath": pin["binaryPath"]}, {"binarySha256": pin["binarySha256"]}, {**pin, "binaryPath": "nuclei"},
                    {**pin, "binaryPath": "/opt/../tmp/nuclei"}, {**pin, "binarySha256": "xyz"}, {**pin, "binarySha256": "A" * 63}):
            with self.subTest(bad=bad):
                self.assertEqual(self.put("/api/settings", {"nuclei": {"enabled": True, **bad}}).status_code, 400)
        good = self.put("/api/settings", {"nuclei": {"enabled": True, **pin}})
        self.assertEqual(good.status_code, 200, good.text)
        self.assertEqual((good.json()["nuclei"]["binaryPath"], good.json()["nuclei"]["binarySha256"]), (pin["binaryPath"], pin["binarySha256"]))

    def test_nuclei_status_without_a_configured_path_is_the_plain_state_and_never_reads_path(self):
        fake = install_fake(Path(self.tmp.name) / "fake-bin")
        with patch.dict(os.environ, {"PATH": str(fake)}):  # a runnable "nuclei" on PATH must not be picked up
            response = self.client.get("/api/nuclei")
        self.assertEqual(response.status_code, 200, response.text)
        value = response.json()
        self.assertEqual((value["state"], value["installed"], value["enabled"]), ("not_configured", False, False))
        self.assertIn("PATH dan qidirilmaydi", value["message"])

    def test_nuclei_status_with_reviewed_catalogue_and_pinned_fake_binary(self):
        fake = install_fake(Path(self.tmp.name) / "fake-bin")
        self.assertEqual(self.upload(files=nuclei_files()).status_code, 200)
        self.assertEqual(self.client.get("/api/knowledge").json()["nucleiTemplates"], 1)
        self.assertEqual(self.put("/api/settings", {"nuclei": {"enabled": True, **fake_pin(fake)}}).status_code, 200)
        value = self.client.get("/api/nuclei").json()
        self.assertEqual((value["state"], value["version"], value["templates"]), ("ready", "3.2.1", 1))
        self.assertEqual(value["settings"]["binarySha256"], sha256_of(binary_of(fake)))

    def test_nuclei_status_with_a_wrong_pinned_hash_is_refused_and_not_ready(self):
        fake = install_fake(Path(self.tmp.name) / "fake-bin")
        self.assertEqual(self.put("/api/settings", {"nuclei": {"enabled": True, "binaryPath": binary_of(fake), "binarySha256": "0" * 64}}).status_code, 200)
        value = self.client.get("/api/nuclei").json()
        self.assertEqual((value["state"], value["installed"]), ("hash_mismatch", False))
        self.assertIsNone(value["version"])
        self.assertEqual(calls(fake), [], "a binary whose hash does not match is never executed")

    def test_audit_record_keeps_the_nuclei_state_when_enabled(self):
        self.assertEqual(self.put("/api/settings", {"nuclei": {"enabled": True}}).status_code, 200)
        expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        response = self.post("/api/audits", {"scope": "127.0.0.1", "ports": [65531], "timeoutMs": 200, "concurrency": 1,
                                             "authorization": {"confirmed": True, "expiresAt": expires}})
        self.assertEqual(response.status_code, 200, response.text)
        ident = response.json()["auditId"]
        end = time.monotonic() + 10
        run = {}
        while time.monotonic() < end:
            run = self.client.get("/api/audits/" + ident).json()
            if run.get("complete"):
                break
            time.sleep(0.05)
        self.assertTrue(run["complete"], run)
        self.assertEqual((run["nuclei"]["state"], run["nuclei"]["enabled"]), ("not_configured", True))
        nuclei = [item for device in run["devices"] for item in device["checks"] if item["id"] == "NUCLEI-SCAN"]
        self.assertEqual([item["outcome"] for item in nuclei], ["not_applicable"], "no confirmed web service: nothing to scan, and not a pass")

    def test_stale_base_warning_follows_the_configured_threshold_and_is_attached_to_the_audit(self):
        old = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat().replace("+00:00", "Z")
        self.assertEqual(self.upload(created_at=old).status_code, 200)
        status = self.client.get("/api/knowledge").json()
        self.assertEqual((status["stale"], status["baseState"]["state"], status["baseState"]["ageDays"]), (False, "fresh", 20))
        self.assertEqual(self.put("/api/settings", {"knowledgeStaleDays": 10}).status_code, 200)
        status = self.client.get("/api/knowledge").json()
        self.assertEqual((status["stale"], status["staleAfterDays"], status["baseState"]["state"]), (True, 10, "stale"))
        self.assertIn("eskirgan", status["baseState"]["text"])
        expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        started = self.post("/api/audits", {"scope": "127.0.0.1", "ports": [65529], "timeoutMs": 200, "concurrency": 1,
                                            "authorization": {"confirmed": True, "expiresAt": expires}})
        self.assertEqual(started.status_code, 200, started.text)
        end, run = time.monotonic() + 10, {}
        while time.monotonic() < end:
            run = self.client.get("/api/audits/" + started.json()["auditId"]).json()
            if run.get("complete"):
                break
            time.sleep(0.05)
        self.assertEqual((run["knowledgeBase"]["state"], run["knowledgeBase"]["staleAfterDays"], run["knowledgeBase"]["sequence"]), ("stale", 10, 1))
        self.assertEqual(run["risk"]["knowledgeBase"]["date"], run["knowledgeBase"]["date"])
        self.assertEqual(run["checkMetrics"]["knowledgeBase"]["state"], "stale")
        self.assertEqual(self.put("/api/settings", {"knowledgeStaleDays": 60}).status_code, 200)
        later = self.client.get("/api/audits/" + run["auditId"]).json()
        self.assertEqual(later["knowledgeBase"]["state"], "stale", "the stored statement of a finished audit does not change")

    def test_a_disabled_nuclei_does_not_read_the_pinned_catalogue_or_reach_the_engine(self):
        context = self.client.app.state.arkon
        catalogue = MagicMock()
        expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        with patch.object(context.knowledge, "pin", return_value=({"loaded": True}, catalogue)), \
                patch.object(context.engine, "start", wraps=context.engine.start) as start:
            response = self.post("/api/audits", {"scope": "127.0.0.1", "ports": [65532], "timeoutMs": 200, "concurrency": 1,
                                                 "authorization": {"confirmed": True, "expiresAt": expires}})
            self.assertEqual(response.status_code, 200, response.text)
        catalogue.nuclei_catalogue.assert_not_called()
        self.assertIsNone(start.call_args.kwargs["nuclei"])
        end = time.monotonic() + 10
        while time.monotonic() < end and not self.client.get("/api/audits/" + response.json()["auditId"]).json().get("complete"):
            time.sleep(0.05)


if __name__ == "__main__":
    unittest.main()
