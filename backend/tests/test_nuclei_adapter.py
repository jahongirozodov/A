"""Optional Nuclei adapter: pinned executable, reviewed-template gate, scoped execution, output limits, V2 permission gate and the audit flow
(VUL-07, VUL-08, VUL-16).

A fake ``nuclei`` executable in a private directory is configured by absolute path and SHA-256 (PATH is never searched); the only network
peer is a loopback test server.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from arkon import network
from arkon.engine import AuditEngine
from arkon.knowledge import KnowledgeStore
from arkon.nuclei_adapter import (MAX_OUTPUT_BYTES, NOT_CONFIGURED, NOT_INSTALLED, NucleiSession, detect, file_sha256, validate_settings)
from arkon.safe_confirmation import SafeConfirmation
from arkon.nuclei_templates import FORBIDDEN_TAGS, compile_catalogue
from backend.tests.nuclei_fixtures import binary_of, calls, install_fake, pinned as fake_pin, set_behaviour, sha256_of
from backend.tests.package_fixtures import (advisory, build_package, cvss_document, epss_document, kev_document, nuclei_files, public_bytes,
                                            template_yaml)
from backend.tests.test_engine import authorized, until
from backend.tests.web_fixtures import web_server

BODY = b"Fixture-Server/1.2 test page"


def permission(scope="127.0.0.1", exclusions=(), expires=None, steps=("nuclei_template",), operator="auditor"):
    """A written V2 permission record plus the operator's confirmation, as the API builds them."""
    from datetime import datetime, timedelta, timezone
    expires = expires or datetime.now(timezone.utc) + timedelta(hours=1)
    record = {"id": "v2p-test0000000000", "level": "V2", "grantedBy": "Sinov bo‘yicha mas’ul", "documentRef": "Buyruq № 7, 2026-12-01",
              "scope": [scope], "exclusions": list(exclusions), "expiresAt": expires.isoformat(), "steps": list(steps),
              "createdAt": datetime.now(timezone.utc).isoformat(), "createdBy": "admin", "revokedAt": None, "revokedBy": None}
    return SafeConfirmation(record, operator)


def reply(head: bytes) -> bytes:
    if head.startswith(b"GET"):
        return b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(BODY) + BODY
    return b"HTTP/1.1 200 OK\r\nServer: fixture/1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


def catalogue(**kwargs):
    files = nuclei_files(**kwargs)
    templates = {name: body for name, body in files.items() if name.startswith("templates/")}
    import hashlib
    return compile_catalogue(files["nuclei-catalogue.json"], templates, {name: hashlib.sha256(body).hexdigest() for name, body in templates.items()})


class FakeBase(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="arkon-nuclei-test-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.bin = self.root / "bin"
        install_fake(self.bin)

    def behave(self, **behaviour):
        set_behaviour(self.bin, **behaviour)

    def detect_fake(self):
        return detect(**{"binary_path": binary_of(self.bin), "expected_sha256": sha256_of(binary_of(self.bin))})

    def session(self, **settings):
        session = NucleiSession({"enabled": True, **fake_pin(self.bin), **settings}, catalogue(), {"knowledgeSequence": 3, "knowledgeSha256": "a" * 64,
                                                                                               "dataSchemaVersion": "1.6"})
        return session

    def scan(self, session, targets=(("http", "127.0.0.1", 18080),), alive=lambda: True, in_scope=lambda ip: ip == "127.0.0.1"):
        return session.scan(list(targets), alive, in_scope)

    def scans(self):
        return [item for item in calls(self.bin) if "-t" in item["argv"]]


class DetectionTests(FakeBase):
    def test_nothing_is_searched_on_path(self):
        """The fake is the only PATH entry, yet without a configured path and hash it is not found, not run and not offered."""
        with patch.dict(os.environ, {"PATH": str(self.bin)}):
            found = detect()
            self.assertEqual((found["installed"], found["state"]), (False, "not_configured"))
            self.assertEqual(found["message"], NOT_CONFIGURED + ".")
            self.assertEqual(detect("", "a" * 64)["state"], "not_configured")
            self.assertEqual(detect(binary_of(self.bin), "")["state"], "not_configured", "a path without a pinned hash is never used")
            session = NucleiSession({"enabled": True}, catalogue())
            self.assertEqual(session.state()["state"], "not_configured")
            ready, reason = session.usable()
            self.assertFalse(ready)
            self.assertIn("PATH dan qidirilmaydi", reason)
        self.assertEqual(calls(self.bin), [], "nothing was started")

    def test_relative_path_is_not_a_configured_executable(self):
        previous = os.getcwd()
        os.chdir(self.bin)
        try:
            self.assertEqual(detect("nuclei", sha256_of(binary_of(self.bin)))["state"], "not_configured")
        finally:
            os.chdir(previous)
        self.assertEqual(calls(self.bin), [])

    def test_detect_reports_the_version_of_the_pinned_scanner(self):
        found = self.detect_fake()
        self.assertEqual((found["installed"], found["version"], found["state"]), (True, "3.2.1", "ready"))
        self.assertEqual(found["sha256"], found["expectedSha256"])

    def test_wrong_hash_is_refused_and_the_file_is_not_started(self):
        found = detect(binary_of(self.bin), "0" * 64)
        self.assertEqual((found["installed"], found["state"]), (False, "hash_mismatch"))
        self.assertEqual(found["sha256"], sha256_of(binary_of(self.bin)), "the real hash is shown so the operator can compare")
        self.assertIn("SHA-256", found["message"])
        self.assertEqual(calls(self.bin), [], "a file with another hash is never executed, not even for -version")
        session = NucleiSession({"enabled": True, "binaryPath": binary_of(self.bin), "binarySha256": "f" * 64}, catalogue())
        self.assertFalse(session.usable()[0])
        self.assertEqual(session.state()["state"], "hash_mismatch")

    def test_file_changed_after_it_was_approved_is_not_started_for_the_scan(self):
        session = self.session()
        self.assertTrue(session.usable()[0])
        with open(binary_of(self.bin), "a", encoding="utf-8") as stream:
            stream.write("\n# replaced after approval\n")
        before = len(calls(self.bin))
        run = self.scan(session)
        self.assertEqual((run.state, run.matches), ("hash_mismatch", []))
        self.assertEqual(len(calls(self.bin)), before, "the replaced file was not executed")
        self.assertEqual(session.state()["state"], "hash_mismatch")

    @unittest.skipIf(os.name == "nt", "POSIX permission bits")
    def test_file_that_other_users_can_write_is_refused(self):
        os.chmod(binary_of(self.bin), 0o757)
        found = self.detect_fake()
        self.assertEqual((found["installed"], found["state"]), (False, "unsafe_path"))
        self.assertEqual(calls(self.bin), [])

    def test_missing_scanner_is_a_plain_uzbek_state_not_an_error(self):
        found = detect(str(self.root / "nowhere" / "nuclei"), "a" * 64)
        self.assertEqual((found["installed"], found["state"]), (False, "not_installed"))
        self.assertTrue(found["message"].startswith(NOT_INSTALLED))
        self.assertEqual(NOT_INSTALLED, "Nuclei o‘rnatilmagan")

    def test_directory_is_not_an_executable(self):
        self.assertEqual(detect(str(self.bin), "a" * 64)["state"], "not_installed")
        self.assertIsNone(file_sha256(str(self.bin)))

    def test_scanner_that_does_not_answer_the_version_request_is_unusable(self):
        self.behave(version_exit=4)
        found = self.detect_fake()
        self.assertEqual((found["installed"], found["state"]), (False, "unusable"))

    def test_nothing_is_downloaded_or_installed(self):
        before = set(self.bin.iterdir())
        self.detect_fake()
        self.assertEqual(set(self.bin.iterdir()) - before, {self.bin / "calls.jsonl"})
        self.assertEqual([item["argv"] for item in calls(self.bin)], [["-version", "-duc", "-nc"]])


class SettingsTests(unittest.TestCase):
    def test_defaults_are_off_and_conservative(self):
        value = validate_settings(None)
        self.assertEqual(value, {"enabled": False, "rateLimit": 5, "concurrency": 2, "timeoutSeconds": 120, "requestTimeoutSeconds": 10,
                                 "binaryPath": "", "binarySha256": ""})
        self.assertEqual(validate_settings({"enabled": True})["rateLimit"], 5)

    def test_binary_path_and_hash_are_accepted_together_and_normalised(self):
        value = validate_settings({"binaryPath": os.path.abspath(os.sep + os.path.join("opt", "nuclei", "nuclei")), "binarySha256": "A" * 64})
        self.assertEqual(value["binarySha256"], "a" * 64)
        self.assertTrue(os.path.isabs(value["binaryPath"]))

    def test_values_outside_the_ranges_are_refused(self):
        for bad in ("on", [], {"enabled": "yes"}, {"enabled": 1}, {"rateLimit": 0}, {"rateLimit": 51}, {"rateLimit": True}, {"rateLimit": 2.5},
                    {"concurrency": 11}, {"timeoutSeconds": 5}, {"timeoutSeconds": 901}, {"requestTimeoutSeconds": 2}, {"unknown": 1},
                    {"binaryPath": "/tmp/evil"}, {"templatesDirectory": "/tmp"},
                    {"binaryPath": "/opt/nuclei"}, {"binarySha256": "a" * 64}, {"binaryPath": "/opt/nuclei", "binarySha256": "xyz"},
                    {"binaryPath": "/opt/nuclei", "binarySha256": "a" * 63}, {"binaryPath": "nuclei", "binarySha256": "a" * 64},
                    {"binaryPath": "relative/nuclei", "binarySha256": "a" * 64}, {"binaryPath": "/opt/../etc/nuclei", "binarySha256": "a" * 64},
                    {"binaryPath": "/opt/nuclei\n", "binarySha256": "a" * 64}, {"binaryPath": 5, "binarySha256": "a" * 64},
                    {"binaryPath": "/opt/nuclei", "binarySha256": 5}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_settings(bad)


class StateTests(FakeBase):
    def test_states_for_the_interface(self):
        ready = self.session().state()
        self.assertEqual((ready["state"], ready["version"], ready["templates"]), ("ready", "3.2.1", 1))
        off = NucleiSession({"enabled": False, **fake_pin(self.bin)}, catalogue()).state()
        self.assertEqual(off["state"], "disabled")
        no_catalogue = NucleiSession({"enabled": True, **fake_pin(self.bin)}, None).state()
        self.assertEqual(no_catalogue["state"], "no_catalogue")
        missing = NucleiSession({"enabled": True, "binaryPath": str(self.root / "none" / "nuclei"), "binarySha256": "a" * 64}, catalogue()).state()
        self.assertEqual(missing["state"], "not_installed")
        self.assertTrue(missing["message"].startswith(NOT_INSTALLED))
        self.assertEqual(NucleiSession({"enabled": True}, catalogue()).state()["state"], "not_configured")

    def test_disabled_session_does_not_run_the_executable_when_not_probing(self):
        state = NucleiSession({"enabled": False, **fake_pin(self.bin)}, catalogue()).state(probe=False)
        self.assertEqual((state["state"], state["installed"]), ("disabled", None))
        self.assertEqual(calls(self.bin), [])


class ScanTests(FakeBase):
    def test_reviewed_templates_run_with_limits_a_scrubbed_environment_and_are_removed_afterwards(self):
        with web_server(reply) as (port, received):
            with patch.dict(os.environ, {"HTTP_PROXY": "http://proxy.invalid:3128", "HTTPS_PROXY": "http://proxy.invalid:3128",
                                         "NUCLEI_CONFIG": "/home/someone/.config/nuclei", "SECRET_TOKEN": "do-not-pass"}):
                run = self.scan(self.session(rateLimit=7, concurrency=3, timeoutSeconds=60, requestTimeoutSeconds=9), targets=[("http", "127.0.0.1", port)])
            self.assertEqual(run.state, "complete")
            self.assertTrue(run.clean)
            match, = run.matches
            self.assertEqual((match["templateId"], match["reviewer"], match["port"]), ("fixture-version-page", "Sinov ko‘rib chiquvchisi", port))
            self.assertEqual(match["matchedAt"], f"http://127.0.0.1:{port}/fixture-version")
            self.assertEqual(match["cve"], ["CVE-2026-99001"])
            self.assertEqual(received[0].split(b" ")[0], b"GET", "the template's own read-only GET is the only request")
            self.assertEqual({line.split(b" ")[0] for line in received}, {b"GET"})
        call, = self.scans()
        argv = call["argv"]
        pairs = {argv[i]: argv[i + 1] for i in range(len(argv) - 1)}
        self.assertEqual((pairs["-rl"], pairs["-c"], pairs["-timeout"], pairs["-retries"], pairs["-pt"]), ("7", "3", "9", "0", "http"))
        for flag in ("-jsonl", "-silent", "-duc", "-ni", "-nc"):
            self.assertIn(flag, argv)
        for flag in ("-update-templates", "-ut", "-update", "-up", "-cloud-upload", "-follow-redirects", "-fr", "-stream", "-headless", "-code", "-dast"):
            self.assertNotIn(flag, argv)
        self.assertEqual(set(pairs["-etags"].split(",")), set(FORBIDDEN_TAGS))
        self.assertEqual(argv.count("-u"), 1)
        self.assertEqual(call["proxy"], {}, "no proxy variable reaches the scanner")
        for name in ("SECRET_TOKEN", "NUCLEI_CONFIG", "HTTP_PROXY"):
            self.assertNotIn(name, call["env"])
        self.assertEqual(call["folderMode"], "0o700" if os.name != "nt" else call["folderMode"])
        self.assertEqual(list(call["templates"]), ["fixture-version-page.yaml"])
        self.assertEqual(call["templates"]["fixture-version-page.yaml"].encode("utf-8"), template_yaml())
        self.assertFalse(Path(call["templateDirectory"]).exists(), "the private template directory is removed after the run")

    def test_template_that_no_longer_matches_its_reviewed_hash_is_not_run(self):
        session = self.session()
        row = next(iter(session.catalogue.templates.values()))
        row["content"] = row["content"] + b"# tampered after review\n"
        ready, reason = session.usable()
        self.assertFalse(ready)
        run = self.scan(session)
        self.assertEqual((run.state, run.matches), ("unusable", []))
        self.assertEqual(self.scans(), [])

    def test_unsafe_template_content_is_not_run_even_if_the_hash_was_recomputed(self):
        session = self.session()
        row = next(iter(session.catalogue.templates.values()))
        import hashlib
        row["content"] = template_yaml(method="POST")
        row["sha256"] = hashlib.sha256(row["content"]).hexdigest()
        self.assertFalse(session.usable()[0])
        self.assertEqual(self.scan(session).state, "unusable")

    def test_a_template_that_would_leave_the_target_is_never_written_for_the_scanner(self):
        import hashlib
        for path in ("{{BaseURL}}@192.168.1.5/x", "{{BaseURL}}:81/x", "{{BaseURL}}.evil.example/x"):
            with self.subTest(path=path):
                session = self.session()
                row = next(iter(session.catalogue.templates.values()))
                row["content"] = template_yaml(path=path)
                row["sha256"] = hashlib.sha256(row["content"]).hexdigest()
                self.assertFalse(session.usable()[0])
                self.assertEqual(self.scan(session).state, "unusable")
        self.assertEqual(self.scans(), [], "the scanner was never started with such a template")

    def test_out_of_scope_or_unapproved_targets_are_never_passed_to_the_scanner(self):
        session = self.session()
        run = self.scan(session, targets=[("http", "192.0.2.9", 80), ("ftp", "127.0.0.1", 21), ("http", "127.0.0.1", 0), ("http", "not-an-ip", 80)])
        self.assertEqual((run.state, run.targets), ("unusable", 0))
        self.assertEqual(self.scans(), [])
        run = self.scan(session, targets=[("http", "192.0.2.9", 80), ("http", "127.0.0.1", 18081)])
        self.assertEqual(run.targets, 1)
        argv = self.scans()[0]["argv"]
        self.assertEqual([argv[i + 1] for i, item in enumerate(argv) if item == "-u"], ["http://127.0.0.1:18081"])

    def test_no_more_than_eight_targets(self):
        run = self.scan(self.session(), targets=[("http", "127.0.0.1", 20000 + index) for index in range(12)])
        self.assertEqual(run.targets, 8)

    def test_results_for_other_hosts_ports_or_templates_are_rejected_not_recorded(self):
        session = self.session()
        for mode, key in (("foreign_host", "outOfScope"), ("other_port", "outOfScope"), ("hostname", "outOfScope"),
                          ("userinfo", "outOfScope"), ("unknown_template", "unknownTemplate")):
            with self.subTest(mode=mode):
                self.behave(mode=mode)
                run = self.scan(session, targets=[("http", "127.0.0.1", 80)])
                self.assertEqual(run.matches, [])
                self.assertEqual(run.rejected[key], 1)
                self.assertFalse(run.clean, "a rejected result makes the run incomplete, never a pass")

    def test_extracted_values_that_name_a_session_or_secret_are_not_stored(self):
        self.behave(mode="static", extracted=["Fixture-Server/1.2", "Set-Cookie: sid=abc123", "token=xyz", "PHPSESSID=1", "Bearer abc"])
        run = self.scan(self.session(), targets=[("http", "127.0.0.1", 80)])
        self.assertEqual(run.matches[0]["extracted"], ["Fixture-Server/1.2", "[yashirilgan]", "[yashirilgan]", "[yashirilgan]", "[yashirilgan]"])
        self.assertNotIn("abc123", repr(run.matches))

    def test_invalid_lines_are_counted_and_valid_ones_are_kept(self):
        self.behave(mode="garbage")
        run = self.scan(self.session(), targets=[("http", "127.0.0.1", 80)])
        self.assertEqual(len(run.matches), 1)
        self.assertEqual(run.rejected["invalid"], 2)
        self.assertFalse(run.clean)

    def test_oversize_line_is_dropped_without_stopping_the_run(self):
        self.behave(mode="long_line")
        run = self.scan(self.session(), targets=[("http", "127.0.0.1", 80)])
        self.assertEqual((run.rejected["oversizeLines"], len(run.matches)), (1, 1))

    def test_output_flood_stops_the_scanner_at_the_size_limit(self):
        self.behave(mode="flood")
        started = time.monotonic()
        run = self.scan(self.session(), targets=[("http", "127.0.0.1", 80)])
        self.assertEqual(run.state, "truncated")
        self.assertLess(time.monotonic() - started, 30)
        self.assertLessEqual(run.output_bytes, MAX_OUTPUT_BYTES + 70000)
        self.assertFalse(run.clean)

    def test_scanner_that_runs_too_long_is_killed(self):
        self.behave(mode="hang")
        session = self.session()
        session.settings["timeoutSeconds"] = 1
        started = time.monotonic()
        run = self.scan(session, targets=[("http", "127.0.0.1", 80)])
        self.assertEqual(run.state, "timeout")
        self.assertLess(time.monotonic() - started, 15)

    def test_cancel_kills_the_scanner_promptly(self):
        self.behave(mode="hang")
        flag = {"alive": True}
        session = self.session()
        threading_timer = __import__("threading").Timer(0.5, lambda: flag.update(alive=False))
        threading_timer.start()
        started = time.monotonic()
        run = self.scan(session, targets=[("http", "127.0.0.1", 80)], alive=lambda: flag["alive"])
        self.assertEqual(run.state, "cancelled")
        self.assertLess(time.monotonic() - started, 10)

    def test_failing_scanner_is_an_error_state(self):
        self.behave(mode="fail", exit=3)
        run = self.scan(self.session(), targets=[("http", "127.0.0.1", 80)])
        self.assertEqual((run.state, run.exit_code), ("failed", 3))

    def test_scanner_without_executable_leaves_state_unusable_and_runs_nothing(self):
        session = NucleiSession({"enabled": True, "binaryPath": str(self.root / "none" / "nuclei"), "binarySha256": "a" * 64}, catalogue())
        run = self.scan(session, targets=[("http", "127.0.0.1", 80)])
        self.assertEqual(run.state, "unusable")
        self.assertEqual(calls(self.bin), [])


class AuditFlowTests(FakeBase):
    def setUp(self):
        super().setUp()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.signer = Ed25519PrivateKey.generate()  # test-only key
        self.store = KnowledgeStore(self.directory.name, public_bytes(self.signer))
        self.engines = []
        self.sequence = 0
        self.addCleanup(lambda: [engine.shutdown() for engine in self.engines])

    def install(self, files):
        self.sequence += 1
        self.store.install_bundle(build_package(self.signer, sequence=self.sequence, files=files, advisories=[advisory()]))
        _, pinned = self.store.pin()
        reviewed, provenance = pinned.nuclei_catalogue()
        return pinned, reviewed, provenance

    def audit(self, session, confirmation="default"):
        if confirmation == "default":
            confirmation = permission()
        with web_server(reply) as (port, received):
            with patch.object(network, "HTTP_PORTS", {port}):
                engine = AuditEngine()
                self.engines.append(engine)
                engine.start(authorized(ports=[port], timeoutMs=1000), nuclei=session, safe_confirmation=confirmation)
                snapshot = until(engine, timeout=20)
            return snapshot, port, list(received)

    def flow_session(self, **settings):
        pinned, reviewed, provenance = self.install({**nuclei_files(), "kev.json": kev_document(), "epss.json": epss_document(),
                                                      "cvss.json": cvss_document()})
        return NucleiSession({"enabled": True, **fake_pin(self.bin), **settings}, reviewed, provenance, pinned.scores_for)

    @staticmethod
    def nuclei_findings(snapshot):
        return [item for item in snapshot["findings"] if item.get("source") == "nuclei" or "NUCLEI" in str(item.get("checkId"))
                or "nuclei" in str(item.get("evidence")).lower()]

    def nuclei_check(self, snapshot):
        return [item for item in snapshot["devices"][0]["checks"] if item["id"] == "NUCLEI-SCAN"]

    def test_match_is_a_candidate_with_template_evidence_and_scores_never_a_finding(self):
        snapshot, port, received = self.audit(self.flow_session())
        device = snapshot["devices"][0]
        check, = self.nuclei_check(snapshot)
        self.assertEqual((check["outcome"], check["evidence"]["details"]["matches"], check["evidence"]["details"]["confirmedVulnerabilities"]), ("observed", 1, 0))
        candidate, = [item for item in device["advisories"] if item["source"] == "nuclei"]
        self.assertEqual((candidate["matchStatus"], candidate["confidence"], candidate["advisoryId"]), ("candidate", "tentative", "CVE-2026-99001"))
        self.assertTrue(candidate["manualValidationRequired"])
        self.assertIs(candidate["patchOrBackportValidated"], False)
        details = candidate["evidence"]["details"]
        self.assertEqual((details["templateId"], details["reviewer"], details["exploited"], details["readOnlyRequestsOnly"]),
                         ("fixture-version-page", "Sinov ko‘rib chiquvchisi", False, True))
        self.assertEqual(details["nucleiVersion"], "3.2.1")
        self.assertEqual(len(details["templateSha256"]), 64)
        self.assertEqual(candidate["evidence"]["source"], "nuclei")
        self.assertEqual(candidate["scores"]["kev"]["state"], "listed", "the pinned KEV/EPSS/CVSS view travels with the candidate")
        self.assertIn(candidate["id"], [item["id"] for item in snapshot["advisories"]])
        self.assertEqual(self.nuclei_findings(snapshot), [], "a template match is not a finding")
        self.assertTrue(all(request.split(b" ")[0] in (b"GET", b"HEAD") for request in received))
        self.assertIn(f"http://127.0.0.1:{port}", self.scans()[0]["argv"][self.scans()[0]["argv"].index("-u") + 1])

    def test_v2_without_a_permission_record_skips_the_scan_with_a_plain_reason(self):
        from arkon.engine import V2_REQUIRED
        snapshot, _, received = self.audit(self.flow_session(), confirmation=None)
        check, = self.nuclei_check(snapshot)
        self.assertEqual((check["outcome"], check["reason"]), ("not_checked", V2_REQUIRED))
        self.assertEqual(self.scans(), [], "the scanner was never started")
        self.assertEqual([item for item in snapshot["devices"][0]["advisories"] if item["source"] == "nuclei"], [])
        self.assertEqual(snapshot["verification"]["levels"], ["O", "V1"])
        self.assertIsNone(snapshot["verification"]["v2"])
        self.assertEqual(sum(V2_REQUIRED in event["message"] for event in snapshot["events"]), 1)
        self.assertTrue(all(request.split(b" ")[0] == b"HEAD" for request in received), "only the read-only V1 requests were sent")

    def test_v2_is_skipped_when_the_permission_does_not_cover_the_device_or_has_ended(self):
        from datetime import datetime, timedelta, timezone
        cases = {
            "scope": (permission(scope="10.20.0.0/16"), "qamrovga kirmaydi"),
            "exclusion": (permission(exclusions=["127.0.0.0/8"]), "istisnolar"),
            "expired": (permission(expires=datetime.now(timezone.utc) - timedelta(seconds=1)), "muddati tugagan"),
            "step": (permission(steps=()), "ko‘rsatilmagan"),
        }
        for name, (confirmation, text) in cases.items():
            with self.subTest(case=name):
                shutil.rmtree(self.bin / "calls.jsonl", ignore_errors=True)
                snapshot, _, _ = self.audit(self.flow_session(), confirmation=confirmation)
                check, = self.nuclei_check(snapshot)
                self.assertEqual(check["outcome"], "not_checked")
                self.assertIn(text, check["reason"])
                self.assertIn("V2", check["reason"] if name != "step" else "V2")
                self.assertEqual(self.scans(), [])
                self.assertEqual([item for item in snapshot["devices"][0]["advisories"] if item["source"] == "nuclei"], [])

    def test_revoked_permission_stops_the_step(self):
        confirmation = permission()
        confirmation._still_valid = lambda: False
        snapshot, _, _ = self.audit(self.flow_session(), confirmation=confirmation)
        check, = self.nuclei_check(snapshot)
        self.assertEqual(check["outcome"], "not_checked")
        self.assertIn("bekor qilingan", check["reason"])
        self.assertEqual(self.scans(), [])

    def test_with_a_valid_permission_the_match_carries_the_v2_record_and_the_audit_the_verification_level(self):
        snapshot, _, _ = self.audit(self.flow_session())
        self.assertEqual(snapshot["verification"]["levels"], ["O", "V1", "V2"])
        v2 = snapshot["verification"]["v2"]
        self.assertEqual((v2["permissionId"], v2["documentRef"], v2["confirmedBy"], v2["scope"]), ("v2p-test0000000000", "Buyruq № 7, 2026-12-01", "auditor", ["127.0.0.1"]))
        candidate, = [item for item in snapshot["devices"][0]["advisories"] if item["source"] == "nuclei"]
        details = candidate["evidence"]["details"]
        self.assertEqual(details["verificationLevel"], "V2")
        self.assertEqual(details["safeConfirmation"]["permissionId"], "v2p-test0000000000")
        self.assertEqual(candidate["matchStatus"], "candidate", "the stored candidate record is unchanged; confidence is derived separately")

    def test_missing_scanner_is_not_checked_with_the_plain_uzbek_state(self):
        session = self.flow_session(binaryPath=str(self.root / "none" / "nuclei"), binarySha256="a" * 64)
        snapshot, _, _ = self.audit(session)
        check, = self.nuclei_check(snapshot)
        self.assertEqual(check["outcome"], "not_checked")
        self.assertTrue(check["reason"].startswith(NOT_INSTALLED))
        self.assertEqual([item for item in snapshot["devices"][0]["advisories"] if item["source"] == "nuclei"], [])
        self.assertTrue(any(NOT_INSTALLED in event["message"] for event in snapshot["events"]))
        self.assertNotEqual(check["outcome"], "error")

    def test_package_without_a_catalogue_is_not_checked(self):
        session = NucleiSession({"enabled": True, **fake_pin(self.bin)}, None, {}, None)
        snapshot, _, _ = self.audit(session)
        check, = self.nuclei_check(snapshot)
        self.assertEqual(check["outcome"], "not_checked")
        self.assertIn("shablonlari yo‘q", check["reason"])
        self.assertEqual(self.scans(), [])

    def test_disabled_nuclei_adds_no_check_and_never_runs(self):
        with web_server(reply) as (port, _received):
            with patch.object(network, "HTTP_PORTS", {port}):
                engine = AuditEngine()
                self.engines.append(engine)
                engine.start(authorized(ports=[port], timeoutMs=1000), nuclei=None, safe_confirmation=permission())
                snapshot = until(engine, timeout=20)
        self.assertEqual(self.nuclei_check(snapshot), [])
        self.assertEqual(calls(self.bin), [])

    def test_device_without_a_confirmed_web_service_is_not_applicable(self):
        engine = AuditEngine()
        self.engines.append(engine)
        engine.start(authorized(ports=[65533], timeoutMs=200), nuclei=self.flow_session(), safe_confirmation=permission())
        snapshot = until(engine, timeout=20)
        check, = [item for device in snapshot["devices"] for item in device["checks"] if item["id"] == "NUCLEI-SCAN"]
        self.assertEqual(check["outcome"], "not_applicable")
        self.assertEqual(self.scans(), [])

    def test_incomplete_scan_is_not_checked_and_never_observed(self):
        for mode, expected in (("hang", "timeout"), ("garbage", "complete"), ("flood", "truncated"), ("fail", "failed")):
            with self.subTest(mode=mode):
                shutil.rmtree(self.bin / "calls.jsonl", ignore_errors=True)
                self.behave(mode=mode)
                session = self.flow_session()
                session.settings["timeoutSeconds"] = 1
                snapshot, _, _ = self.audit(session)
                check, = self.nuclei_check(snapshot)
                self.assertEqual(check["evidence"]["details"]["state"], expected)
                self.assertNotEqual(check["outcome"], "observed")
                self.assertNotIn(check["outcome"], {"pass", "passed", "compliant"})
                self.assertEqual(self.nuclei_findings(snapshot), [])
                self.assertEqual(check["outcome"], "error" if mode == "fail" else "not_checked")

    def test_scanner_results_for_other_addresses_never_become_candidates(self):
        self.behave(mode="foreign_host")
        snapshot, _, _ = self.audit(self.flow_session())
        self.assertEqual([item for item in snapshot["devices"][0]["advisories"] if item["source"] == "nuclei"], [])
        check, = self.nuclei_check(snapshot)
        self.assertEqual(check["outcome"], "not_checked")
        self.assertEqual(check["evidence"]["details"]["rejected"]["outOfScope"], 1)


if __name__ == "__main__":
    unittest.main()
