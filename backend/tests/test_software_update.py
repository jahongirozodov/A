"""SEC-13 / SEC-14: signed software update packages, atomic apply and the return to the previous trusted version.

Only keys generated inside these tests are used; no private key ships with the product. Everything happens in temporary folders."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from arkon import software_update
from arkon.knowledge import build_archive
from arkon.software_update import SoftwareUpdater, UpdateError, build_package

OLD_FILES = {
    "backend/arkon/__init__.py": b'__version__ = "2.0.1"\n',
    "backend/arkon/api.py": b"VALUE = 'old'\n",
    "backend/arkon/legacy.py": b"LEGACY = True\n",
    "index.html": b"<html>old</html>",
    "run_arkon.py": b"print('old launcher')\n",
}


def raw_public(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class UpdateCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "app"
        self.data = Path(self.temp.name) / "data"
        for path, content in OLD_FILES.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_bytes(content)
        (self.root / "trust").mkdir()
        (self.root / "trust" / "knowledge-public.pem").write_bytes(b"PINNED-KEY-STAYS")
        self.private = Ed25519PrivateKey.generate()
        self.updater = self.make_updater()

    def tearDown(self):
        self.temp.cleanup()

    def make_updater(self, key="default", **kwargs):
        return SoftwareUpdater(self.root, self.data, raw_public(self.private) if key == "default" else key,
                               current_version=kwargs.pop("current_version", "2.0.1"), platform=kwargs.pop("platform", "linux"))

    def files(self, version="2.0.2", **extra):
        return {"backend/arkon/__init__.py": f'__version__ = "{version}"\n'.encode(), "backend/arkon/api.py": b"VALUE = 'new'\n",
                "backend/arkon/added.py": b"ADDED = 1\n", **extra}

    def package(self, version="2.0.2", sequence=1, files=None, private=None, **fields):
        fields = {"version": version, "minimumVersion": "2.0.0", "sequence": sequence, **fields}
        return build_package(fields, files if files is not None else self.files(version), private or self.private)

    def snapshot(self):
        return {str(path.relative_to(self.root)): path.read_bytes() for path in sorted(self.root.rglob("*")) if path.is_file()}

    def assert_untouched(self, before):
        self.assertEqual(self.snapshot(), before, "an application file changed")

    def rewrite(self, blob, change):
        """Rebuild a package with a change applied to its members (name -> bytes), keeping the original (now invalid) signature."""
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            members = {name: archive.read(name) for name in archive.namelist()}
        change(members)
        return build_archive(list(members.items()))


class VerificationTests(UpdateCase):
    def test_a_good_package_is_staged_and_installs_nothing(self):
        before = self.snapshot()
        status = self.updater.stage(self.package())
        self.assertEqual(status["pending"]["version"], "2.0.2")
        self.assertTrue(status["restartRequired"])
        self.assertTrue(status["trustConfigured"])
        self.assert_untouched(before)

    def refused(self, blob, text=None, updater=None):
        before = self.snapshot()
        updater = updater or self.updater
        with self.assertRaises(UpdateError) as caught:
            updater.stage(blob)
        if text:
            self.assertIn(text, str(caught.exception))
        self.assertIsNone(updater.status()["pending"], "a refused package must not become pending")
        self.assert_untouched(before)

    def test_without_a_pinned_key_nothing_is_accepted(self):
        self.refused(self.package(), "public key", self.make_updater(key=None))
        self.assertFalse(self.make_updater(key=None).status()["trustConfigured"])

    def test_a_package_signed_by_another_key_is_refused(self):
        self.refused(self.package(private=Ed25519PrivateKey.generate()), "Imzo")

    def test_a_manifest_changed_after_signing_is_refused(self):
        blob = self.package()
        def change(members):
            manifest = json.loads(members["manifest.json"])
            manifest["version"] = "9.9.9"
            members["manifest.json"] = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        self.refused(self.rewrite(blob, change), "Imzo")

    def test_a_changed_payload_is_refused_even_with_a_valid_signature_on_the_manifest(self):
        def change(members):
            members["payload/backend/arkon/api.py"] = b"VALUE = 'evil'\n"
        self.refused(self.rewrite(self.package(), change), "xeshi")

    def test_extra_or_missing_payload_files_are_refused(self):
        self.refused(self.rewrite(self.package(), lambda m: m.update({"payload/backend/arkon/extra.py": b"X = 1\n"})), "mos emas")
        self.refused(self.rewrite(self.package(), lambda m: m.pop("payload/backend/arkon/api.py")), "mos emas")
        self.refused(self.rewrite(self.package(), lambda m: m.update({"readme.txt": b"hello"})), "kutilmagan")

    def test_paths_outside_the_application_code_are_refused(self):
        for bad in ("trust/software-public.pem", "trust/knowledge-public.pem", "runtime/python.exe", "../escape.py", "/etc/passwd.py",
                    "backend\\arkon\\x.py", "backend/arkon/sub/x.py", "backend/arkon/x.txt", "data/arkon.sqlite3", "backend/arkon/CON.py",
                    "backend/arkon/x.py.", "START_ARKON.cmd"):
            with self.subTest(bad):
                with self.assertRaises(UpdateError):
                    build_package({"version": "2.0.2", "minimumVersion": "2.0.0", "sequence": 1}, {bad: b"x = 1\n"}, self.private)
                self.assertFalse((self.root.parent / "escape.py").exists())
        self.assertEqual((self.root / "trust" / "knowledge-public.pem").read_bytes(), b"PINNED-KEY-STAYS")

    def test_a_signed_manifest_that_names_a_forbidden_path_is_refused(self):
        # build the manifest by hand, because build_package itself refuses these paths
        manifest = {"format": software_update.FORMAT, "product": software_update.PRODUCT, "platform": "any", "version": "2.0.2", "minimumVersion": "2.0.0",
                    "sequence": 1, "delete": [], "files": [{"path": "trust/software-public.pem", "sha256": hashlib.sha256(b"k").hexdigest(), "size": 1},
                                                          {"path": "backend/arkon/__init__.py", "sha256": hashlib.sha256(b'__version__ = "2.0.2"\n').hexdigest(), "size": 22}]}
        manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        blob = build_archive([("manifest.json", manifest_bytes), ("manifest.sig", base64.b64encode(self.private.sign(manifest_bytes))),
                              ("payload/trust/software-public.pem", b"k"), ("payload/backend/arkon/__init__.py", b'__version__ = "2.0.2"\n')])
        self.refused(blob, "ruxsat etilmagan")

    def test_version_sequence_and_platform_rules(self):
        self.refused(self.package(version="2.0.1", files=self.files("2.0.1")), "yangi emas")
        self.refused(self.package(version="2.0.0", files=self.files("2.0.0")), "yangi emas")
        self.refused(self.package(minimumVersion="2.0.5"), "mo‘ljallanmagan")
        self.refused(self.package(maximumVersion="2.0.0"), "mo‘ljallanmagan")
        self.refused(self.package(platform="windows"), "operatsion tizim")
        self.refused(self.package(platform="plan9"), "operatsion tizim")
        self.refused(self.package(sequence=0), "tartib raqami")
        self.refused(self.package(version="2.0.x"), "x.y.z")
        self.refused(self.package(product="Other"), "mahsuloti")
        self.refused(self.package(files=self.files("2.0.3")), "versiya fayli")

    def test_package_that_does_not_declare_the_version_it_installs_is_refused(self):
        files = self.files("2.0.2")
        del files["backend/arkon/__init__.py"]
        self.refused(self.package(files=files), "versiya fayli")

    def test_python_with_a_syntax_error_is_refused_before_anything_is_installed(self):
        self.refused(self.package(files=self.files(**{"backend/arkon/broken.py": b"def (:\n"})), "sintaksis")

    def test_garbage_truncated_and_oversized_packages_are_refused(self):
        blob = self.package()
        for label, bad in (("empty", b""), ("text", b"not a zip"), ("cut", blob[:len(blob) // 2]), ("none", None)):
            with self.subTest(label):
                self.refused(bad)
        with patch.object(software_update, "MAX_PACKAGE", 100):
            self.refused(blob, "64 MiB")

    def test_a_package_with_a_symlink_member_is_refused(self):
        blob = self.package()
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            members = {name: archive.read(name) for name in archive.namelist()}
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            for name, content in members.items():
                info = zipfile.ZipInfo(name)
                info.external_attr = (0o120777 if name == "payload/backend/arkon/api.py" else 0o100644) << 16
                archive.writestr(info, content)
        self.refused(stream.getvalue(), "symlink")

    def test_duplicate_manifest_keys_and_case_folded_duplicates_are_refused(self):
        blob = self.package()
        def duplicate(members):
            members["manifest.json"] = members["manifest.json"].replace(b'"sequence":1', b'"sequence":1,"sequence":2')
        self.refused(self.rewrite(blob, duplicate), "Imzo")  # changing the bytes breaks the signature first
        manifest = {"format": software_update.FORMAT, "product": software_update.PRODUCT, "platform": "any", "version": "2.0.2", "minimumVersion": "2.0.0",
                    "sequence": 1, "delete": [], "files": [
                        {"path": "backend/arkon/a.py", "sha256": hashlib.sha256(b"A=1\n").hexdigest(), "size": 4},
                        {"path": "backend/arkon/A.py", "sha256": hashlib.sha256(b"A=1\n").hexdigest(), "size": 4}]}
        manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        folded = build_archive([("manifest.json", manifest_bytes), ("manifest.sig", base64.b64encode(self.private.sign(manifest_bytes))),
                                ("payload/backend/arkon/a.py", b"A=1\n"), ("payload/backend/arkon/A.py", b"A=1\n")])
        self.refused(folded, "takroriy")


class ApplyAndRollbackTests(UpdateCase):
    def staged(self, **kwargs):
        self.updater.stage(self.package(**kwargs))

    def test_apply_replaces_adds_and_deletes_files_and_keeps_the_previous_ones(self):
        self.staged(delete=["backend/arkon/legacy.py"])
        status = self.updater.apply()
        self.assertEqual(status["applied"]["version"], "2.0.2")
        self.assertEqual(status["applied"]["phase"], "unconfirmed")
        self.assertEqual((self.root / "backend/arkon/api.py").read_bytes(), b"VALUE = 'new'\n")
        self.assertTrue((self.root / "backend/arkon/added.py").exists())
        self.assertFalse((self.root / "backend/arkon/legacy.py").exists())
        self.assertEqual((self.root / "trust/knowledge-public.pem").read_bytes(), b"PINNED-KEY-STAYS")
        self.assertTrue(status["canRollback"])
        self.assertIsNone(status["pending"])
        self.assertEqual([item["event"] for item in status["history"]], ["staged", "applied"])

    def test_rollback_returns_every_file_byte_for_byte_and_the_same_package_cannot_return(self):
        before = self.snapshot()
        blob = self.package(delete=["backend/arkon/legacy.py"])
        self.updater.stage(blob)
        self.updater.apply()
        self.assertNotEqual(self.snapshot(), before)
        status = self.updater.rollback("test")
        self.assertEqual(status["applied"]["phase"], "rolled_back")
        self.assertEqual(self.snapshot(), before)
        with self.assertRaises(UpdateError):
            self.updater.rollback()
        with self.assertRaises(UpdateError) as caught:
            self.updater.stage(blob)
        self.assertIn("tartib raqami", str(caught.exception))

    def test_a_failure_while_replacing_files_restores_everything_and_keeps_the_old_version(self):
        self.staged()
        before = self.snapshot()
        real = SoftwareUpdater._write
        calls = []
        def failing(this, path, content):
            if str(path).startswith(str(self.root)):
                calls.append(path)
                if len(calls) == 2:
                    raise OSError("disk full (simulated)")
            return real(this, path, content)
        with patch.object(SoftwareUpdater, "_write", failing):
            with self.assertRaises(UpdateError) as caught:
                self.updater.apply()
        self.assertIn("oldingi versiya", str(caught.exception))
        self.assert_untouched(before)
        status = self.updater.status()
        self.assertIsNone(status["pending"])
        self.assertIsNone(status["applied"])
        self.assertIn("disk full", status["lastFailure"]["reason"])
        self.assertEqual(status["sequenceFloor"], 0, "a failed package may be staged again after the cause is fixed")
        self.assertFalse((self.root / "apply.journal").exists())
        self.assertFalse(self.updater._journal_path.exists())
        self.updater.stage(self.package())

    def test_a_post_install_check_that_fails_restores_the_previous_version(self):
        self.staged()
        before = self.snapshot()
        def broken(_root):
            raise UpdateError("smoke check failed")
        with self.assertRaises(UpdateError):
            self.updater.apply(verify_tree=broken)
        self.assert_untouched(before)
        self.assertIsNone(self.updater.status()["applied"])

    def test_a_package_changed_on_disk_between_staging_and_apply_is_not_applied(self):
        self.staged()
        before = self.snapshot()
        staged = self.updater._staged / "package.arksw"
        staged.write_bytes(self.rewrite(staged.read_bytes(), lambda m: m.update({"payload/backend/arkon/api.py": b"VALUE = 'evil'\n"})))
        with self.assertRaises(UpdateError):
            self.updater.apply()
        self.assert_untouched(before)
        self.assertIsNone(self.updater.status()["pending"])

    def test_a_crash_in_the_middle_of_apply_is_repaired_by_the_next_start(self):
        self.staged()
        before = self.snapshot()
        real = SoftwareUpdater._write
        calls = []
        def crash(this, path, content):
            if str(path).startswith(str(self.root)):
                calls.append(path)
                if len(calls) == 2:
                    raise KeyboardInterrupt()  # the process is interrupted mid-install
            return real(this, path, content)
        # the in-process restore is disabled to model a process that died: the half-installed tree and the journal stay on disk
        with patch.object(SoftwareUpdater, "_write", crash), patch.object(SoftwareUpdater, "_restore_previous", lambda this: None):
            with self.assertRaises(UpdateError):
                self.updater.apply()
        self.assertNotEqual(self.snapshot(), before, "the crash left a half-installed tree")
        self.assertTrue(self.updater._journal_path.exists())
        fresh = self.make_updater()
        self.assertEqual(fresh.launcher_step(), {"action": "recovered"})
        self.assert_untouched(before)
        self.assertFalse(fresh._journal_path.exists())
        self.assertIsNone(fresh.status()["pending"])

    def test_launcher_applies_at_start_and_a_start_that_never_confirms_is_rolled_back(self):
        before = self.snapshot()
        self.staged()
        self.assertEqual(self.make_updater().launcher_step(), {"action": "applied"})
        self.assertEqual((self.root / "backend/arkon/api.py").read_bytes(), b"VALUE = 'new'\n")
        # first start of the new version: counted, not yet trusted
        self.assertEqual(self.make_updater(current_version="2.0.2").launcher_step(), {"action": "none"})
        # it crashed before confirm_boot: the next start puts the old version back
        self.assertEqual(self.make_updater(current_version="2.0.2").launcher_step(), {"action": "rolled_back"})
        self.assert_untouched(before)
        status = self.make_updater().status()
        self.assertEqual(status["applied"]["phase"], "rolled_back")

    def test_a_confirmed_start_keeps_the_new_version(self):
        self.staged()
        self.make_updater().launcher_step()
        running = self.make_updater(current_version="2.0.2")
        self.assertEqual(running.launcher_step(), {"action": "none"})
        self.assertTrue(running.confirm_boot())
        self.assertFalse(running.confirm_boot(), "confirming twice changes nothing")
        self.assertEqual(self.make_updater(current_version="2.0.2").launcher_step(), {"action": "none"})
        self.assertEqual((self.root / "backend/arkon/api.py").read_bytes(), b"VALUE = 'new'\n")
        self.assertEqual(running.status()["applied"]["phase"], "confirmed")
        self.assertTrue(running.status()["canRollback"], "a confirmed update can still be reverted by the administrator")

    def test_launcher_reports_a_failed_apply_without_raising_and_keeps_running_the_old_version(self):
        self.staged()
        before = self.snapshot()
        def broken(_root):
            raise UpdateError("smoke check failed")
        outcome = self.make_updater().launcher_step(verify_tree=broken)
        self.assertEqual(outcome["action"], "failed")
        self.assertIn("smoke", outcome["reason"])
        self.assert_untouched(before)

    def test_old_sequence_cannot_be_applied_after_a_newer_one(self):
        self.updater.stage(self.package(sequence=5))
        self.updater.apply()
        updater = self.make_updater(current_version="2.0.2")
        with self.assertRaises(UpdateError):
            updater.stage(self.package(version="2.0.3", sequence=5, files=self.files("2.0.3")))
        with self.assertRaises(UpdateError):
            updater.stage(self.package(version="2.0.3", sequence=4, files=self.files("2.0.3")))
        updater.stage(self.package(version="2.0.3", sequence=6, files=self.files("2.0.3")))

    def test_discard_and_nothing_pending(self):
        with self.assertRaises(UpdateError):
            self.updater.apply()
        with self.assertRaises(UpdateError):
            self.updater.discard_staged()
        self.staged()
        self.assertIsNone(self.updater.discard_staged()["pending"])
        self.assertFalse((self.updater._staged / "package.arksw").exists())

    def test_a_symlink_in_the_application_folder_is_not_followed(self):
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        (self.root / "backend/arkon/added.py").symlink_to(outside / "target.py")
        self.staged()
        before = self.snapshot()
        with self.assertRaises(UpdateError):
            self.updater.apply()
        self.assertFalse((outside / "target.py").exists())
        self.assertEqual(self.snapshot(), before)


class LauncherAndApiTests(UpdateCase):
    def setUp(self):
        super().setUp()
        # launcher_start() drops every ``arkon.*`` module after an update (the real launcher imports the application afterwards). Inside the test run
        # that would leave a second copy of the package behind, and tests that patch a module of the first copy would silently stop patching.
        saved = {name: module for name, module in sys.modules.items() if name == "arkon" or name.startswith("arkon.")}

        def restore():
            for name in [name for name in sys.modules if name == "arkon" or name.startswith("arkon.")]:
                del sys.modules[name]
            sys.modules.update(saved)
        self.addCleanup(restore)

    def test_default_data_dir_is_the_one_the_application_uses(self):
        from arkon.api import default_data_dir
        self.assertEqual(software_update.default_data_dir(), default_data_dir())

    def test_launcher_start_applies_with_a_real_import_check_of_the_new_code(self):
        (self.root / "backend/arkon/api.py").write_bytes(b"VALUE = 'old'\n")
        (self.root / "trust/software-public.pem").write_bytes(raw_public(self.private))
        blob = self.package(files={"backend/arkon/__init__.py": b'__version__ = "2.0.2"\n', "backend/arkon/api.py": b"VALUE = 'new'\n"})
        SoftwareUpdater(self.root, self.data, raw_public(self.private), current_version="2.0.1", platform="linux").stage(blob)
        outcome = software_update.launcher_start(self.root, self.data)
        self.assertEqual(outcome, {"action": "applied"})
        self.assertEqual((self.root / "backend/arkon/api.py").read_bytes(), b"VALUE = 'new'\n")

    def test_launcher_start_restores_the_old_version_when_the_new_code_cannot_be_imported(self):
        (self.root / "trust/software-public.pem").write_bytes(raw_public(self.private))
        before = self.snapshot()
        blob = self.package(files={"backend/arkon/__init__.py": b'__version__ = "2.0.2"\n', "backend/arkon/api.py": b"import module_that_does_not_exist_xyz\n"})
        SoftwareUpdater(self.root, self.data, raw_public(self.private), current_version="2.0.1", platform="linux").stage(blob)
        outcome = software_update.launcher_start(self.root, self.data)
        self.assertEqual(outcome["action"], "failed")
        self.assertIn("import", outcome["reason"])
        self.assertEqual({k: v for k, v in self.snapshot().items()}, before)

    def test_launcher_start_without_a_pinned_key_or_in_a_frozen_bundle_does_nothing(self):
        self.assertEqual(software_update.launcher_start(self.root, self.data)["action"], "none")
        with patch.object(sys, "frozen", True, create=True):
            self.assertEqual(software_update.launcher_start(self.root, self.data), {"action": "none", "reason": "frozen"})

    def test_a_compiled_bundle_refuses_to_stage_a_package_it_could_never_apply(self):
        updater = SoftwareUpdater(self.root, self.data, raw_public(self.private), current_version="2.0.1", platform="linux")
        blob = self.package(files={"backend/arkon/__init__.py": b'__version__ = "2.0.2"\n'})
        with patch.object(sys, "frozen", True, create=True):
            with self.assertRaises(UpdateError) as raised:
                updater.stage(blob)
            self.assertIn("installer", str(raised.exception))
            status = updater.status()
        self.assertIs(status["frozen"], True)
        self.assertIsNone(status["pending"])
        self.assertIs(updater.status()["frozen"], False)
        updater.stage(blob)  # the same package is accepted where the files can be replaced
        self.assertEqual(updater.status()["pending"]["version"], "2.0.2")


class ApiTests(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        from arkon.api import create_app
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "app"
        for path, content in OLD_FILES.items():
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_bytes(content)
        (self.root / "trust").mkdir()
        self.private = Ed25519PrivateKey.generate()
        (self.root / "trust" / "software-public.pem").write_bytes(self.private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.client = TestClient(create_app(Path(self.temp.name) / "data", self.root, allow_test_host=True))
        self.client.__enter__()
        self.csrf = self.client.get("/api/bootstrap").json()["csrf"]
        response = self.post("/api/setup", {"username": "admin", "password": "Sinov-parol-2026!"})
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = response.json()["csrf"]
        self.client.app.state.arkon.software.current_version = "2.0.1"

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def post(self, path, value):
        return self.client.post(path, json=value, headers={"X-CSRF-Token": self.csrf})

    def upload(self, blob):
        return self.post("/api/software-update", {"filename": "update.arksw", "contentBase64": base64.b64encode(blob).decode()})

    def package(self, **fields):
        files = {"backend/arkon/__init__.py": b'__version__ = "2.0.2"\n', "backend/arkon/api.py": b"VALUE = 'new'\n"}
        return build_package({"version": "2.0.2", "minimumVersion": "2.0.0", "sequence": 1, **fields}, files, self.private)

    def events(self):
        return [event["action"] for event in self.client.get("/api/logs").json()["items"]]

    def test_stage_status_discard_and_audit_log(self):
        self.assertTrue(self.client.get("/api/software-update").json()["trustConfigured"])
        staged = self.upload(self.package())
        self.assertEqual(staged.status_code, 200, staged.text)
        self.assertEqual(staged.json()["pending"]["version"], "2.0.2")
        self.assertEqual((self.root / "backend/arkon/api.py").read_bytes(), OLD_FILES["backend/arkon/api.py"], "nothing is installed while the application runs")
        self.assertIn("software.staged", self.events())
        self.assertIsNone(self.client.delete("/api/software-update", headers={"X-CSRF-Token": self.csrf}).json()["pending"])

    def test_a_forged_package_is_refused_with_400_and_logged(self):
        forged = build_package({"version": "2.0.2", "minimumVersion": "2.0.0", "sequence": 1},
                               {"backend/arkon/__init__.py": b'__version__ = "2.0.2"\n'}, Ed25519PrivateKey.generate())
        response = self.upload(forged)
        self.assertEqual(response.status_code, 400)
        self.assertIn("Imzo", response.json()["detail"])
        self.assertIsNone(self.client.get("/api/software-update").json()["pending"])
        self.assertIn("software.rejected", self.events())
        self.assertEqual(self.upload(b"nonsense").status_code, 400)
        self.assertEqual(self.post("/api/software-update", {"filename": "x.arksw"}).status_code, 400)

    def test_only_an_administrator_with_a_csrf_token_may_use_it(self):
        self.assertEqual(self.client.post("/api/software-update", json={}).status_code, 403)
        self.assertEqual(self.client.post("/api/software-update/rollback", json={}).status_code, 403)
        self.assertEqual(self.post("/api/users", {"username": "viewer1", "password": "Korish-parol-2026!", "role": "viewer"}).status_code, 200)
        from fastapi.testclient import TestClient
        with TestClient(self.client.app) as other:
            csrf = other.get("/api/bootstrap").json()["csrf"]
            csrf = other.post("/api/login", json={"username": "viewer1", "password": "Korish-parol-2026!"}, headers={"X-CSRF-Token": csrf}).json()["csrf"]
            self.assertEqual(other.get("/api/software-update").status_code, 403)
            self.assertEqual(other.post("/api/software-update", json={}, headers={"X-CSRF-Token": csrf}).status_code, 403)

    def test_rollback_endpoint_and_boot_confirmation(self):
        self.assertEqual(self.post("/api/software-update/rollback", {}).status_code, 400)
        self.upload(self.package())
        software = self.client.app.state.arkon.software
        software.apply()
        self.assertEqual(self.client.get("/api/software-update").json()["applied"]["phase"], "unconfirmed")
        rolled = self.post("/api/software-update/rollback", {})
        self.assertEqual(rolled.status_code, 200, rolled.text)
        self.assertEqual(rolled.json()["applied"]["phase"], "rolled_back")
        self.assertEqual((self.root / "backend/arkon/api.py").read_bytes(), OLD_FILES["backend/arkon/api.py"])
        self.assertIn("software.rolled_back", self.events())

    def test_a_started_application_confirms_a_freshly_applied_update(self):
        from fastapi.testclient import TestClient
        from arkon.api import create_app
        self.upload(self.package())
        self.client.app.state.arkon.software.apply()
        data = Path(self.temp.name) / "data"
        self.client.__exit__(None, None, None)
        with TestClient(create_app(data, self.root, allow_test_host=True)) as restarted:
            self.assertEqual(restarted.get("/api/bootstrap").status_code, 200)
            self.assertEqual(restarted.app.state.arkon.software.status()["applied"]["phase"], "confirmed")
        self.client.__enter__()


class NativeStartTests(UpdateCase):
    """SEC-14 in native mode (the Windows default): NiceGUI mounts the API and never runs its lifespan, so the launcher module must confirm the start itself.
    A good update that nobody confirms would be put back on the third start."""

    class FakeNiceGui:
        """Records what ``run_arkon.attach_native`` asks of the NiceGUI ``app`` object (NiceGUI itself is not installed in the test environment)."""
        def __init__(self):
            self.mounted, self.startup, self.shutdown = [], [], []

        def mount(self, path, application):
            self.mounted.append((path, application))

        def on_startup(self, handler):
            self.startup.append(handler)

        def on_shutdown(self, handler):
            self.shutdown.append(handler)

    def setUp(self):
        super().setUp()
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
        self.addCleanup(lambda: sys.path.remove(str(Path(__file__).resolve().parents[2])))
        (self.root / "trust" / "knowledge-public.pem").unlink()  # the marker file of the base fixture is not a key; a real application would refuse to read it
        (self.root / "trust" / "software-public.pem").write_bytes(self.private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    def applied_update(self):
        self.updater.stage(self.package())
        self.assertEqual(self.make_updater().launcher_step(), {"action": "applied"})

    def native_application(self):
        import run_arkon
        from arkon.api import create_app
        api = create_app(self.data, self.root, native=True, allow_test_host=True)  # created, not started: no lifespan, exactly like a mounted application
        self.addCleanup(api.state.arkon.close)
        nicegui = self.FakeNiceGui()
        run_arkon.attach_native(nicegui, api)
        return api, nicegui

    def test_the_native_launcher_mounts_the_api_and_registers_the_start_confirmation_and_the_close(self):
        api, nicegui = self.native_application()
        self.assertEqual(nicegui.mounted, [("/", api)])
        self.assertEqual(nicegui.startup, [api.state.arkon.software.confirm_boot])
        self.assertEqual(nicegui.shutdown, [api.state.arkon.close])

    def test_a_good_update_applied_in_native_mode_is_confirmed_by_the_start_hook_and_stays_for_every_later_start(self):
        self.applied_update()
        api, nicegui = self.native_application()
        self.assertEqual(api.state.arkon.software.status()["applied"]["phase"], "unconfirmed", "the application object alone does not confirm anything")
        for handler in nicegui.startup:  # what NiceGUI does when it starts serving
            handler()
        self.assertEqual(api.state.arkon.software.status()["applied"]["phase"], "confirmed")
        for _ in range(4):
            self.assertEqual(self.make_updater(current_version="2.0.2").launcher_step(), {"action": "none"})
        self.assertEqual((self.root / "backend/arkon/api.py").read_bytes(), b"VALUE = 'new'\n", "the new version is still the one on disk")

    def test_without_the_start_hook_the_same_update_would_be_put_back_on_the_third_start(self):
        """The control case that shows why the hook matters (and states the real number of starts: the one that applies, one counted start, then the rollback)."""
        self.applied_update()
        self.assertEqual(self.make_updater(current_version="2.0.2").launcher_step(), {"action": "none"})
        self.assertEqual(self.make_updater(current_version="2.0.2").launcher_step(), {"action": "rolled_back"})
        self.assertEqual((self.root / "backend/arkon/api.py").read_bytes(), OLD_FILES["backend/arkon/api.py"])

    def test_the_native_branch_of_the_launcher_goes_through_attach_native_before_the_window_starts(self):
        import ast
        tree = ast.parse((Path(__file__).resolve().parents[2] / "run_arkon.py").read_text("utf-8"))
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        calls = [(node.lineno, ast.unparse(node.func)) for node in ast.walk(main) if isinstance(node, ast.Call)]
        attach = [line for line, name in calls if name == "attach_native"]
        window = [line for line, name in calls if name == "ui.run"]
        self.assertEqual(len(attach), 1)
        self.assertEqual(len(window), 1)
        self.assertLess(attach[0], window[0], "NiceGUI hooks must be registered before ui.run()")
        self.assertFalse([name for _line, name in calls if name == "app.mount"], "the API is mounted only through attach_native, so its start hook cannot be skipped")


class KnowledgeApplyFailureTests(unittest.TestCase):
    """SEC-14 for the knowledge package: when the install itself fails half-way (disk full, power loss), the previous trusted package stays active."""

    def setUp(self):
        from backend.tests.package_fixtures import build_package as knowledge_package, public_bytes
        from arkon.knowledge import KnowledgeStore
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.signer = Ed25519PrivateKey.generate()
        self.build = lambda **kwargs: knowledge_package(self.signer, **kwargs)
        self.public = public_bytes(self.signer)
        self.store = KnowledgeStore(self.directory.name, self.public)
        self.KnowledgeStore = KnowledgeStore

    def test_a_write_failure_while_installing_keeps_the_trusted_package_active_and_on_disk(self):
        one = self.store.install_bundle(self.build(sequence=1))
        disk = (Path(self.directory.name) / "current.arkkb").read_bytes()
        real = self.KnowledgeStore._write_atomic
        for failing_call in (1, 2):
            calls = []
            def failing(this, path, content):
                calls.append(path.name)
                if len(calls) == failing_call:
                    raise OSError("disk full (simulated)")
                return real(this, path, content)
            with self.subTest(failing_call=failing_call), patch.object(self.KnowledgeStore, "_write_atomic", failing):
                with self.assertRaises(OSError):
                    self.store.install_bundle(self.build(sequence=2))
            self.assertEqual(self.store.status()["sha256"], one["sha256"])
            self.assertEqual((Path(self.directory.name) / "current.arkkb").read_bytes(), disk)
            self.assertEqual(self.KnowledgeStore(self.directory.name, self.public).status()["sha256"], one["sha256"])
            self.assertFalse(list(Path(self.directory.name).glob("bundle-*.tmp")), "no half-written file is left behind")
        # the failed attempts did not use up the sequence: the same package installs once the disk problem is gone
        self.assertEqual(self.store.install_bundle(self.build(sequence=2))["sequence"], 2)

    def test_a_package_that_fails_verification_never_reaches_the_disk(self):
        one = self.store.install_bundle(self.build(sequence=1))
        disk = (Path(self.directory.name) / "current.arkkb").read_bytes()
        blob = bytearray(self.build(sequence=2))
        blob[len(blob) // 2] ^= 0xFF
        with self.assertRaises(ValueError):
            self.store.install_bundle(bytes(blob))
        with self.assertRaises(ValueError):
            self.store.install_bundle(build_package_with_foreign_key(self.build))
        self.assertEqual(self.store.status()["sha256"], one["sha256"])
        self.assertEqual((Path(self.directory.name) / "current.arkkb").read_bytes(), disk)


def build_package_with_foreign_key(_unused):
    from backend.tests.package_fixtures import build_package as knowledge_package
    return knowledge_package(Ed25519PrivateKey.generate(), sequence=3)


class IssuerToolTests(unittest.TestCase):
    """The issuer side: tools/offline_admin.py builds the same package the application verifies. Real command lines, locally generated keys."""

    def run_tool(self, *arguments):
        import os
        import subprocess
        script = Path(__file__).resolve().parents[2] / "tools" / "offline_admin.py"
        return subprocess.run([sys.executable, "-B", "-X", "utf8", str(script), *arguments], capture_output=True, text=True, encoding="utf-8",
                              env={**os.environ, "PYTHONPATH": ""}, timeout=120)

    def test_build_and_verify_software_end_to_end_and_the_application_stages_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            source = temporary / "source"
            (source / "backend/arkon").mkdir(parents=True)
            (source / "backend/arkon/__init__.py").write_bytes(b'__version__ = "2.0.2"\n')
            (source / "backend/arkon/api.py").write_bytes(b"VALUE = 'new'\n")
            (source / "index.html").write_bytes(b"<html>new</html>")
            private = Ed25519PrivateKey.generate()
            (temporary / "issuer.pem").write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            (temporary / "public.pem").write_bytes(private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            output = temporary / "update.arksw"
            built = self.run_tool("build-software", "--private-key", str(temporary / "issuer.pem"), "--source-root", str(source), "--version", "2.0.2",
                                  "--minimum-version", "2.0.0", "--sequence", "3", "--output", str(output))
            self.assertEqual(built.returncode, 0, built.stderr)
            self.assertEqual(json.loads(built.stdout)["files"], 3)
            checked = self.run_tool("verify-software", "--public-key", str(temporary / "public.pem"), "--input", str(output), "--current-version", "2.0.1")
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertTrue(json.loads(checked.stdout)["valid"])
            wrong = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            (temporary / "wrong.pem").write_bytes(wrong)
            refused = self.run_tool("verify-software", "--public-key", str(temporary / "wrong.pem"), "--input", str(output), "--current-version", "2.0.1")
            self.assertEqual(refused.returncode, 2)
            self.assertIn("Imzo", refused.stderr)
            updater = SoftwareUpdater(temporary / "app", temporary / "data", (temporary / "public.pem").read_bytes(), current_version="2.0.1", platform="linux")
            self.assertEqual(updater.stage(output.read_bytes())["pending"]["sequence"], 3)

    def test_the_tool_refuses_a_source_whose_version_file_disagrees(self):
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)
            (temporary / "source/backend/arkon").mkdir(parents=True)
            (temporary / "source/backend/arkon/__init__.py").write_bytes(b'__version__ = "2.0.9"\n')
            private = Ed25519PrivateKey.generate()
            (temporary / "issuer.pem").write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            result = self.run_tool("build-software", "--private-key", str(temporary / "issuer.pem"), "--source-root", str(temporary / "source"), "--version", "2.0.2",
                                   "--minimum-version", "2.0.0", "--sequence", "1", "--output", str(temporary / "x.arksw"))
            self.assertEqual(result.returncode, 2)
            self.assertFalse((temporary / "x.arksw").exists())


if __name__ == "__main__":
    unittest.main()
