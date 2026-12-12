import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile


SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "rebuild_portable.py"
ROOT = "ARKON_Desktop/"
APP_FILES = {
    "START_ARKON.cmd": b"new native launcher\n",
    "START_BROWSER.cmd": b"new browser launcher\n",
    "run_arkon.py": b"new entrypoint\n",
    "index.html": b"new UI\n",
    "backend/arkon/__init__.py": b'__version__ = "2.0.0"\n',
    "backend/arkon/api.py": b"new backend\n",
    "assets/fonts/Apache-2.0.txt": b"license",
    "assets/fonts/OpenSans-Bold.ttf": b"font",
    "assets/fonts/OpenSans-Bold.woff": b"font",
    "assets/fonts/OpenSans-LICENSE.txt": b"license",
    "assets/fonts/Inter-LICENSE.txt": b"license",
    "assets/fonts/JetBrainsMono-LICENSE.txt": b"license",
    "assets/fonts/Rajdhani-LICENSE.txt": b"license",
    "assets/fonts/OpenSans-Regular.ttf": b"font",
    "assets/fonts/OpenSans-Regular.woff": b"font",
    "assets/fonts/OpenSans-Semibold.woff": b"font",
    "docs/check-catalog.json": b"[]",
    "baselines/arkon-default.json": b"{}",
    "requirements-windows.lock": b"pinned lock",
    "trust/README.md": b"trust instructions",
}
RUNTIME_FILES = {
    "runtime/python.exe": b"embedded python",
    "runtime/pythonw.exe": b"embedded pythonw",
    "runtime/python314.dll": b"native library",
    "runtime/python314.zip": b"standard library",
    "runtime/python314._pth": b"Lib/site-packages\n..\n../backend\n",
    "runtime/LICENSE.txt": b"runtime license",
    "runtime/requirements-windows.lock": b"pinned lock",
    "runtime/Lib/site-packages/nicegui/__init__.py": b"dependency",
    "docs/WINDOWS_RUNTIME_PROVENANCE.json": b'{"schemaVersion": "1.0"}\n',
    "docs/SBOM.cdx.json": b'{"bomFormat": "CycloneDX"}\n',
}


class PortableRebuildTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name)
        self.project = self.workspace / "source"
        self.runtime_archive = self.workspace / "verified-input.zip"
        self.output = self.workspace / "portable.zip"
        for path, content in APP_FILES.items():
            self.write_source(path, content)
        self.write_runtime()

    def write_source(self, relative, content):
        path = self.project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    def write_runtime(self, extra_entries=(), skip=()):
        with zipfile.ZipFile(self.runtime_archive, "w") as bundle:
            for path, content in reversed(list(RUNTIME_FILES.items())):
                if path not in skip:
                    bundle.writestr(ROOT + path, content)
            bundle.writestr(ROOT + "run_arkon.py", b"old app\n")
            bundle.writestr(ROOT + "backend/arkon/legacy_only.py", b"old module\n")
            for entry, content in extra_entries:
                bundle.writestr(entry, content)

    def rebuild(self, *, sha=None, output=None):
        if sha is None:
            sha = hashlib.sha256(self.runtime_archive.read_bytes()).hexdigest()
        return subprocess.run(
            [sys.executable, "-B", "-X", "utf8", str(SCRIPT), "--project", str(self.project),
             "--runtime-archive", str(self.runtime_archive), "--runtime-sha256", sha,
             "--output", str(output or self.output)],
            capture_output=True, text=True, encoding="utf-8", timeout=15,
        )

    def assert_rejected(self, result, reason):
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(reason, result.stderr)
        self.assertFalse(self.output.exists())
        self.assertEqual(set(self.workspace.iterdir()), {self.project, self.runtime_archive})

    def test_rebuild_uses_current_app_and_inherited_runtime_only(self):
        self.write_source("runtime/python.exe", b"unverified runtime")
        self.write_source("docs/SBOM.cdx.json", b"stale source copy")
        self.write_source("backend/arkon/session.sqlite3", b"private database")
        self.write_source("backend/arkon/__pycache__/api.pyc", b"private cache")
        self.write_source("trust/secret.pem", b"private key")
        self.write_source("data/session.sqlite3", b"private database")
        original = self.runtime_archive.read_bytes()

        result = self.rebuild(sha=hashlib.sha256(original).hexdigest().upper())

        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt["sha256"], hashlib.sha256(self.output.read_bytes()).hexdigest())
        self.assertEqual(self.runtime_archive.read_bytes(), original)
        with zipfile.ZipFile(self.output) as bundle:
            manifest = ROOT + "docs/WINDOWS_PORTABLE_REBUILD.json"
            files = {ROOT + path: content for path, content in (APP_FILES | RUNTIME_FILES).items()}
            self.assertEqual(bundle.namelist(), sorted([*files, manifest]))
            self.assertEqual({entry.date_time for entry in bundle.infolist()}, {(1980, 1, 1, 0, 0, 0)})
            self.assertEqual({name: bundle.read(name) for name in files}, files)
            metadata = json.loads(bundle.read(manifest))
            self.assertEqual(metadata["runtimeArchiveSha256"], hashlib.sha256(original).hexdigest())
            self.assertEqual(metadata["applicationVersion"], "2.0.0")
            content_index = "".join(f"{name}\0{hashlib.sha256(data).hexdigest()}\n"
                                    for name, data in sorted(APP_FILES.items()))
            self.assertEqual(metadata["applicationContentSha256"], hashlib.sha256(content_index.encode()).hexdigest())

    def test_rebuild_is_byte_identical_across_output_paths(self):
        result = self.rebuild()
        self.assertEqual(result.returncode, 0, result.stderr)
        different_output = self.workspace / "other-portable.zip"
        self.project.joinpath("index.html").touch()
        result = self.rebuild(output=different_output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_bytes(), different_output.read_bytes())

    def test_wrong_archive_sha256_is_rejected_before_opening_zip(self):
        self.runtime_archive.write_bytes(b"not a ZIP")
        self.assert_rejected(self.rebuild(sha="0" * 64), "SHA-256 mos kelmadi")

    def test_existing_output_is_preserved(self):
        self.output.write_bytes(b"existing output")
        result = self.rebuild()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("allaqachon mavjud", result.stderr)
        self.assertEqual(self.output.read_bytes(), b"existing output")

    def test_malformed_archive_paths_and_symlinks_are_rejected(self):
        symlink = zipfile.ZipInfo(ROOT + "runtime/link")
        symlink.create_system = 3
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        invalid = [
            [(ROOT + "runtime/../escape", b"escape")],
            [(ROOT + "runtime/bad./payload", b"ambiguous")],
            [(ROOT + "runtime/bad*name", b"invalid Windows name")],
            [(ROOT + "runtime/COM\u00b9.txt", b"reserved Windows device")],
            [(ROOT + "runtime/" + "a" * 241, b"long path")],
            [(ROOT + "runtime/PYTHON.EXE", b"duplicate path")],
            [(ROOT + "runtime/Lib/site-packages/niceGUI/another.py", b"case-only directory collision")],
            [(ROOT + "runtime/python.exe/subfile", b"file used as directory")],
            [(symlink, b"../run_arkon.py")],
            [("other-root/run_arkon.py", b"unexpected root")],
        ]
        for entries in invalid:
            with self.subTest(path=entries[0][0]):
                self.write_runtime(entries)
                self.assert_rejected(self.rebuild(), "arxiv")

    def test_missing_runtime_member_is_rejected(self):
        self.write_runtime(skip=("runtime/python.exe",))
        self.assert_rejected(self.rebuild(), "runtime/python.exe")

    def test_source_requires_runtime_lock_to_match(self):
        self.write_source("requirements-windows.lock", b"updated lock")
        self.assert_rejected(self.rebuild(), "requirements-windows.lock")

    def test_no_release_is_published_when_a_source_file_is_missing(self):
        self.project.joinpath("index.html").unlink()
        self.assert_rejected(self.rebuild(), "index.html")

    def test_corrupt_compressed_member_does_not_publish_partial_zip(self):
        member = zipfile.ZipInfo(ROOT + "runtime/extra.bin")
        member.compress_type = zipfile.ZIP_DEFLATED
        self.write_runtime([(member, b"compressed fixture" * 32)])
        with zipfile.ZipFile(self.runtime_archive) as archive:
            header_offset = archive.getinfo(member.filename).header_offset
        with self.runtime_archive.open("r+b") as stream:
            stream.seek(header_offset + 26)
            name_size = int.from_bytes(stream.read(2), "little")
            extra_size = int.from_bytes(stream.read(2), "little")
            stream.seek(header_offset + 30 + name_size + extra_size)
            stream.write(b"\x07")  # Reserved DEFLATE block type.

        self.assert_rejected(self.rebuild(), "siqilgan ma’lumoti buzilgan")


class RealSourcePackagingTests(unittest.TestCase):
    """The portable rebuild copies backend/arkon/*.py only; every module the app imports must be in that set."""

    REPOSITORY = Path(__file__).resolve().parents[2]
    SCORING_MODULES = (
        "cvss", "knowledge_scores", "knowledge_search", "simple_yaml", "nuclei_templates",
        "nuclei_adapter", "vendor_advisories", "candidate_risk",
        "vuln_confidence", "vuln_records", "vuln_history", "vuln_web", "retest", "safe_confirmation", "knowledge_age",
    )
    RISK_AND_CONNECTION_MODULES = (
        "risk_model", "risk_assess", "risk_inputs", "risk_reassess", "risk_register",
        "connection_methods", "connection_errors", "account_privilege",
    )

    SETTINGS_MODULES = (
        "risk_settings", "policy_versions", "software_lists", "baselines", "finding_exceptions", "general_settings",
        "netsource", "credential_probe", "report_template", "retention", "license_state",
    )

    REPORT_MODULES = (
        "normative", "audit_comparison", "remediation_plan", "report_sections", "report_topology",
        "report_masking", "report_integrity", "report_service",
    )

    TOPOLOGY_MODULES = (
        "topology", "device_classification", "inventory_changes", "asset_profiles", "directions", "software_inventory",
    )

    @classmethod
    def packaged(cls):
        spec = importlib.util.spec_from_file_location("rebuild_portable_under_test", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return set(module.app_files(cls.REPOSITORY))

    def test_vulnerability_base_modules_are_packaged(self):
        names = self.packaged()
        for module in self.SCORING_MODULES:
            self.assertIn(f"backend/arkon/{module}.py", names, module)

    def test_settings_modules_and_every_builtin_baseline_are_packaged(self):
        names = self.packaged()
        for module in self.SETTINGS_MODULES:
            self.assertIn(f"backend/arkon/{module}.py", names, module)
        on_disk = {f"baselines/{path.name}" for path in (self.REPOSITORY / "baselines").glob("*.json")}
        self.assertGreaterEqual(len(on_disk), 5, "ARKON default, Windows, Linux, AD and Network baselines are shipped")
        self.assertTrue(on_disk <= names, sorted(on_disk - names))

    def test_a_source_tree_without_baselines_is_refused_instead_of_packaged_without_them(self):
        spec = importlib.util.spec_from_file_location("rebuild_portable_empty", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "backend" / "arkon").mkdir(parents=True)
            (root / "baselines").mkdir()
            with self.assertRaises((ValueError, FileNotFoundError, OSError)):
                module.app_files(root)

    def test_report_and_normative_modules_are_packaged(self):
        names = self.packaged()
        for module in self.REPORT_MODULES:
            self.assertIn(f"backend/arkon/{module}.py", names, module)

    def test_topology_inventory_direction_and_software_modules_are_packaged(self):
        names = self.packaged()
        for module in self.TOPOLOGY_MODULES:
            self.assertIn(f"backend/arkon/{module}.py", names, module)

    def test_risk_and_connection_modules_are_packaged(self):
        names = self.packaged()
        for module in self.RISK_AND_CONNECTION_MODULES:
            self.assertIn(f"backend/arkon/{module}.py", names, module)

    def test_relative_imports_resolve_to_packaged_modules_and_no_subpackage_is_left_out(self):
        names = self.packaged()
        package = self.REPOSITORY / "backend" / "arkon"
        self.assertEqual([item.name for item in package.iterdir() if item.is_dir() and item.name != "__pycache__"], [])
        self.assertIn("backend/arkon/__init__.py", names)
        initial = ast.parse((package / "__init__.py").read_text(encoding="utf-8"))
        defined = {target.id for node in ast.walk(initial) if isinstance(node, ast.Assign)
                   for target in node.targets if isinstance(target, ast.Name)}
        missing = []
        for path in sorted(package.glob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.ImportFrom) and node.level == 1:
                    targets = [node.module] if node.module else [alias.name for alias in node.names]
                    for target in targets:
                        if node.module is None and target in defined:
                            continue  # from . import __version__ comes from the packaged __init__.py
                        if f"backend/arkon/{target.split('.')[0]}.py" not in names:
                            missing.append(f"{path.name} -> {target}")
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
