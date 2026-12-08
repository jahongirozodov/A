"""Windows source runner and UTF-8 subprocess regressions."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone


ROOT = Path(__file__).resolve().parents[2]
POWERSHELL = shutil.which("powershell.exe")


class SourceBootstrapTests(unittest.TestCase):
    def test_source_imports(self):
        import arkon
        import backend.arkon

        package = ROOT / "backend" / "arkon" / "__init__.py"
        self.assertEqual(Path(arkon.__file__).resolve(), package)
        self.assertEqual(Path(backend.arkon.__file__).resolve(), package)

    def test_embedded_child_loads_both_source_import_names(self):
        with tempfile.TemporaryDirectory() as unrelated_directory:
            result = subprocess.run(
                [sys.executable, "-B", "-X", "utf8", str(ROOT / "scripts" / "dev.py"), "test",
                 "backend.tests.test_dev_tools.SourceBootstrapTests.test_source_imports"],
                cwd=unrelated_directory, capture_output=True, encoding="utf-8", timeout=30,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Ran 1 test", result.stderr)

    def test_failing_unittest_target_returns_nonzero(self):
        result = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", str(ROOT / "scripts" / "dev.py"), "test",
             "backend.tests.test_dev_tools.NonexistentTestCase"],
            capture_output=True, encoding="utf-8", timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("NonexistentTestCase", result.stderr)

    def test_named_tests_cannot_fall_back_to_portable_namespace_modules(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            (source / "backend" / "tests").mkdir(parents=True)
            (source / "scripts").mkdir()
            script = source / "scripts" / "dev.py"
            shutil.copyfile(ROOT / "scripts" / "dev.py", script)
            portable = Path(temporary) / "portable"
            runtime = portable / "runtime"
            site_packages = runtime / "Lib" / "site-packages"
            site_packages.mkdir(parents=True)
            (site_packages / "embedded_dependency_probe.py").write_text("", encoding="utf-8")
            portable_test = (
                "import unittest\n"
                "class PortableOnlyTest(unittest.TestCase):\n"
                "    def test_stale(self):\n"
                "        print('stale portable test ran')\n"
            )
            for directory in (portable / "backend" / "tests", portable / "scripts"):
                directory.mkdir(parents=True)
                (directory / "test_portable_only.py").write_text(portable_test, encoding="utf-8")

            # Reproduce the embedded _pth entries inside a fresh process without changing the runtime.
            bootstrap = (
                "import runpy, sys\n"
                "from pathlib import Path\n"
                "script, temporary, target = sys.argv[1:]\n"
                "portable = Path(temporary) / 'portable'\n"
                "runtime = portable / 'runtime'\n"
                "sys.executable = str(runtime / 'python.exe')\n"
                "sys.path[:0] = [str(portable), str(portable / 'backend'), str(runtime / 'Lib' / 'site-packages')]\n"
                "sys.argv = [script, 'test', target]\n"
                "try:\n"
                "    runpy.run_path(script, run_name='__main__')\n"
                "except SystemExit:\n"
                "    import embedded_dependency_probe\n"
                "    print('embedded dependency loaded')\n"
                "    raise\n"
            )
            for namespace in ("backend.tests", "scripts", "tests"):
                with self.subTest(namespace=namespace):
                    target = f"{namespace}.test_portable_only.PortableOnlyTest"
                    result = subprocess.run(
                        [sys.executable, "-B", "-X", "utf8", "-c", bootstrap,
                         str(script), temporary, target],
                        cwd=temporary, capture_output=True, encoding="utf-8", timeout=30,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"No module named '{namespace}.test_portable_only'", result.stderr)
                    self.assertIn("embedded dependency loaded", result.stdout)
                    self.assertNotIn("stale portable test ran", result.stdout)


class OfflineAdminEncodingTests(unittest.TestCase):
    def test_json_and_errors_are_utf8_under_legacy_code_page(self):
        environment = {**os.environ, "PYTHONUTF8": "0", "PYTHONIOENCODING": "cp1252"}
        tool = [sys.executable, "-B", "-X", "utf8=0", str(ROOT / "tools" / "offline_admin.py")]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "O‘zbekiston Синов"
            private, public = root / "private.pem", root / "public.pem"
            keygen_args = ["keygen", "--private-key", str(private), "--public-key", str(public), "--unencrypted"]
            result = subprocess.run([*tool, *keygen_args], env=environment, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout.decode("utf-8"))["publicKey"], str(public.resolve()))

            organization = "O‘zbekiston Синов tashkiloti"
            expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
            license_path = root / "Лицензия.arklic"
            issue_args = ["issue-license", "--private-key", str(private), "--organization", organization,
                          "--expires-at", expiry, "--unbound", "--output", str(license_path)]
            result = subprocess.run([*tool, *issue_args], env=environment, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout.decode("utf-8"))["organization"], organization)

            result = subprocess.run([*tool, *issue_args], env=environment, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn(str(license_path), result.stderr.decode("utf-8"))


@unittest.skipUnless(POWERSHELL, "Windows PowerShell kerak")
class PowerShellDevelopmentTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root / "source"
        self.scripts = self.source / "scripts"
        self.scripts.mkdir(parents=True)

    def run_script(self, name, *args, env=None):
        script = self.scripts / name
        for filename in (name, "dev.py", "windows-python.ps1"):
            original = ROOT / "scripts" / filename
            if original.is_file():
                shutil.copyfile(original, self.scripts / filename)
        return subprocess.run(
            [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "RemoteSigned", "-File", str(script),
             "-PythonPath", sys.executable, *args],
            cwd=self.root, env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=30,
        )

    def test_start_defaults_to_native_and_passes_browser_options(self):
        (self.source / "run_arkon.py").write_text(
            "import json, sys\nprint(json.dumps(sys.argv[1:]))\n", encoding="utf-8",
        )
        result = self.run_script("start.ps1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ["--native"])

        data_dir = self.root / "Alohida ma’lumot"
        result = self.run_script("start.ps1", "-Browser", "-NoOpen", "-DataDir", str(data_dir), "-Port", "8801")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ["--browser", "--no-open", "--data-dir", str(data_dir), "--port", "8801"])

    def test_check_returns_failure_and_runs_remaining_stages(self):
        tests = self.source / "backend" / "tests"
        tests.mkdir(parents=True)
        (tests / "test_gate.py").write_text(
            "import unittest\nclass GateTest(unittest.TestCase):\n"
            "    def test_backend_runs(self):\n        print('backend-stage-ran')\n",
            encoding="utf-8",
        )
        commands = self.root / "bin"
        commands.mkdir()
        (commands / "npm.cmd").write_text(
            '@echo off\necho npm-stage %*\nif "%*"=="run build" exit /b 7\nexit /b 0\n', encoding="ascii",
        )
        environment = {**os.environ, "PATH": str(commands) + os.pathsep + os.environ["PATH"]}
        result = self.run_script("check.ps1", env=environment)
        self.assertNotEqual(result.returncode, 0)
        for marker in ("npm-stage run build", "npm-stage run check", "npm-stage test", "backend-stage-ran"):
            self.assertIn(marker, result.stdout, result.stderr)


if __name__ == "__main__":
    unittest.main()
