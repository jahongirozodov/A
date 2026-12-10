import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(os.name == "nt", "Windows packaging entry points")
class WindowsBuildTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="ARKON Windows test ")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.wheelhouse = self.root / "missing wheelhouse"
        shutil.copy2(ROOT / "INSTALL_WINDOWS.cmd", self.root)
        shutil.copytree(ROOT / "scripts", self.root / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
        # The wrong installation path must fail without discovering or invoking system Python.
        self.env = {**os.environ, "PATH": str(self.root), "ARKON_WINDOWS_PYTHON": str(self.root / "missing.exe")}
        system = Path(os.environ["SystemRoot"]) / "System32"
        self.cmd = system / "cmd.exe"
        self.powershell = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"

    def run_entry(self, executable, *args):
        return subprocess.run(
            [str(executable), *map(str, args)], cwd=self.root, env=self.env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", timeout=20,
        )

    def test_source_install_rejects_missing_offline_directory_before_initializing_python(self):
        result = self.run_entry(self.cmd, "/d", "/c", "call", self.root / "INSTALL_WINDOWS.cmd", self.wheelhouse)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(str(self.wheelhouse), result.stdout)
        self.assertFalse((self.root / ".venv").exists())

    def test_compiled_build_rejects_missing_offline_directory_before_initializing_python(self):
        result = self.run_entry(
            self.powershell, "-NoProfile", "-ExecutionPolicy", "RemoteSigned", "-File",
            self.root / "scripts" / "build_windows.ps1", "-Wheelhouse", self.wheelhouse,
            "-PythonPath", self.root / "missing.exe",
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(str(self.wheelhouse), result.stdout)
        self.assertFalse((self.root / ".work").exists())

    def test_compiled_build_resolves_payload_from_source_with_relocated_spec(self):
        scripts = self.root / "scripts"
        (scripts / "windows-package.ps1").write_text(
            "function Resolve-ArkonWheelhouse {}\n"
            "function Initialize-ArkonVenv { Join-Path $PSScriptRoot 'freeze.ps1' }\n"
            "function Install-ArkonWindowsPackages {}\n", encoding="ascii",
        )
        (scripts / "check.ps1").write_text("exit 0\n", encoding="ascii")
        (scripts / "freeze.ps1").write_text(
            """$ErrorActionPreference = 'Stop'
$specDir = $args[[Array]::IndexOf($args, '--specpath') + 1]
$output = $args[[Array]::IndexOf($args, '--distpath') + 1]
$backend = $args[[Array]::IndexOf($args, '--paths') + 1]
foreach ($source in ($backend, $args[-1])) {
    if (-not [System.IO.Path]::IsPathRooted($source) -or -not (Test-Path -LiteralPath $source)) {
        throw "Source path is missing: $source"
    }
}
$copied = [ordered]@{}
for ($i = 0; $i -lt $args.Count; $i++) {
    if ($args[$i] -eq '--add-data') {
        $source, $destination = $args[$i + 1].Split(';', 2)
        if (-not [System.IO.Path]::IsPathRooted($source)) { $source = Join-Path $specDir $source }
        if (-not (Test-Path -LiteralPath $source)) { throw "Payload path is missing: $source" }
        $copied[$destination] = [string](Resolve-Path -LiteralPath $source)
    }
}
$target = New-Item -Path (Join-Path $output 'ARKON_Desktop') -ItemType Directory -Force
Set-Content -Path (Join-Path $target 'ARKON_Desktop.exe') -Value 'fixture'
$copied | ConvertTo-Json | Set-Content -Path (Join-Path $target 'fixture-inputs.json')
exit 0
""", encoding="ascii",
        )
        expected = {".": "index.html", "assets": "assets", "docs": "docs/check-catalog.json", "baselines": "baselines", "trust": "trust/README.md"}
        (self.root / "assets").mkdir()
        (self.root / "baselines").mkdir()
        (self.root / "backend").mkdir()
        for relative in ("index.html", "docs/check-catalog.json", "trust/README.md", "run_arkon.py", "trust/excluded.pem"):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        (self.root / "package.json").write_text('{"version":"9.0.1"}', encoding="ascii")
        output = self.root / "compiled output"
        result = self.run_entry(
            self.powershell, "-NoProfile", "-ExecutionPolicy", "RemoteSigned", "-File",
            scripts / "build_windows.ps1", "-OutputDirectory", output,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        target = output / "ARKON_Desktop"
        actual = json.loads((target / "fixture-inputs.json").read_text(encoding="ascii"))
        self.assertEqual({key: Path(value) for key, value in actual.items()},
                         {key: self.root / value for key, value in expected.items()})
        self.assertEqual(json.loads((target / "ARKON_BUILD.json").read_text(encoding="utf-8")),
                         {"applicationVersion": "9.0.1"})
