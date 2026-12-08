#!/usr/bin/env python3
r"""Assemble the pinned Windows x64 portable distribution without executing it.

Uses only the Python standard library. Inputs must already be downloaded. Every
wheel is matched to the Windows lock; the one locally built pure Python wheel
is additionally compared byte-for-byte with its lock-verified PyPI source.

Example:
  python scripts/package_portable.py \
    --python-embed /tmp/arkon-python-3.14.10-embed-amd64.zip \
    --wheels /tmp/arkon-win-wheels \
    --proxy-sdist /tmp/arkon-proxy_tools-0.1.0.tar.gz \
    --output /tmp/arkon-portable/ARKON_Desktop

Use --replace only for a previously generated stage carrying this script's
marker. --zip optionally writes a ZIP; it refuses to overwrite another file.
"""
from __future__ import annotations

import argparse
import ast
import base64
import csv
from datetime import datetime, timezone
from email.parser import BytesParser
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tarfile
import tempfile
from urllib.parse import quote
from uuid import NAMESPACE_URL, uuid5
import zipfile

PYTHON_VERSION = "3.14.10"
PYTHON_SHA256 = "90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159"
PYTHON_URL = "https://www.python.org/ftp/python/3.14.10/python-3.14.10-embed-amd64.zip"
PROXY_SDIST_URL = "https://files.pythonhosted.org/packages/f2/cf/77d3e19b7fabd03895caca7857ef51e4c409e0ca6b37ee6e9f7daa50b642/proxy_tools-0.1.0.tar.gz"
MARKER = ".arkon-portable-stage.json"
PROVENANCE = "WINDOWS_RUNTIME_PROVENANCE.json"
SBOM = "SBOM.cdx.json"
EXCLUDE_DIRS = {"review", "userdata", "user-data", "user_data", ".venv", "venv", "env", "__pycache__", ".git", ".impeccable", "node_modules", "dist", "artifacts", "build", "runtime", "wheelhouse", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".cache", "coverage", "logs"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo", ".sqlite", ".sqlite3", ".db", ".arkbak", ".arklic", ".arkreq", ".pfx", ".p12", ".key", ".whl", ".zip", ".log"}
RESERVED = {"CON", "PRN", "AUX", "NUL", *("COM" + str(i) for i in range(1, 10)), *("LPT" + str(i) for i in range(1, 10))}


def sha256(blob):
    return hashlib.sha256(blob).hexdigest()


def file_sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_name(value):
    return re.sub(r"[-_.]+", "-", value).lower()


def read_lock(path):
    result, current = {}, None
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([A-Za-z0-9_.-]+)==([^\s\\;]+)", line)
        if match:
            name = canonical_name(match.group(1))
            if name in result:
                raise ValueError(f"Duplicate lock entry: {name}")
            result[name] = {"name": name, "version": match.group(2), "hashes": set()}
            current = result[name]
        elif line.strip() and not line.lstrip().startswith(("#", "--hash", "\\")):
            raise ValueError("Unsupported Windows lock syntax; only pinned hashed entries are accepted.")
        if current is not None:
            current["hashes"].update(re.findall(r"--hash=sha256:([a-f0-9]{64})", line))
    if not result or any(not item["hashes"] for item in result.values()):
        raise ValueError("Every lock entry must contain SHA-256 hashes.")
    return result


def safe_parts(name):
    if not name or "\\" in name or "\x00" in name:
        raise ValueError(f"Unsafe archive path: {name!r}")
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in name.rstrip("/").split("/")):
        raise ValueError(f"Unsafe archive path: {name!r}")
    for part in path.parts:
        if ":" in part or part.endswith((" ", ".")) or part.split(".", 1)[0].upper() in RESERVED:
            raise ValueError(f"Path is ambiguous or reserved on Windows: {name!r}")
    return path.parts


def inspect_zip(archive):
    seen, total = set(), 0
    for member in archive.infolist():
        safe_parts(member.filename)
        if stat.S_ISLNK(member.external_attr >> 16):
            raise ValueError(f"Archive symlinks are not accepted: {member.filename}")
        key = member.filename.rstrip("/").casefold()
        if key in seen:
            raise ValueError(f"Windows path collision: {member.filename}")
        seen.add(key)
        total += member.file_size
        if member.file_size > 256 * 1024 * 1024 or total > 1024 * 1024 * 1024:
            raise ValueError("Unexpectedly large archive expansion.")


def compatible_tag(tag):
    parts = tag.strip().split("-")
    if len(parts) != 3:
        return False
    python, abi, platform = parts
    if not any(item in {"any", "win_amd64"} for item in platform.split(".")):
        return False
    for interpreter in python.split("."):
        if interpreter == "py3" and abi == "none":
            return True
        if interpreter == "cp314" and abi in {"none", "cp314", "abi3"}:
            return True
        match = re.fullmatch(r"cp3(\d+)", interpreter)
        if match and abi == "abi3" and int(match.group(1)) <= 14:
            return True
    return False


def verify_record(archive, info_dir):
    name = info_dir + "/RECORD"
    if name not in archive.namelist():
        raise ValueError(f"Wheel RECORD missing: {info_dir}")
    checked = 0
    for row in csv.reader(io.StringIO(archive.read(name).decode("utf-8"))):
        if len(row) != 3:
            raise ValueError(f"Malformed wheel RECORD: {info_dir}")
        path, digest, size = row
        safe_parts(path)
        if path not in archive.namelist():
            raise ValueError(f"RECORD member missing: {path}")
        blob = archive.read(path)
        if size and int(size) != len(blob):
            raise ValueError(f"RECORD size mismatch: {path}")
        if digest:
            algorithm, encoded = digest.split("=", 1)
            if algorithm not in {"sha256", "sha384", "sha512"}:
                raise ValueError(f"Unsupported RECORD hash: {algorithm}")
            actual = base64.urlsafe_b64encode(hashlib.new(algorithm, blob).digest()).rstrip(b"=").decode()
            if actual != encoded:
                raise ValueError(f"RECORD hash mismatch: {path}")
            checked += 1
    return checked


def verify_proxy(archive, sdist, locked):
    if not sdist or not sdist.is_file():
        raise ValueError("proxy_tools requires --proxy-sdist with the original PyPI tar.gz.")
    digest = file_sha(sdist)
    if digest not in locked["hashes"]:
        raise ValueError("proxy_tools sdist hash does not match the Windows lock.")
    with tarfile.open(sdist, "r:gz") as source:
        files = {}
        for member in source.getmembers():
            safe_parts(member.name)
            if member.issym() or member.islnk() or (not member.isfile() and not member.isdir()):
                raise ValueError("proxy_tools source contains unsupported special files.")
            if member.isfile():
                if member.size > 4 * 1024 * 1024:
                    raise ValueError("proxy_tools source member is unexpectedly large.")
                files[member.name] = source.extractfile(member).read()
        prefix = "proxy_tools-0.1.0/"
        expected = {name[len(prefix):]: data for name, data in files.items() if name.startswith(prefix + "proxy_tools/")}
        actual = {name: archive.read(name) for name in archive.namelist() if not name.endswith("/") and ".dist-info/" not in name}
        if not expected or set(expected) != set(actual) or any(expected[name] != actual[name] for name in expected):
            raise ValueError("Locally built proxy_tools wheel payload differs from its verified source.")
    return {"filename": sdist.name, "sha256": digest, "url": PROXY_SDIST_URL,
            "payloadComparison": "All non-metadata wheel files are byte-identical to the lock-verified source.",
            "payloadFiles": sorted(expected),
            "licenseMetadataNote": "Upstream METADATA declares MIT. The preserved source header declares BSD and references LICENSE; the upstream sdist contains no standalone LICENSE file."}


def select_wheels(directory, locked, proxy_sdist):
    chosen, ignored = {}, []
    for path in sorted(directory.glob("*.whl")):
        with zipfile.ZipFile(path) as archive:
            metadata_paths = [n for n in archive.namelist() if n.endswith(".dist-info/METADATA")]
            if len(metadata_paths) != 1:
                raise ValueError(f"Expected one wheel metadata directory: {path.name}")
            metadata_path = metadata_paths[0]
            if archive.getinfo(metadata_path).file_size > 2 * 1024 * 1024:
                raise ValueError("Wheel METADATA is unexpectedly large.")
            meta = BytesParser().parsebytes(archive.read(metadata_path))
            name, version = canonical_name(meta["Name"] or ""), meta["Version"]
            if name not in locked:
                ignored.append({"filename": path.name, "reason": "Not present in the resolved Windows lock."})
                continue
            if version != locked[name]["version"]:
                raise ValueError(f"Wheel version differs from lock: {path.name}")
            inspect_zip(archive)
            info_dir = metadata_path.rsplit("/", 1)[0]
            wheel_meta = BytesParser().parsebytes(archive.read(info_dir + "/WHEEL"))
            tags = wheel_meta.get_all("Tag", [])
            if not any(compatible_tag(tag) for tag in tags):
                raise ValueError(f"Wheel does not target CPython 3.14 Windows x64: {path.name}")
            digest = file_sha(path)
            source = None
            if digest not in locked[name]["hashes"]:
                if name != "proxy-tools" or version != "0.1.0" or wheel_meta.get("Root-Is-Purelib", "").lower() != "true" or tags != ["py3-none-any"]:
                    raise ValueError(f"Wheel hash does not match lock: {path.name}")
                source = verify_proxy(archive, proxy_sdist, locked[name])
            if name in chosen:
                raise ValueError(f"More than one compatible wheel supplied for {name}; use an unambiguous wheel directory.")
            chosen[name] = {"path": path, "name": name, "displayName": meta["Name"], "version": version,
                "sha256": digest, "size": path.stat().st_size, "infoDir": info_dir, "tags": tags,
                "source": source, "recordVerifiedFiles": verify_record(archive, info_dir),
                "requiresPython": meta.get("Requires-Python"), "requiresDist": meta.get_all("Requires-Dist", []),
                "licenseExpression": meta.get("License-Expression"), "licenseField": meta.get("License"),
                "licenseClassifiers": [v for v in meta.get_all("Classifier", []) if v.startswith("License ::")],
                "licenseMembers": [n for n in archive.namelist() if not n.endswith("/") and any(term in Path(n).name.lower() for term in ("license", "copying", "notice", "copyright"))]}
    missing = sorted(set(locked) - set(chosen))
    if missing:
        raise ValueError("Missing locked Windows wheels: " + ", ".join(missing))
    return chosen, ignored


def copy_project(root, target):
    count, total, excluded = 0, 0, 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        current = Path(directory)
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDE_DIRS and not (current == root and d == "data") and not (current / d).is_symlink())
        for name in sorted(files):
            source = current / name
            lower = name.lower()
            if source.relative_to(root).as_posix() in {"docs/" + PROVENANCE, "docs/" + SBOM}:
                continue  # These are generated anew after the complete source copy.
            if source.is_symlink() or source.suffix.lower() in EXCLUDE_SUFFIXES or lower.endswith(("-wal", "-shm")) or lower.startswith(".env") or name == MARKER:
                excluded += 1
                continue
            if source.suffix.lower() == ".pem" and re.search(br"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----", source.read_bytes()):
                excluded += 1
                continue
            relative = source.relative_to(root)
            safe_parts(relative.as_posix())
            destination = target / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
            count += 1
            total += source.stat().st_size
    return {"files": count, "bytes": total, "excludedFiles": excluded, "excludedDirectories": sorted(EXCLUDE_DIRS | {"data (project root only)"})}


def store_file(target, relative, blob, owners, owner):
    parts = safe_parts(relative)
    key = "/".join(parts).casefold()
    digest = sha256(blob)
    if key in owners and owners[key][0] != digest:
        raise ValueError(f"Installed file collision: {relative} ({owners[key][1]} / {owner})")
    path = target.joinpath(*parts)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(blob)
    owners[key] = (digest, owner)
    return path


def wheel_destination(name, distribution):
    parts = safe_parts(name)
    if parts[0].endswith(".data"):
        if len(parts) < 3:
            raise ValueError(f"Malformed wheel data path: {name}")
        scheme, rest = parts[1], parts[2:]
        base = {"purelib": ("runtime", "Lib", "site-packages"), "platlib": ("runtime", "Lib", "site-packages"),
                "scripts": ("runtime", "Scripts"), "headers": ("runtime", "Include", distribution), "data": ("runtime",)}.get(scheme)
        if base is None:
            raise ValueError(f"Unknown wheel installation scheme: {scheme}")
        return "/".join(base + rest)
    return "runtime/Lib/site-packages/" + name


def install_runtime(stage, embed, wheels, locked_path, proxy_sdist):
    owners = {}
    with zipfile.ZipFile(embed) as archive:
        inspect_zip(archive)
        for member in archive.infolist():
            if not member.is_dir():
                store_file(stage, "runtime/" + member.filename, archive.read(member), owners, "CPython")
    for name in ("python.exe", "pythonw.exe", "python314.dll", "python314.zip", "LICENSE.txt"):
        if not (stage / "runtime" / name).is_file():
            raise ValueError(f"Required embedded runtime file missing: {name}")
    executable = (stage / "runtime/python.exe").read_bytes()
    offset = int.from_bytes(executable[60:64], "little")
    if executable[:2] != b"MZ" or executable[offset:offset + 4] != b"PE\0\0" or int.from_bytes(executable[offset + 4:offset + 6], "little") != 0x8664:
        raise ValueError("Embedded python.exe is not a Windows AMD64 PE executable.")
    site = stage / "runtime/Lib/site-packages"
    site.mkdir(parents=True, exist_ok=True)
    for name, wheel in wheels.items():
        installed = []
        with zipfile.ZipFile(wheel["path"]) as archive:
            original_record = archive.read(wheel["infoDir"] + "/RECORD")
            store_file(stage, "runtime/wheel-records/" + wheel["path"].name + ".RECORD.csv", original_record, owners, name)
            for member in archive.infolist():
                if member.is_dir():
                    continue
                destination = wheel_destination(member.filename, name)
                blob = archive.read(member)
                path = store_file(stage, destination, blob, owners, name)
                installed.append((path, blob))
            installer = site / wheel["infoDir"] / "INSTALLER"
            installer.write_text("arkon-portable\n", encoding="utf-8")
            installed = [(p, b) for p, b in installed if p != installer]
            installed.append((installer, b"arkon-portable\n"))
            record = site / wheel["infoDir"] / "RECORD"
            rows = []
            for path, blob in installed:
                relative = os.path.relpath(path, site).replace(os.sep, "/")
                digest = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(blob).digest()).rstrip(b"=").decode()
                rows.append((relative, "" if path == record else digest, "" if path == record else str(len(blob))))
            with record.open("w", encoding="utf-8", newline="") as stream:
                csv.writer(stream, lineterminator="\n").writerows(sorted(rows))
            wheel["installedFiles"] = len(installed)
            wheel["installedLicenseFiles"] = [wheel_destination(item, name) for item in wheel["licenseMembers"]]
    pth = "python314.zip\n.\nLib/site-packages\n..\n../backend\nimport site\n"
    (stage / "runtime/python314._pth").write_text(pth, encoding="utf-8", newline="\n")
    shutil.copy2(locked_path, stage / "runtime/requirements-windows.lock")
    if any(w["source"] for w in wheels.values()):
        source_dir = stage / "runtime/sources"
        source_dir.mkdir()
        shutil.copy2(proxy_sdist, source_dir / "proxy_tools-0.1.0.tar.gz")
    return {"pythonExePEMachine": "AMD64 (0x8664)", "searchPathFile": "runtime/python314._pth", "searchPathEntries": pth.splitlines(),
            "wheelInstaller": "Direct offline PEP 427 scheme installation; installed RECORD paths/hashes regenerated; original wheel RECORD files preserved.",
            "entryPoints": "No generated console EXE wrappers. Application launchers call bundled python.exe/pythonw.exe with run_arkon.py.",
            "licensePreservation": "All supplied wheel members retained, including license/notice files. CPython LICENSE.txt retained. proxy_tools original sdist retained."}


def function_parameters(source, name):
    tree = ast.parse(source)
    function = next((n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name), None)
    if function is None:
        raise ValueError(f"Expected native dependency function missing: {name}")
    return {arg.arg for arg in function.args.args + function.args.kwonlyargs}


def native_contracts(root, wheels):
    with zipfile.ZipFile(wheels["nicegui"]["path"]) as archive:
        parameters = function_parameters(archive.read("nicegui/ui_run.py").decode(), "run")
        config = archive.read("nicegui/native/native_config.py").decode()
        app = archive.read("nicegui/app/app.py").decode()
    launcher = (root / "run_arkon.py").read_text(encoding="utf-8")
    tree = ast.parse(launcher)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id == "ui" and n.func.attr == "run"]
    if len(calls) != 1:
        raise ValueError("Native launcher must have one inspectable ui.run call.")
    keywords = {n.arg for n in calls[0].keywords if n.arg}
    if not keywords <= parameters:
        raise ValueError("Launcher ui.run arguments not declared by pinned NiceGUI: " + ", ".join(sorted(keywords - parameters)))
    for field in ("window_args", "settings", "start_args"):
        if field not in config:
            raise ValueError(f"Pinned NiceGUI native config has no {field}.")
    if "self.native = NativeConfig()" not in app:
        raise ValueError("Pinned NiceGUI app native configuration contract changed.")
    with zipfile.ZipFile(wheels["pywebview"]["path"]) as archive:
        webview = archive.read("webview/__init__.py").decode()
        if "ALLOW_DOWNLOADS" not in webview or "min_size" not in function_parameters(webview, "create_window"):
            raise ValueError("Pinned pywebview download/window contract changed.")
        if "gui" not in function_parameters(webview, "start"):
            raise ValueError("Pinned pywebview renderer selection contract changed.")
    for name in ("START_ARKON.cmd", "START_BROWSER.cmd"):
        content = (root / name).read_text(encoding="utf-8")
        if 'runtime\\python.exe' not in content:
            raise ValueError(f"Launcher does not use bundled runtime: {name}")
        if "-X utf8" not in content:
            raise ValueError(f"Embedded runtime launcher must explicitly enable UTF-8: {name}")
    renderer_selected = any(isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and node.value.value == "edgechromium"
                            and any(isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and target.slice.value == "gui"
                                    and isinstance(target.value, ast.Attribute) and target.value.attr == "start_args" for target in node.targets)
                            for node in ast.walk(tree))
    return {"method": "Static AST/source inspection of the exact pinned wheels and current launcher; no Windows process was executed.",
            "niceguiVersion": wheels["nicegui"]["version"], "pywebviewVersion": wheels["pywebview"]["version"],
            "uiRunKeywordsVerified": sorted(keywords), "nativeConfigurationFieldsVerified": ["window_args", "settings", "start_args"],
            "downloadSettingVerified": "ALLOW_DOWNLOADS", "minimumSizeArgumentVerified": "min_size",
            "launchersUseBundledPython": True, "launchersEnableUtf8": True, "edgeChromiumRendererExplicitlySelected": renderer_selected,
            "windowsExecutionValidated": False,
            "externalPrerequisites": ["Windows x64", "Microsoft Edge WebView2 Runtime for the native window", "Windows .NET runtime/framework required by pinned pythonnet/pywebview; not bundled"],
            "browserAlternative": "START_BROWSER.cmd uses the same local API/UI in an installed modern browser."}


def project_version(root):
    for node in ast.parse((root / "backend/arkon/__init__.py").read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "__version__" for target in node.targets) and isinstance(node.value, ast.Constant):
            return str(node.value.value)
    raise ValueError("Application version was not found.")


def project_digest(stage):
    digest = hashlib.sha256()
    for path in sorted(stage.rglob("*")):
        relative = path.relative_to(stage).as_posix()
        if path.is_file() and not relative.startswith("runtime/") and relative not in {"docs/" + PROVENANCE, "docs/" + SBOM, MARKER}:
            digest.update(relative.encode() + b"\0" + file_sha(path).encode() + b"\n")
    return digest.hexdigest()


def make_documents(root, stage, locked_path, wheels, ignored, copied, installation, contracts, timestamp):
    version = project_version(root)
    materials = []
    components = [{"type": "application", "bom-ref": "pkg:generic/cpython@" + PYTHON_VERSION + "?arch=amd64&os=windows", "name": "CPython embeddable runtime", "version": PYTHON_VERSION,
                   "hashes": [{"alg": "SHA-256", "content": PYTHON_SHA256}],
                   "externalReferences": [{"type": "distribution", "url": PYTHON_URL}],
                   "licenses": [{"license": {"name": "Python and bundled third-party licenses: runtime/LICENSE.txt"}}]}]
    for name, wheel in wheels.items():
        material = {k: wheel[k] for k in ("name", "displayName", "version", "sha256", "size", "tags", "requiresPython", "requiresDist", "licenseExpression", "licenseField", "licenseClassifiers", "recordVerifiedFiles", "installedFiles", "installedLicenseFiles")}
        material.update(filename=wheel["path"].name, verification="lock SHA-256" if not wheel["source"] else "lock-verified sdist plus byte-identical pure Python payload", source=wheel["source"])
        materials.append(material)
        ref = "pkg:pypi/" + name + "@" + quote(wheel["version"], safe="")
        component = {"type": "library", "bom-ref": ref, "purl": ref, "name": name, "version": wheel["version"],
                     "hashes": [{"alg": "SHA-256", "content": wheel["sha256"]}],
                     "externalReferences": [{"type": "distribution", "url": "https://pypi.org/project/" + name + "/" + wheel["version"] + "/"}],
                     "properties": [{"name": "arkon:wheelFilename", "value": wheel["path"].name}, {"name": "arkon:licenseFiles", "value": json.dumps(wheel["installedLicenseFiles"])}, {"name": "arkon:artifactVerification", "value": material["verification"]}]}
        if wheel["licenseExpression"]:
            component["licenses"] = [{"expression": wheel["licenseExpression"]}]
        elif wheel["licenseField"]:
            component["licenses"] = [{"license": {"name": wheel["licenseField"].splitlines()[0][:250]}}]
        if wheel["source"]:
            component["properties"].append({"name": "arkon:upstreamLicenseMetadataNote", "value": wheel["source"]["licenseMetadataNote"]})
            component["externalReferences"].append({"type": "source-distribution", "url": wheel["source"]["url"], "hashes": [{"alg": "SHA-256", "content": wheel["source"]["sha256"]}]})
        components.append(component)
    app_ref = "pkg:generic/arkon-desktop@" + version
    digest = project_digest(stage)
    provenance = {"schemaVersion": "1.0", "application": {"name": "ARKON Desktop", "version": version, "projectContentSha256": digest},
        "assembledAt": timestamp, "target": {"os": "Windows", "architecture": "x64", "python": PYTHON_VERSION},
        "runtime": {"filename": "python-3.14.10-embed-amd64.zip", "url": PYTHON_URL, "sha256": PYTHON_SHA256, "expectedHashMatched": True, "signatureValidation": "Not performed in this build environment."},
        "lock": {"sourcePath": "requirements-windows.lock", "bundledPath": "runtime/requirements-windows.lock", "sha256": file_sha(locked_path), "packages": len(wheels)},
        "installation": installation, "projectCopy": copied, "ignoredArtifacts": ignored, "packages": materials,
        "nativeContractReview": contracts,
        "validationBoundaries": ["Archive hashes, wheel tags, RECORD hashes, extraction paths and local source equivalence were validated.", "This is an assembled Windows portable directory, not a claim of successful Windows native execution.", "WebView2 and Windows .NET are host prerequisites; no system component installer or code signing was run."]}
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + str(uuid5(NAMESPACE_URL, PYTHON_SHA256 + digest + "".join(item["sha256"] for item in materials))), "version": 1,
        "metadata": {"timestamp": timestamp, "tools": {"components": [{"type": "application", "name": "ARKON portable assembler", "version": "1.0"}]},
            "component": {"type": "application", "bom-ref": app_ref, "name": "ARKON Desktop", "version": version, "purl": app_ref},
            "properties": [{"name": "arkon:scope", "value": "Bundled CPython and Python distributions. Browser/OS/.NET/WebView2 host components and wheel-internal third-party JavaScript are not independently enumerated."}, {"name": "arkon:windowsExecutionValidated", "value": "false"}]},
        "components": components, "dependencies": [{"ref": app_ref, "dependsOn": [component["bom-ref"] for component in components]}]}
    for filename, value in ((PROVENANCE, provenance), (SBOM, bom)):
        payload = json.dumps(value, ensure_ascii=False, indent=2) + "\n"
        for base in (root, stage):
            (base / "docs").mkdir(exist_ok=True)
            (base / "docs" / filename).write_text(payload, encoding="utf-8")
    return provenance, bom


def write_zip(stage, output, epoch):
    if output.exists():
        raise ValueError("ZIP output already exists; choose a new explicit filename.")
    output.parent.mkdir(parents=True, exist_ok=True)
    date_tuple = datetime.fromtimestamp(epoch, timezone.utc).timetuple()[:6]
    if not 1980 <= date_tuple[0] <= 2107:
        raise ValueError("ZIP timestamp must fall within 1980–2107.")
    temporary = output.with_name(output.name + ".partial")
    if temporary.exists():
        raise ValueError("ZIP partial file already exists.")
    try:
        with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as archive:
            for path in sorted(stage.rglob("*")):
                if path.is_file():
                    info = zipfile.ZipInfo(stage.name + "/" + path.relative_to(stage).as_posix(), date_time=date_tuple)
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.external_attr = (stat.S_IFREG | 0o644) << 16
                    archive.writestr(info, path.read_bytes())
        temporary.replace(output)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return {"path": str(output), "bytes": output.stat().st_size, "sha256": file_sha(output)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--project", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--python-embed", type=Path, required=True)
    parser.add_argument("--wheels", type=Path, required=True)
    parser.add_argument("--lock", type=Path)
    parser.add_argument("--proxy-sdist", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--replace", action="store_true", help="Replace only an existing marked assembly stage.")
    parser.add_argument("--zip", type=Path, help="Optional new ZIP filename; never overwrites an existing ZIP.")
    parser.add_argument("--source-date-epoch", type=int, default=int(os.environ.get("SOURCE_DATE_EPOCH", "0")) or None)
    args = parser.parse_args()
    root, output = args.project.resolve(), args.output.resolve()
    default_lock = root / "requirements-windows.lock"
    if not default_lock.is_file():
        default_lock = root / "review/requirements-windows.lock"
    if not default_lock.is_file():
        default_lock = root / "runtime/requirements-windows.lock"
    locked_path = (args.lock or default_lock).resolve()
    if root == output or root in output.parents or output in root.parents:
        raise ValueError("Stage must be outside the source project and cannot be its parent.")
    if args.zip:
        zip_output = args.zip.resolve()
        if zip_output == output or output in zip_output.parents:
            raise ValueError("ZIP output must be outside the staged directory.")
        if zip_output.exists() or zip_output.with_name(zip_output.name + ".partial").exists():
            raise ValueError("ZIP output or its partial file already exists; choose a new filename.")
    if output.exists() and (not args.replace or not (output / MARKER).is_file()):
        raise ValueError("Existing output is not replaceable; use --replace only for a marked assembly stage.")
    if output.exists():
        marker = json.loads((output / MARKER).read_text(encoding="utf-8"))
        if marker.get("assembler") != "ARKON portable assembler":
            raise ValueError("Output marker does not belong to this assembler.")
    if file_sha(args.python_embed) != PYTHON_SHA256:
        raise ValueError("Embedded Python SHA-256 does not match the pinned official release input.")
    locked = read_lock(locked_path)
    wheels, ignored = select_wheels(args.wheels.resolve(), locked, args.proxy_sdist.resolve())
    contracts = native_contracts(root, wheels)
    epoch = args.source_date_epoch or int(datetime.now(timezone.utc).timestamp())
    timestamp = datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace("+00:00", "Z")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=".arkon-assembly-", dir=output.parent))
    stage = temporary / output.name
    stage.mkdir()
    backup = None
    try:
        copied = copy_project(root, stage)
        installation = install_runtime(stage, args.python_embed, wheels, locked_path, args.proxy_sdist)
        provenance, bom = make_documents(root, stage, locked_path, wheels, ignored, copied, installation, contracts, timestamp)
        (stage / MARKER).write_text(json.dumps({"assembler": "ARKON portable assembler", "version": "1.0", "assembledAt": timestamp}, indent=2) + "\n", encoding="utf-8")
        if output.exists():
            backup = temporary / "previous-stage"
            output.replace(backup)
        stage.replace(output)
    except BaseException:
        if backup and backup.exists() and not output.exists():
            backup.replace(output)
        raise
    finally:
        shutil.rmtree(temporary)
    files = [path for path in output.rglob("*") if path.is_file()]
    result = {"stage": str(output), "packages": len(wheels), "sbomComponents": len(bom["components"]),
              "files": len(files), "bytes": sum(path.stat().st_size for path in files),
              "runtimeSha256": PYTHON_SHA256, "ignoredArtifacts": ignored, "windowsExecutionValidated": False,
              "provenance": str(root / "docs" / PROVENANCE), "sbom": str(root / "docs" / SBOM)}
    if args.zip:
        result["zip"] = write_zip(output, args.zip.resolve(), epoch)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, zipfile.BadZipFile, tarfile.TarError) as error:
        print("Packaging failed: " + str(error), file=sys.stderr)
        raise SystemExit(2)
