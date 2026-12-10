#!/usr/bin/env python3
"""Tekshirilgan Windows runtime arxividan oflayn portable ZIP yig‘adi."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import zipfile
import zlib

PACKAGE_ROOT = "ARKON_Desktop"
LOCK = "requirements-windows.lock"
REBUILD_MANIFEST = "docs/WINDOWS_PORTABLE_REBUILD.json"
VERSION_FILE = "backend/arkon/__init__.py"
RUNTIME_DOCS = {"docs/WINDOWS_RUNTIME_PROVENANCE.json", "docs/SBOM.cdx.json"}
REQUIRED_RUNTIME_FILES = RUNTIME_DOCS | {
    "runtime/python.exe", "runtime/pythonw.exe", "runtime/python314.dll",
    "runtime/python314.zip", "runtime/python314._pth", "runtime/LICENSE.txt", f"runtime/{LOCK}",
}
APP_FILES = {
    "START_ARKON.cmd", "START_BROWSER.cmd", "run_arkon.py", "index.html", LOCK,
    VERSION_FILE, "docs/check-catalog.json", "trust/README.md",
    "assets/fonts/Apache-2.0.txt", "assets/fonts/OpenSans-LICENSE.txt",
    "assets/fonts/Inter-LICENSE.txt", "assets/fonts/JetBrainsMono-LICENSE.txt", "assets/fonts/Rajdhani-LICENSE.txt",
    "assets/fonts/OpenSans-Bold.ttf", "assets/fonts/OpenSans-Regular.ttf",
    "assets/fonts/OpenSans-Bold.woff", "assets/fonts/OpenSans-Regular.woff",
    "assets/fonts/OpenSans-Semibold.woff",
}
WINDOWS_DEVICES = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
    f"{prefix}{digit}" for prefix in ("COM", "LPT") for digit in "123456789¹²³"
}
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_MEMBER_BYTES = 256 * 1024 * 1024
MAX_EXPANDED_BYTES = 1024 * 1024 * 1024
MAX_MEMBERS = 16384
MAX_APP_BYTES = 64 * 1024 * 1024
ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)


def checked_parts(name: str) -> tuple[str, ...]:
    parts = tuple(name.removesuffix("/").split("/"))
    if len(name.encode("utf-16-le")) > 480 or any(
        part in {"", ".", ".."} or part.endswith((" ", "."))
        or re.search(r'[\\<>:"|?*\x00-\x1f]', part)
        or part.split(".", 1)[0].rstrip(" ").upper() in WINDOWS_DEVICES
        for part in parts
    ):
        raise ValueError(f"Windows arxiv yo‘li yaroqsiz: {name[:160]!r}")
    return parts


def runtime_members(archive: zipfile.ZipFile) -> dict[str, zipfile.ZipInfo]:
    members = archive.infolist()
    if len(members) > MAX_MEMBERS or sum(item.file_size for item in members) > MAX_EXPANDED_BYTES:
        raise ValueError("Runtime arxiv hajmi yoki fayl soni chegaradan oshdi.")
    # Directory prefixes count too: Windows treats runtime/Lib and runtime/lib as one path.
    paths: dict[str, tuple[str, bool]] = {}
    entries: set[str] = set()
    copied = {}
    for member in members:
        name = member.orig_filename
        parts = checked_parts(name)
        directory = member.is_dir()
        mode = stat.S_IFMT(member.external_attr >> 16)
        if parts[0] != PACKAGE_ROOT or (len(parts) == 1 and not directory):
            raise ValueError(f"Runtime arxiv ildizi {PACKAGE_ROOT} bo‘lishi kerak: {name}")
        if mode not in {0, stat.S_IFDIR if directory else stat.S_IFREG}:
            raise ValueError(f"Runtime arxiv a’zosi oddiy fayl yoki katalog emas: {name}")
        if member.flag_bits & 1 or member.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
            raise ValueError(f"Runtime arxiv a’zosi uchun ZIP formati qo‘llanmaydi: {name}")
        if member.file_size > MAX_MEMBER_BYTES:
            raise ValueError(f"Runtime arxiv fayli hajm chegarasidan oshdi: {name}")
        normalized = "/".join(parts).casefold()
        if normalized in entries:
            raise ValueError(f"Runtime arxiv yo‘li takrorlangan: {name}")
        entries.add(normalized)
        for depth in range(1, len(parts) + 1):
            prefix = "/".join(parts[:depth])
            path = (prefix, depth < len(parts) or directory)
            if paths.setdefault(prefix.casefold(), path) != path:
                raise ValueError(f"Runtime arxiv yo‘llari Windowsda to‘qnashadi: {name}")
        relative = "/".join(parts[1:])
        if not directory and (relative.startswith("runtime/") or relative in RUNTIME_DOCS):
            copied[relative] = member
    if missing := REQUIRED_RUNTIME_FILES - copied.keys():
        raise ValueError("Runtime arxivda majburiy fayllar yetishmaydi: " + ", ".join(sorted(missing)))
    return copied


def source_path(root: Path, relative: str, *, directory: bool = False) -> Path:
    parts = checked_parts(f"{PACKAGE_ROOT}/{relative}")[1:]
    path = root
    for index, part in enumerate(parts):
        path /= part
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or (
            getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError(f"Manba yo‘lida havola ishlatilgan: {relative}")
        is_expected = stat.S_ISDIR if directory or index < len(parts) - 1 else stat.S_ISREG
        if not is_expected(metadata.st_mode):
            raise ValueError(f"Manba yo‘li turi yaroqsiz: {relative}")
    return path


def app_files(root: Path) -> dict[str, bytes]:
    backend = source_path(root, "backend/arkon", directory=True)
    names = APP_FILES | {path.relative_to(root).as_posix() for path in backend.glob("*.py")}
    # The built-in baselines (SET-10) are data files read at run time; a package without them would silently offer no baseline.
    baselines = {path.relative_to(root).as_posix() for path in source_path(root, "baselines", directory=True).glob("*.json")}
    if not baselines:
        raise ValueError("Manba katalogida «baselines/*.json» topilmadi: paketda andoza siyosatlari bo‘lishi shart.")
    names |= baselines
    contents = {}
    total = 0
    for name in sorted(names):
        path = source_path(root, name)
        with path.open("rb") as stream:
            content = stream.read(MAX_APP_BYTES - total + 1)
        total += len(content)
        if total > MAX_APP_BYTES:
            raise ValueError("Dastur manba fayllari hajm chegarasidan oshdi.")
        contents[name] = content
    return contents


def rebuild_manifest(app: dict[str, bytes], runtime_sha: str) -> bytes:
    application = hashlib.sha256()
    for name, content in sorted(app.items()):
        digest = hashlib.sha256(content).hexdigest()
        application.update(f"{name}\0{digest}\n".encode("utf-8"))
    manifest = {
        "schemaVersion": 1,
        "applicationVersion": application_version(app[VERSION_FILE]),
        "runtimeArchiveSha256": runtime_sha,
        "runtimeLockSha256": hashlib.sha256(app[LOCK]).hexdigest(),
        "applicationContentSha256": application.hexdigest(),
        "applicationFiles": sorted(app),
        "inheritedRuntimeDocuments": sorted(RUNTIME_DOCS),
    }
    return (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def application_version(source: bytes) -> str:
    for node in ast.parse(source, filename=VERSION_FILE).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__version__" for target in node.targets
        ) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            return node.value.value
    raise ValueError(f"{VERSION_FILE} ichida dastur versiyasi topilmadi.")


def write_zip(output: Path, source: zipfile.ZipFile, inherited: dict[str, zipfile.ZipInfo],
              app: dict[str, bytes]) -> tuple[int, str]:
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".arkon-rebuild-", dir=output.parent) as temporary:
        staged = Path(temporary) / "release.zip"
        with zipfile.ZipFile(staged, "w") as archive:
            for name in sorted(app.keys() | inherited.keys()):
                member = zipfile.ZipInfo(f"{PACKAGE_ROOT}/{name}", date_time=ZIP_TIMESTAMP)
                member.create_system = 3
                member.external_attr = (stat.S_IFREG | 0o644) << 16
                content = app[name] if name in app else source.read(inherited[name])
                archive.writestr(member, content, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
        size = staged.stat().st_size
        with staged.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        # Windows rename and POSIX hard link both fail if a concurrent build published first.
        if os.name == "nt":
            staged.rename(output)
        else:
            os.link(staged, output)
    return size, digest


def rebuild(project: Path, runtime: Path, expected_sha: str, output: Path) -> dict:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha):
        raise ValueError("Runtime SHA-256 qiymati 64 ta o‘n oltilik belgidan iborat bo‘lishi kerak.")
    if output.exists() or output.is_symlink():
        raise ValueError(f"Chiqish fayli allaqachon mavjud: {output}")
    metadata = runtime.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_ARCHIVE_BYTES:
        raise ValueError("Runtime arxiv oddiy fayl bo‘lishi va hajm chegarasiga sig‘ishi kerak.")
    with runtime.open("rb") as stream:
        actual_sha = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual_sha != expected_sha.lower():
            raise ValueError("Runtime arxiv SHA-256 mos kelmadi.")
        stream.seek(0)
        with zipfile.ZipFile(stream) as source:
            inherited = runtime_members(source)
            app = app_files(project)
            if source.read(inherited[f"runtime/{LOCK}"]) != app[LOCK]:
                raise ValueError(f"Manba va runtime ichidagi {LOCK} mos kelmadi.")
            app[REBUILD_MANIFEST] = rebuild_manifest(app, actual_sha)
            size, digest = write_zip(output, source, inherited, app)
    return {"path": str(output), "files": len(inherited) + len(app), "sha256": digest,
            "bytes": size, "runtimeArchiveSha256": actual_sha}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=Path(__file__).resolve().parents[1],
                        help="ARKON Desktop manba katalogi.")
    parser.add_argument("--runtime-archive", type=Path, required=True, help="Asl Windows portable ZIP manzili.")
    parser.add_argument("--runtime-sha256", required=True, help="Manba manifestidagi ZIP uchun SHA-256.")
    parser.add_argument("--output", type=Path, required=True, help="Yangi portable ZIP manzili.")
    args = parser.parse_args()
    try:
        output = args.output.parent.resolve() / args.output.name
        result = rebuild(args.project.resolve(), args.runtime_archive, args.runtime_sha256, output)
    except zlib.error as error:
        print(f"Portable ZIP yig‘ilmadi: runtime arxivining siqilgan ma’lumoti buzilgan. {error}", file=sys.stderr)
        return 2
    except (ValueError, OSError, SyntaxError, zipfile.BadZipFile) as error:
        print(f"Portable ZIP yig‘ilmadi: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
