"""SEC-13 / SEC-14 / SEC-04: signed software update packages, a controlled apply and the return to the previous trusted version.

A package (``.arksw``) is a ZIP with ``manifest.json``, ``manifest.sig`` (Ed25519 over the exact manifest bytes) and the new files under
``payload/``. The public key is pinned by the operator in ``trust/software-public.pem``; the private key never ships with the product.

The life of an update, each step refusing on doubt and leaving the running version alone:

1. ``stage``    verify the signature, the schema, every file hash, the version rules and the allowed paths; keep the package. Nothing is installed.
2. ``apply``    at the next start, before the application code is imported: verify again, copy every file that will change into ``previous/``,
                write a journal, replace the files one by one, check the result. Any failure or crash restores the previous files.
3. ``confirm``  the first start that reaches «application is serving» confirms the new version. A start that never confirms is rolled back
                by the next start.
4. ``rollback`` the operator (or the failed first start) puts the saved files back.

This module changes application files only. It never touches the encrypted database, the vault, the master key or ``trust/``.
Windows note: replacing files is done at launcher start, before the code is imported, because loaded extension modules cannot be replaced."""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidSignature

from . import __version__
from .knowledge import _public_key, _signature, _version, build_archive

FORMAT = "arkon-software-update-1"
PRODUCT = "ARKON Desktop"
PLATFORMS = {"any", "windows", "linux"}
MAX_PACKAGE = 64 * 1024 * 1024
MAX_EXPANDED = 128 * 1024 * 1024
MAX_FILES = 2000
MAX_FILE = 16 * 1024 * 1024
MAX_HISTORY = 50
VERSION_FILE = "backend/arkon/__init__.py"
EXACT_PATHS = {"index.html", "run_arkon.py", "docs/check-catalog.json", VERSION_FILE}
_SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}")
_DEVICES = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {f"{prefix}{digit}" for prefix in ("COM", "LPT") for digit in "123456789"}


class UpdateError(ValueError):
    """A refusal with a message an administrator can read. The running version is unchanged."""


def checked_path(path) -> str:
    """The only places an update may write: the application's own code, its data files and fonts. Never ``trust/``, ``runtime/`` or user data."""
    if not isinstance(path, str) or len(path) > 200 or "\\" in path or path.startswith("/") or path != str(PurePosixPath(path)):
        raise UpdateError("Paket yo‘li noto‘g‘ri.")
    parts = path.split("/")
    for part in parts:
        if not _SEGMENT.fullmatch(part) or part.endswith(".") or part.split(".", 1)[0].upper() in _DEVICES:
            raise UpdateError("Paket yo‘li noto‘g‘ri.")
    allowed = (path in EXACT_PATHS
               or (len(parts) == 3 and parts[:2] == ["backend", "arkon"] and parts[2].endswith(".py"))
               or (len(parts) == 2 and parts[0] == "baselines" and parts[1].endswith(".json"))
               or (len(parts) == 3 and parts[:2] == ["assets", "fonts"]))
    if not allowed:
        raise UpdateError("Paket ruxsat etilmagan joyga yozmoqchi: " + path[:80])
    return path


def _unique_pairs(pairs):
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise UpdateError("Manifestda takroriy maydon bor.")
        seen.add(key)
    return dict(pairs)


def _utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def build_package(manifest_fields: dict, files: dict, private_key) -> bytes:
    """Issuer side (used by tools/offline_admin.py and by the tests with locally generated keys): sign and pack ``files`` {path: bytes}."""
    entries = [{"path": checked_path(path), "sha256": _sha(content), "size": len(content)} for path, content in sorted(files.items())]
    manifest = {"format": FORMAT, "product": PRODUCT, "platform": "any", "delete": [], "notes": "", **manifest_fields, "files": entries}
    manifest_bytes = json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    import base64
    signature = base64.b64encode(private_key.sign(manifest_bytes))
    members = [("manifest.json", manifest_bytes), ("manifest.sig", signature)]
    members += [("payload/" + path, content) for path, content in sorted(files.items())]
    return build_archive(members)


class SoftwareUpdater:
    def __init__(self, app_root, data_dir, public_key=None, current_version=None, platform=None):
        self.root = Path(app_root).resolve()
        self.directory = Path(data_dir).resolve() / "updates"
        self.current_version = current_version or __version__
        _version(self.current_version)
        self.platform = platform or ("windows" if os.name == "nt" else "linux")
        self._lock = threading.RLock()
        self._key = None
        if public_key not in (None, b"", ""):
            self._key = _public_key(public_key)
        self._state_path = self.directory / "state.json"
        self._journal_path = self.directory / "apply.journal"
        self._staged = self.directory / "staged"
        self._previous = self.directory / "previous"

    # ---- state -------------------------------------------------------------------------------------------------------------------

    def _load(self):
        try:
            state = json.loads(self._state_path.read_text("utf-8"))
            if isinstance(state, dict):
                return {"floor": 0, "pending": None, "applied": None, "lastFailure": None, "history": [], **state}
        except (OSError, ValueError):
            pass
        return {"floor": 0, "pending": None, "applied": None, "lastFailure": None, "history": []}

    def _write(self, path, content: bytes):
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".tmp")
        with open(temporary, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)

    def _save(self, state, event=None, detail=""):
        if event:
            state["history"] = (state["history"] + [{"at": _utc(), "event": event, "detail": str(detail)[:300],
                                                       "sequence": (state.get("applied") or state.get("pending") or {}).get("sequence")}])[-MAX_HISTORY:]
        self._write(self._state_path, json.dumps(state, ensure_ascii=False, indent=1).encode("utf-8"))

    def status(self):
        with self._lock:
            state = self._load()
            applied = state["applied"]
            return {"trustConfigured": self._key is not None, "currentVersion": self.current_version, "platform": self.platform,
                    "frozen": bool(getattr(sys, "frozen", False)),
                    "pending": copy.deepcopy(state["pending"]), "applied": copy.deepcopy(applied), "sequenceFloor": state["floor"],
                    "canRollback": bool(applied and applied.get("phase") in {"unconfirmed", "confirmed"} and self._previous.is_dir()),
                    "restartRequired": bool(state["pending"]) or bool(applied and applied.get("phase") == "unconfirmed"),
                    "lastFailure": state["lastFailure"], "history": state["history"][-10:]}

    # ---- verification ------------------------------------------------------------------------------------------------------------

    def verify_package(self, blob):
        """Everything that can be checked without installing. Raises ``UpdateError`` on the first problem; changes nothing."""
        if self._key is None:
            raise UpdateError("Dastur yangilanishi uchun ishonchli Ed25519 public key (trust/software-public.pem) sozlanmagan.")
        if not isinstance(blob, bytes) or not 1 <= len(blob) <= MAX_PACKAGE:
            raise UpdateError("Yangilanish paketi bo‘sh yoki 64 MiB dan katta.")
        try:
            archive = zipfile.ZipFile(io.BytesIO(blob))
        except zipfile.BadZipFile as exc:
            raise UpdateError("Yangilanish paketi ZIP sifatida o‘qilmadi.") from exc
        with archive:
            members = archive.infolist()
            names = [item.filename for item in members]
            if len(names) != len(set(names)) or len(names) > MAX_FILES + 2 or not {"manifest.json", "manifest.sig"} <= set(names):
                raise UpdateError("Paketda manifest.json va manifest.sig bo‘lishi, nomlar takrorlanmasligi kerak.")
            for member in members:
                if member.flag_bits & 1 or member.filename.endswith("/") or "\\" in member.filename or ((member.external_attr >> 16) & 0o170000) not in {0, 0o100000}:
                    raise UpdateError("Paketda shifrlangan, symlink yoki katalog yozuvi bo‘lishi mumkin emas.")
                if member.filename not in {"manifest.json", "manifest.sig"} and not member.filename.startswith("payload/"):
                    raise UpdateError("Paketda kutilmagan fayl bor.")
                if member.file_size > MAX_FILE:
                    raise UpdateError("Paket ichidagi fayl 16 MiB dan katta.")
            if sum(item.file_size for item in members) > MAX_EXPANDED:
                raise UpdateError("Ochilgan paket 128 MiB chegarasidan oshdi.")
            if archive.getinfo("manifest.json").file_size > 1024 * 1024 or archive.getinfo("manifest.sig").file_size > 1024:
                raise UpdateError("Manifest yoki imzo juda katta.")
            manifest_bytes, signature = archive.read("manifest.json"), archive.read("manifest.sig")
            try:
                self._key.verify(_signature(signature), manifest_bytes)
            except (InvalidSignature, ValueError) as exc:
                raise UpdateError("Imzo ishonchli kalit bilan mos kelmadi. Paket qabul qilinmadi.") from exc
            payload = {name[len("payload/"):]: archive.read(name) for name in names if name.startswith("payload/")}
        manifest = self._manifest(manifest_bytes, payload)
        return {"manifest": manifest, "payload": payload, "sha256": _sha(blob)}

    def _manifest(self, manifest_bytes, payload):
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"), object_pairs_hook=_unique_pairs)
        except (ValueError, UnicodeError) as exc:
            raise UpdateError("Manifest JSON sifatida o‘qilmadi.") from exc
        if not isinstance(manifest, dict) or manifest.get("format") != FORMAT or manifest.get("product") != PRODUCT:
            raise UpdateError("Manifest formati yoki mahsuloti mos emas.")
        try:
            version, minimum = _version(manifest.get("version")), _version(manifest.get("minimumVersion"))
            maximum = _version(manifest["maximumVersion"]) if manifest.get("maximumVersion") is not None else None
            current = _version(self.current_version)
        except (ValueError, TypeError) as exc:
            raise UpdateError("Versiya x.y.z formatida bo‘lishi kerak.") from exc
        sequence = manifest.get("sequence")
        if type(sequence) is not int or sequence < 1:
            raise UpdateError("Paket tartib raqami (sequence) musbat butun son bo‘lishi kerak.")
        if manifest.get("platform") not in PLATFORMS or manifest["platform"] not in {"any", self.platform}:
            raise UpdateError("Paket bu operatsion tizim uchun emas.")
        if not minimum <= current or (maximum is not None and current > maximum):
            raise UpdateError(f"Paket joriy versiya ({self.current_version}) uchun mo‘ljallanmagan.")
        if version <= current:
            raise UpdateError("Paket versiyasi joriy versiyadan yangi emas; eskirtirish (rollback) rad etildi.")
        if sequence <= self._load()["floor"]:
            raise UpdateError("Paket tartib raqami avval qo‘llangan yoki qaytarilgan paketdan yangi emas; takror rad etildi.")
        entries, deletes = manifest.get("files"), manifest.get("delete", [])
        if not isinstance(entries, list) or not entries or len(entries) > MAX_FILES or not isinstance(deletes, list) or len(deletes) > MAX_FILES:
            raise UpdateError("Manifest fayllar ro‘yxati noto‘g‘ri.")
        listed, folded = {}, set()
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {"path", "sha256", "size"}:
                raise UpdateError("Manifest fayl yozuvi noto‘g‘ri.")
            path = checked_path(entry["path"])
            if path.casefold() in folded:
                raise UpdateError("Manifestda takroriy fayl yo‘li bor.")
            folded.add(path.casefold())
            listed[path] = entry
        for path in deletes:
            path = checked_path(path)
            if path.casefold() in folded or path in {"run_arkon.py", VERSION_FILE, "index.html"}:
                raise UpdateError("O‘chiriladigan fayl yo‘li noto‘g‘ri.")
            folded.add(path.casefold())
        if set(payload) != set(listed):
            raise UpdateError("Paket ichidagi fayllar manifest bilan mos emas.")
        for path, entry in listed.items():
            content = payload[path]
            if type(entry["size"]) is not int or entry["size"] != len(content) or entry["sha256"] != _sha(content):
                raise UpdateError("Fayl xeshi yoki hajmi manifestga mos kelmadi: " + path)
            if path.endswith(".py"):
                try:
                    compile(content, path, "exec", dont_inherit=True)
                except (SyntaxError, ValueError) as exc:
                    raise UpdateError("Python fayli sintaksis xatosiga ega: " + path) from exc
        declared = payload.get(VERSION_FILE)
        if declared is None or ('__version__ = "%s"' % manifest["version"]).encode() not in declared:
            raise UpdateError("Paket versiya fayli manifestdagi versiya bilan mos emas.")
        return manifest

    # ---- stage -------------------------------------------------------------------------------------------------------------------

    def stage(self, blob):
        """Verify and keep the package for the next start. Installs nothing; a refused package leaves no trace except the error."""
        with self._lock:
            if getattr(sys, "frozen", False):
                raise UpdateError("Kompilyatsiya qilingan dastur joyida yangilanmaydi: yangi installerni ishga tushiring. Paket qabul qilinmadi.")
            package = self.verify_package(blob)
            manifest = package["manifest"]
            state = self._load()
            self._write(self._staged / "package.arksw", blob)
            state["pending"] = {"version": manifest["version"], "sequence": manifest["sequence"], "sha256": package["sha256"],
                                "fileCount": len(manifest["files"]), "deleteCount": len(manifest["delete"]) if "delete" in manifest else 0,
                                "stagedAt": _utc(), "notes": str(manifest.get("notes", ""))[:500]}
            self._save(state, "staged", manifest["version"])
            return self.status()

    def discard_staged(self):
        with self._lock:
            state = self._load()
            if state["pending"] is None:
                raise UpdateError("Kutayotgan yangilanish yo‘q.")
            shutil.rmtree(self._staged, ignore_errors=True)
            state["pending"] = None
            self._save(state, "discarded")
            return self.status()

    # ---- apply -------------------------------------------------------------------------------------------------------------------

    def _target(self, path):
        target = (self.root / path)
        # A symlink anywhere on the way would let a package write outside the application.
        probe = self.root
        for part in PurePosixPath(path).parts:
            probe = probe / part
            if probe.is_symlink():
                raise UpdateError("Dastur katalogida symlink bor: " + path)
        return target

    def apply(self, verify_tree=None):
        """Install the staged package, or restore everything and raise. ``verify_tree(root)`` is an extra check run after the files are in place."""
        with self._lock:
            state = self._load()
            if state["pending"] is None:
                raise UpdateError("Qo‘llanadigan yangilanish yo‘q.")
            staged = self._staged / "package.arksw"
            try:
                package = self.verify_package(staged.read_bytes())
            except (OSError, UpdateError) as exc:
                self._fail(state, "Saqlangan paket qayta tekshiruvdan o‘tmadi: " + str(exc))
                raise UpdateError("Saqlangan paket qayta tekshiruvdan o‘tmadi: " + str(exc)) from exc
            if package["sha256"] != state["pending"]["sha256"]:
                self._fail(state, "Saqlangan paket o‘zgargan.")
                raise UpdateError("Saqlangan paket o‘zgargan; qo‘llanmadi.")
            manifest, payload = package["manifest"], package["payload"]
            deletes = [checked_path(path) for path in manifest.get("delete", [])]
            paths = sorted(payload) + deletes
            try:
                shutil.rmtree(self._previous, ignore_errors=True)
                backup, added = {}, []
                for path in paths:
                    target = self._target(path)
                    if target.is_file():
                        content = target.read_bytes()
                        backup[path] = _sha(content)
                        self._write(self._previous / "files" / path, content)
                    elif target.exists():
                        raise UpdateError("Dastur yo‘li oddiy fayl emas: " + path)
                    else:
                        added.append(path)
                self._write(self._previous / "index.json", json.dumps({"backup": backup, "added": added, "version": self.current_version}).encode())
                self._write(self._journal_path, json.dumps({"phase": "applying", "sequence": manifest["sequence"], "paths": paths}).encode())
                for path in sorted(payload):
                    target = self._target(path)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    self._write(target, payload[path])
                for path in deletes:
                    self._target(path).unlink(missing_ok=True)
                for path in sorted(payload):
                    if _sha(self._target(path).read_bytes()) != _sha(payload[path]):
                        raise UpdateError("Yozilgan fayl tekshiruvdan o‘tmadi: " + path)
                if verify_tree is not None:
                    verify_tree(self.root)
            except BaseException as exc:
                try:
                    self._restore_previous()
                except (OSError, UpdateError) as restore_error:
                    self._fail(state, "Qaytarish ham muvaffaqiyatsiz: " + str(restore_error))
                    raise UpdateError("Yangilanish qo‘llanmadi va oldingi fayllarni tiklashda xato chiqdi. Zaxira papkasini qo‘lda tekshiring: " + str(restore_error)[:200]) from exc
                self._fail(state, str(exc) or type(exc).__name__)
                if isinstance(exc, UpdateError):
                    raise
                raise UpdateError("Yangilanish qo‘llanmadi, oldingi versiya tiklandi: " + (str(exc) or type(exc).__name__)[:200]) from exc
            state["applied"] = {"version": manifest["version"], "sequence": manifest["sequence"], "previousVersion": self.current_version,
                                "phase": "unconfirmed", "bootAttempts": 0, "appliedAt": _utc()}
            state["floor"], state["pending"], state["lastFailure"] = manifest["sequence"], None, None
            self._save(state, "applied", manifest["version"])
            self._journal_path.unlink(missing_ok=True)
            shutil.rmtree(self._staged, ignore_errors=True)
            return self.status()

    def _fail(self, state, reason):
        state["lastFailure"] = {"at": _utc(), "reason": str(reason)[:300], "sequence": (state.get("pending") or {}).get("sequence")}
        state["pending"] = None  # the sequence floor is NOT raised: a package that failed to apply may be staged again after the cause is fixed
        shutil.rmtree(self._staged, ignore_errors=True)
        self._save(state, "failed", reason)

    def _restore_previous(self):
        """Put every saved file back and remove files the update added. Idempotent, so a crash during it is finished by the next start."""
        index_path = self._previous / "index.json"
        try:
            index = json.loads(index_path.read_text("utf-8"))
        except (OSError, ValueError):
            self._journal_path.unlink(missing_ok=True)
            return False
        for path, digest in index["backup"].items():
            saved = self._previous / "files" / path
            content = saved.read_bytes()
            if _sha(content) != digest:
                raise UpdateError("Saqlangan eski fayl buzilgan: " + path)
            self._write(self._target(path), content)
        for path in index["added"]:
            self._target(path).unlink(missing_ok=True)
        for path in [*index["backup"], *index["added"]]:
            leftover = self._target(path)
            leftover.with_name(leftover.name + ".tmp").unlink(missing_ok=True)
        self._journal_path.unlink(missing_ok=True)
        return True

    # ---- start-up steps ----------------------------------------------------------------------------------------------------------

    def recover(self):
        """A start that finds an unfinished apply puts the previous files back before anything is imported."""
        with self._lock:
            if not self._journal_path.exists():
                return None
            restored = self._restore_previous()
            state = self._load()
            self._fail(state, "Yangilanish yarim qolgan edi; oldingi versiya tiklandi." if restored else "Yangilanish jurnali topildi, lekin zaxira yo‘q.")
            return {"action": "recovered"}

    def launcher_step(self, verify_tree=None):
        """Run first thing at start. Returns what happened so the launcher can say so; never raises for a bad update."""
        with self._lock:
            recovered = self.recover()
            if recovered:
                return recovered
            state = self._load()
            applied = state["applied"]
            if applied and applied.get("phase") == "unconfirmed":
                if applied.get("bootAttempts", 0) >= 1:
                    try:
                        self.rollback("Yangi versiya ishga tushmadi; oldingi versiyaga qaytarildi.")
                    except UpdateError as exc:
                        return {"action": "failed", "reason": str(exc)}
                    return {"action": "rolled_back"}
                applied["bootAttempts"] = 1
                self._save(state)
                return {"action": "none"}
            if state["pending"]:
                try:
                    self.apply(verify_tree=verify_tree)
                except UpdateError as exc:
                    return {"action": "failed", "reason": str(exc)}
                return {"action": "applied"}
            return {"action": "none"}

    def confirm_boot(self):
        """The new version reached «serving»: it becomes the trusted one. Called once the application started."""
        with self._lock:
            state = self._load()
            applied = state["applied"]
            if applied and applied.get("phase") == "unconfirmed":
                applied["phase"] = "confirmed"
                self._save(state, "confirmed", applied["version"])
                return True
            return False

    def rollback(self, reason="Administrator qaytardi."):
        """Put the files saved before the last apply back. The sequence floor stays, so the same package cannot be applied again."""
        with self._lock:
            state = self._load()
            applied = state["applied"]
            if not applied or applied.get("phase") not in {"unconfirmed", "confirmed"} or not (self._previous / "index.json").is_file():
                raise UpdateError("Qaytariladigan oldingi versiya yo‘q.")
            self._write(self._journal_path, json.dumps({"phase": "rolling-back", "sequence": applied["sequence"]}).encode())
            self._restore_previous()
            applied["phase"] = "rolled_back"
            applied["rolledBackAt"] = _utc()
            self._save(state, "rolled_back", reason)
            return self.status()


# ---- launcher ---------------------------------------------------------------------------------------------------------------------

def default_data_dir():
    """The same folder api.default_data_dir() gives (a test keeps the two equal); repeated here so the launcher need not import the application first."""
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "ARKON"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "arkon"


def smoke_import(root):
    """After the files are in place: can the new code at least be imported by a separate process? A failure restores the previous version."""
    backend = str(Path(root) / "backend")
    try:
        done = subprocess.run([sys.executable, "-B", "-s", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import arkon.api", backend],
                              capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise UpdateError("Yangi kodni import qilib sinab bo‘lmadi: " + str(exc)[:200]) from exc
    if done.returncode != 0:
        last = (done.stderr.strip().splitlines() or ["noma’lum xato"])[-1]
        raise UpdateError("Yangi kod import sinovidan o‘tmadi: " + last[:200])


def launcher_start(root, data_dir=None, verify_tree=smoke_import):
    """Called by run_arkon.py before the application is imported. Applies a staged update, finishes or undoes an interrupted one, and rolls back a
    new version that never confirmed its start. Returns the updater's outcome; a bad update never prevents the old version from starting."""
    if getattr(sys, "frozen", False):
        return {"action": "none", "reason": "frozen"}  # a PyInstaller bundle cannot be patched in place
    key = Path(root) / "trust" / "software-public.pem"
    updater = SoftwareUpdater(root, data_dir or default_data_dir(), key.read_bytes() if key.is_file() else None)
    outcome = updater.launcher_step(verify_tree=verify_tree)
    if outcome["action"] in {"applied", "rolled_back", "recovered", "failed"}:
        # Only this module and the package marker were imported; drop them (this running function keeps its own code) so the next import
        # reads the files now on disk instead of a stale copy of a module the update replaced.
        for name in [name for name in sys.modules if name == "arkon" or name.startswith("arkon.")]:
            del sys.modules[name]
        import importlib
        importlib.invalidate_caches()
    return outcome
