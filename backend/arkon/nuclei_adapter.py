"""Optional adapter for a locally installed Nuclei, limited to reviewed read-only templates (VUL-07, VUL-08).

What this module does and does not do:

* It never downloads, installs or updates anything. The executable is the one the operator configured in Settings
  as an absolute path together with its pinned SHA-256: ``PATH`` is never searched. The file is hashed before
  it is used and again right before every scan; a different hash, a missing file or a file that other users can
  write to is a plain "not usable" state, never a silent fallback.
* It runs only templates of the signed, reviewed catalogue of the pinned knowledge package. Every template is
  hashed and inspected again right before it is written to a private temporary directory, and the same
  read-only gate (``nuclei_templates``) that the package passed applies: GET/HEAD only, no body, raw request,
  payload, fuzzing, workflow, code, headless or JavaScript.
* Targets are the web services the audit itself confirmed on devices that are inside the approved scope; the
  caller supplies the addresses and a result is accepted only if its matched address is exactly the target.
* The scanner runs with a scrubbed environment (no proxy variables, no user configuration), a rate limit, a
  total timeout, bounded output, and is killed on cancel, pause, expiry or when it exceeds a limit.
* A match is an evidence-backed *candidate* (a template found its marker in a response). It is not a confirmed
  vulnerability, and nothing here sends anything beyond the template's own GET/HEAD requests.

The command line follows Nuclei 3.x. It has only been exercised against a fake executable in the tests; a real
binary has to be validated by the issuer in an isolated laboratory before the feature is relied on.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

from .nuclei_templates import FORBIDDEN_TAGS, NucleiCatalogue

NOT_INSTALLED = "Nuclei o‘rnatilmagan"
NOT_CONFIGURED = "Nuclei dasturining to‘liq yo‘li va SHA-256 xeshi Sozlamalarda belgilanmagan (PATH dan qidirilmaydi)"
MAX_BINARY_BYTES = 512 * 1024 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")
DEFAULTS = {"enabled": False, "rateLimit": 5, "concurrency": 2, "timeoutSeconds": 120, "requestTimeoutSeconds": 10,
            "binaryPath": "", "binarySha256": ""}
LIMITS = {"rateLimit": (1, 50), "concurrency": (1, 10), "timeoutSeconds": (10, 900), "requestTimeoutSeconds": (3, 60)}
MAX_TARGETS = 8
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
MAX_MATCHES = 200
VERSION_TIMEOUT = 10.0
_VERSION = re.compile(r"v?([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.]+)?)")
_TEMPLATE_ID = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
_SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}
_SECRET_LOOKING = re.compile(r"cookie|token|passw|secret|bearer|jwt|sessid|session|api[-_ ]?key", re.IGNORECASE)
REDACTED = "[yashirilgan]"


def _extracted_value(item) -> str:
    """One value a template extractor captured, shortened; a value that names a session, token or password is never stored."""
    text = str(item)[:200]
    return REDACTED if _SECRET_LOOKING.search(text) else text


def _binary_path(value) -> str:
    """The operator's absolute path of the executable; relative, empty-segment, ``..`` and control-character paths are refused."""
    if not isinstance(value, str) or len(value) > 1024 or not value.isprintable():
        raise ValueError("Nuclei dasturi yo‘li 1024 belgigacha bo‘lgan oddiy matn bo‘lishi kerak.")
    path = value.strip()
    if not path:
        return ""
    parts = re.split(r"[\\/]+", path)
    if not os.path.isabs(path) or ".." in parts or path != os.path.normpath(path) and os.name != "nt":
        raise ValueError("Nuclei dasturi yo‘li to‘liq (absolyut) bo‘lishi va «..» qismlarisiz yozilishi kerak.")
    return path


def validate_settings(value) -> dict:
    """Normalise the ``nuclei`` settings object; raises ValueError (Uzbek text) for anything outside the allowed ranges."""
    if value is None:
        return dict(DEFAULTS)
    if not isinstance(value, dict) or set(value) - set(DEFAULTS):
        raise ValueError("Nuclei sozlamalarida faqat enabled, rateLimit, concurrency, timeoutSeconds, requestTimeoutSeconds, binaryPath va binarySha256 bo‘lishi mumkin.")
    result = dict(DEFAULTS)
    result.update(value)
    if type(result["enabled"]) is not bool:
        raise ValueError("Nuclei enabled true yoki false bo‘lishi kerak.")
    for key, (low, high) in LIMITS.items():
        if type(result[key]) is not int or not low <= result[key] <= high:
            raise ValueError(f"Nuclei {key}: {low}–{high} oralig‘idagi butun son bo‘lishi kerak.")
    result["binaryPath"] = _binary_path(result["binaryPath"])
    digest = result["binarySha256"]
    if not isinstance(digest, str):
        raise ValueError("Nuclei SHA-256 xeshi matn bo‘lishi kerak.")
    digest = digest.strip().lower()
    if digest and _SHA256.fullmatch(digest) is None:
        raise ValueError("Nuclei SHA-256 xeshi 64 ta o‘n oltilik belgi bo‘lishi kerak.")
    if bool(result["binaryPath"]) != bool(digest):
        raise ValueError("Nuclei dasturining yo‘li va SHA-256 xeshi birga kiritiladi: xeshsiz yo‘l ishlatilmaydi.")
    result["binarySha256"] = digest
    return result


def _scrubbed_env(home: str) -> dict[str, str]:
    """A minimal environment: no proxy, no user configuration, all writable locations inside the private directory."""
    env = {"HOME": home, "USERPROFILE": home, "APPDATA": home, "LOCALAPPDATA": home, "TMP": home, "TEMP": home, "TMPDIR": home,
           "XDG_CONFIG_HOME": home, "XDG_CACHE_HOME": home, "XDG_DATA_HOME": home, "NO_COLOR": "1", "LANG": "C.UTF-8"}
    for name in ("SYSTEMROOT", "WINDIR", "COMSPEC", "SYSTEMDRIVE"):
        if name in os.environ:
            env[name] = os.environ[name]
    return env


def _private_directory() -> str:
    path = tempfile.mkdtemp(prefix="arkon-nuclei-")
    os.chmod(path, 0o700)
    return path


def file_sha256(path: str) -> str | None:
    """SHA-256 of a regular file, read in blocks; None when the file is missing, not a regular file or larger than the limit."""
    try:
        digest, size = hashlib.sha256(), 0
        with open(path, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    return digest.hexdigest()
                size += len(block)
                if size > MAX_BINARY_BYTES:
                    return None
                digest.update(block)
    except OSError:
        return None


def _writable_by_others(path: str) -> bool:
    """POSIX: the file, or its directory without the sticky bit, can be changed by users other than the owner and group."""
    if os.name == "nt":
        return False
    try:
        if os.stat(path).st_mode & stat.S_IWOTH:
            return True
        parent = os.stat(os.path.dirname(path)).st_mode
        return bool(parent & stat.S_IWOTH and not parent & stat.S_ISVTX)
    except OSError:
        return True


def _terminate(process: subprocess.Popen):
    try:
        if os.name == "nt":
            process.kill()
        else:
            import signal
            os.killpg(process.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        try:
            process.kill()
        except OSError:
            pass


def _spawn(command, env, cwd):
    options = {"stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "env": env, "cwd": cwd,
               "close_fds": True, "shell": False}
    if os.name == "nt":
        options["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        options["start_new_session"] = True
    return subprocess.Popen(command, **options)


def detect(binary_path: str = "", expected_sha256: str = "") -> dict:
    """Is the configured Nuclei present, unchanged and usable? Runs ``nuclei -version`` only; nothing is downloaded or searched for.

    The state is ``not_configured`` (no path/hash), ``not_installed`` (no regular file there), ``unsafe_path`` (other users can change it),
    ``hash_mismatch`` (the file is not the one that was pinned), ``unusable`` (it does not answer a version request) or ``ready``.
    """
    pinned = (expected_sha256 or "").strip().lower()
    base = {"installed": False, "path": None, "version": None, "sha256": None, "expectedSha256": pinned or None}
    if not binary_path or _SHA256.fullmatch(pinned) is None or not os.path.isabs(binary_path):
        return {**base, "state": "not_configured", "message": NOT_CONFIGURED + "."}
    path = os.path.realpath(binary_path)
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        return {**base, "path": binary_path, "state": "not_installed", "message": NOT_INSTALLED + ": belgilangan yo‘lda ishga tushiriladigan fayl yo‘q."}
    if _writable_by_others(path):
        return {**base, "path": binary_path, "state": "unsafe_path",
                "message": "Nuclei fayli yoki uning katalogini boshqa foydalanuvchilar o‘zgartira oladi; xavfsizlik uchun ishlatilmaydi."}
    actual = file_sha256(path)
    if actual is None or actual != pinned:
        return {**base, "path": binary_path, "sha256": actual, "state": "hash_mismatch",
                "message": "Nuclei fayli Sozlamalarda belgilangan SHA-256 xeshiga mos kelmaydi (almashtirilgan yoki boshqa versiya); ishlatilmaydi."}
    home = _private_directory()
    try:
        process = _spawn([path, "-version", "-duc", "-nc"], _scrubbed_env(home), home)
        timer = threading.Timer(VERSION_TIMEOUT, _terminate, args=(process,))
        timer.start()
        try:
            out, err = process.communicate()
        finally:
            timer.cancel()
        text = (out + err)[:4096].decode("utf-8", "replace")
        if process.returncode != 0:
            return {**base, "path": path, "sha256": actual, "state": "unusable",
                    "message": "Nuclei topildi, lekin versiya so‘roviga javob bermadi; ishlatilmaydi."}
        match = _VERSION.search(text)
        return {**base, "installed": True, "path": path, "sha256": actual, "version": match.group(1) if match else None, "state": "ready",
                "message": "Nuclei o‘rnatilgan va xeshi tasdiqlangan."}
    except OSError:
        return {**base, "path": path, "sha256": actual, "state": "unusable", "message": "Nuclei topildi, lekin ishga tushmadi; ishlatilmaydi."}
    finally:
        shutil.rmtree(home, ignore_errors=True)


def _target_host(url: str):
    """(scheme, address, port) of a matched URL, or None when it is not a plain http(s) URL of a literal IP."""
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or host is None or parts.username or parts.password:
        return None
    try:
        address = str(ipaddress.ip_address(host))
    except ValueError:
        return None
    return parts.scheme, address, port or (443 if parts.scheme == "https" else 80)


class NucleiRun:
    """Outcome of one scanner invocation."""

    def __init__(self):
        self.matches: list[dict] = []
        self.rejected = {"outOfScope": 0, "unknownTemplate": 0, "invalid": 0, "oversizeLines": 0}
        self.state = "complete"  # complete | timeout | cancelled | truncated | failed | unusable
        self.exit_code: int | None = None
        self.templates = 0
        self.targets = 0
        self.output_bytes = 0
        self.seconds = 0.0
        self.version: str | None = None

    @property
    def clean(self) -> bool:
        return self.state == "complete" and not any(self.rejected.values())


class NucleiSession:
    """Everything an audit needs to run Nuclei: settings, the pinned catalogue and the detected executable."""

    def __init__(self, settings, catalogue: NucleiCatalogue | None, provenance: dict | None = None, scores_for=None, detector=None):
        self.settings = validate_settings(settings)
        self.catalogue, self.provenance, self.scores_for = catalogue, provenance or {}, scores_for
        self._detector = detector or (lambda: detect(self.settings["binaryPath"], self.settings["binarySha256"]))
        self._binary: dict | None = None
        self._lock = threading.Lock()
        self._slot = threading.Semaphore(1)  # one scanner process at a time, so the configured rate limit is the audit's rate limit

    @property
    def enabled(self) -> bool:
        return self.settings["enabled"]

    def binary(self) -> dict:
        with self._lock:
            if self._binary is None:
                self._binary = self._detector()
            return self._binary

    def state(self, probe: bool = True) -> dict:
        """Status for the interface and the audit record; never starts a scan. ``probe=False`` does not run the executable when disabled."""
        templates = len(self.catalogue.templates) if self.catalogue else 0
        common = {"enabled": self.enabled, "templates": templates, "settings": dict(self.settings)}
        if not self.enabled and not probe:
            return {"state": "disabled", "message": "Nuclei o‘chirilgan.", "installed": None, "version": None, **common}
        binary = self.binary()
        if not binary["installed"]:
            state, message = binary["state"], binary["message"]
        elif self.catalogue is None or not templates:
            state, message = "no_catalogue", "Imzolangan paketda ko‘rib chiqilgan Nuclei shablonlari katalogi yo‘q."
        elif not self.enabled:
            state, message = "disabled", "Nuclei o‘rnatilgan, lekin o‘chirilgan (Sozlamalarda yoqiladi)."
        else:
            state, message = "ready", "Nuclei tayyor."
        return {"state": state, "message": message, "installed": binary["installed"], "version": binary.get("version"), **common}

    def usable(self) -> tuple[bool, str]:
        """(ready, reason) for an audit that has Nuclei enabled."""
        binary = self.binary()
        if not binary["installed"]:
            if binary.get("state") in {"hash_mismatch", "unsafe_path", "not_configured"}:
                return False, binary["message"] + " Bu ixtiyoriy tekshiruv; ilova uni yuklab olmaydi va o‘rnatmaydi."
            return False, NOT_INSTALLED + ". Bu ixtiyoriy tekshiruv; ilova uni yuklab olmaydi va o‘rnatmaydi."
        if self.catalogue is None or not self.catalogue.verified_templates():
            return False, "Imzolangan paketda ko‘rib chiqilgan va tekshiruvdan o‘tgan Nuclei shablonlari yo‘q."
        return True, ""

    # -- running ----------------------------------------------------------------------------------------------
    def scan(self, targets, alive, in_scope) -> NucleiRun:
        """Run the reviewed templates against ``targets`` ([(scheme, ip, port)]); ``alive()`` is polled and kills the scanner when False."""
        run = NucleiRun()
        binary = self.binary()
        templates = self.catalogue.verified_templates() if self.catalogue else []
        run.version = binary.get("version")
        wanted = []
        for scheme, ip, port in targets[:MAX_TARGETS]:
            if scheme in ("http", "https") and in_scope(ip) and isinstance(port, int) and 1 <= port <= 65535:
                wanted.append((scheme, str(ipaddress.ip_address(ip)), port))
        run.targets, run.templates = len(wanted), len(templates)
        if not binary["installed"] or not templates or not wanted:
            run.state = "unusable"
            return run
        by_id = {row["id"]: row for row in templates}
        while not self._slot.acquire(timeout=0.1):
            if not alive():
                run.state = "cancelled"
                return run
        if file_sha256(binary["path"]) != binary.get("expectedSha256"):
            # The file changed after it was approved (or between detection and this scan): it is not started.
            with self._lock:
                self._binary = None
            self._slot.release()
            run.state = "hash_mismatch"
            return run
        home = _private_directory()
        started = time.monotonic()
        try:
            directory = Path(home) / "templates"
            directory.mkdir(mode=0o700)
            for row in templates:
                path = directory / (row["id"] + ".yaml")
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(row["content"])
            config = Path(home) / "config.yaml"
            config.write_bytes(b"")
            settings = self.settings
            command = [binary["path"], "-t", str(directory), "-pt", "http", "-jsonl", "-silent", "-nc", "-duc", "-ni", "-config", str(config),
                       "-rl", str(settings["rateLimit"]), "-c", str(settings["concurrency"]), "-timeout", str(settings["requestTimeoutSeconds"]),
                       "-retries", "0", "-etags", ",".join(sorted(FORBIDDEN_TAGS))]
            for scheme, ip, port in wanted:
                host = f"[{ip}]" if ":" in ip else ip
                command += ["-u", f"{scheme}://{host}:{port}"]
            self._execute(run, command, _scrubbed_env(home), home, by_id, wanted, alive, settings["timeoutSeconds"])
        except OSError:
            run.state = "failed"
        finally:
            run.seconds = round(time.monotonic() - started, 2)
            shutil.rmtree(home, ignore_errors=True)
            self._slot.release()
        return run

    def _execute(self, run, command, env, cwd, by_id, wanted, alive, timeout):
        try:
            process = _spawn(command, env, cwd)
        except OSError:
            run.state = "failed"
            return
        stop = threading.Event()
        truncated = threading.Event()
        lines: list[bytes] = []

        def read_output():
            stream = process.stdout
            try:
                while not stop.is_set():
                    chunk = stream.readline(MAX_LINE_BYTES + 1)
                    if not chunk:
                        return
                    run.output_bytes += len(chunk)
                    if run.output_bytes > MAX_OUTPUT_BYTES:
                        truncated.set()
                        return
                    if len(chunk) > MAX_LINE_BYTES and not chunk.endswith(b"\n"):
                        run.rejected["oversizeLines"] += 1
                        while True:  # drop the rest of the oversize line
                            rest = stream.readline(MAX_LINE_BYTES)
                            run.output_bytes += len(rest)
                            if not rest or rest.endswith(b"\n") or run.output_bytes > MAX_OUTPUT_BYTES:
                                break
                        continue
                    lines.append(chunk)
                    if len(lines) > 20000:
                        truncated.set()
                        return
            except (OSError, ValueError):
                return

        def drain_errors():
            try:
                while process.stderr.read(4096):
                    pass
            except (OSError, ValueError):
                return

        threads = [threading.Thread(target=read_output, daemon=True), threading.Thread(target=drain_errors, daemon=True)]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + timeout
        killed = False
        while process.poll() is None:
            if truncated.is_set():
                run.state = "truncated"
            elif not alive():
                run.state = "cancelled"
            elif time.monotonic() >= deadline:
                run.state = "timeout"
            else:
                time.sleep(0.05)
                continue
            _terminate(process)
            killed = True
            break
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _terminate(process)
        stop.set()
        for thread in threads:
            thread.join(timeout=2)
        for pipe in (process.stdout, process.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        run.exit_code = process.returncode
        if truncated.is_set() and run.state == "complete":
            run.state = "truncated"
        if not killed and run.state == "complete" and process.returncode != 0:
            run.state = "failed"
        self._parse(run, lines, by_id, wanted)

    def _parse(self, run, lines, by_id, wanted):
        allowed = {(scheme, ip, port) for scheme, ip, port in wanted}
        seen = set()
        for raw in lines:
            if len(run.matches) >= MAX_MATCHES:
                run.state = "truncated" if run.state == "complete" else run.state
                break
            try:
                row = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                run.rejected["invalid"] += 1
                continue
            if not isinstance(row, dict):
                run.rejected["invalid"] += 1
                continue
            template_id = row.get("template-id")
            if not isinstance(template_id, str) or _TEMPLATE_ID.fullmatch(template_id) is None:
                run.rejected["invalid"] += 1
                continue
            if template_id not in by_id:
                run.rejected["unknownTemplate"] += 1  # not one of the reviewed templates: never recorded
                continue
            matched = row.get("matched-at") if isinstance(row.get("matched-at"), str) else row.get("host")
            location = _target_host(matched) if isinstance(matched, str) and len(matched) <= 2048 else None
            if row.get("type") not in (None, "http") or location is None or location not in allowed or row.get("matcher-status") is False:
                run.rejected["outOfScope" if location is None or location not in allowed else "invalid"] += 1
                continue
            info = row.get("info") if isinstance(row.get("info"), dict) else {}
            severity = str(info.get("severity", "unknown")).lower()
            extracted = row.get("extracted-results") if isinstance(row.get("extracted-results"), list) else []
            template = by_id[template_id]
            key = (template_id, matched)
            if key in seen:
                continue
            seen.add(key)
            run.matches.append({
                "templateId": template_id, "name": template["name"], "severity": severity if severity in _SEVERITIES else "unknown",
                "cve": list(template["cve"]), "tags": list(template["tags"]), "matchedAt": matched[:512],
                "scheme": location[0], "port": location[2],
                "extracted": [_extracted_value(item) for item in extracted[:10] if isinstance(item, (str, int, float))],
                "templateSha256": template["sha256"], "reviewer": template["reviewer"], "reviewedAt": template["reviewedAt"],
                "timestamp": row.get("timestamp") if isinstance(row.get("timestamp"), str) and len(row["timestamp"]) <= 64 else None})
