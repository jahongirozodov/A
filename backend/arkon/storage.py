"""Local encrypted records, identities and immutable audit history.

Record bodies use AES-256-GCM. SQLite's schema/index metadata is not encrypted.
The master key is DPAPI user-protected on Windows; POSIX development hosts use
an owner-only key file. Keep the database and key together for normal use, or use
the separately password-encrypted portable backup format.
"""
from __future__ import annotations

import base64
import copy
import ctypes
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone, timedelta
from uuid import uuid4

from cryptography.exceptions import InvalidTag, InvalidKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from . import migrations, redaction
from .connection_methods import normalize_settings as normalize_connection_settings
from .inventory_identity import inventory_id, normalize_mac
from .network_profiles import (DEVICE_PROFILES, SNMP_EQUIPMENT_PROFILES, certificate_name, expected_model, local_ca_path, model_oid,
                               single_target_ip)

PBKDF_ROUNDS = 600_000
MAX_RECORD = 32 * 1024 * 1024
MAX_BACKUP = 128 * 1024 * 1024
BACKUP_MAGIC = b"ARKON-BACKUP-1\n"
SCHEMA_VERSION = 1
CHECKPOINT_SCHEMA = "arkon-log-checkpoint-1"
ROLES = {"admin", "auditor", "viewer"}
FINDING_STATES = {"discovered", "reviewed", "remediation", "retest", "resolved",
                  "false_positive", "risk_accepted", "reappeared", "insufficient_evidence"}
SECRET_FIELDS = {"password", "privateKey", "privateKeyPassword", "privateKeyPassphrase", "authKey", "privKey",
                 "authPassword", "privPassword", "community", "token", "clientKey", "clientKeyPassword"}
# riskasset / mitigation / reassessment (RISK-03/05/06/16) are workflow-layer records: they sit next to the finding workflow and are never part of an audit snapshot.
# policyversion (SET-09), exception (SET-12) and legalhold (SET-19) are workflow-layer records of the same kind: they never become part of an audit snapshot.
# asset (SET-17) holds the organisation's report logo; like the others it is encrypted and part of the portable backup.
# assetprofile (LAN-06) holds the owner and location an operator wrote on one inventory card; it is workflow-layer, encrypted, in the portable backup, never in a snapshot.
# normversion (REP-13/14) keeps every saved version of the normative catalogue. reportcopy/reportblob/reportjob/reportapproval/reportexport (REP-01/16/20)
# keep the immutable copies of generated reports, the automatic-report outcome of an audit, and who approved or exported which version; none is part of a snapshot.
COLLECTIONS = {"settings", "runs", "vault", "users", "workflow", "riskasset", "mitigation", "reassessment", "policyversion", "exception", "legalhold", "asset",
               "assetprofile", "normversion", "reportcopy", "reportblob", "reportjob", "reportapproval", "reportexport"}
COMPOSITE_COLLECTIONS = {"workflow", "riskasset", "mitigation", "reassessment"}
# A Domain Admin password that is not saved to the vault (the default) is kept in memory only, for at most this long.
SESSION_SECRET_SECONDS = 3600
DEFAULT_SETTINGS = {
    "organization": "", "scope": "", "ports": [22, 80, 443, 445, 3389, 5985, 5986],
    "timeoutMs": 1500, "concurrency": 16, "maxHosts": 4096, "exclude": [],
    "animationEnabled": True, "language": "uz", "theme": "system",
    "notifications": {"auditFinished": True, "highFindings": True, "licenseExpiry": True, "knowledgeStale": True},  # SET-01: toasts only, never the warning banners
    "networkInterface": None,  # SET-03: {"name", "address"} source of the audit's own connections; None = the OS route
    "reportTemplate": None,    # SET-17: see report_template.effective(); None = the defaults
    "retentionDays": 365,       # the audit period (kept for older clients); ``retention`` (SET-19) holds all three periods
    "retention": {"auditDays": 365, "evidenceDays": 365, "logDays": 730},
    "sessionMinutes": 30, "reportType": "technical",
    "knowledgeStaleDays": 30,  # VUL-19: a vulnerability base older than this is shown as stale (warning, never a silent block)
    "v2Permissions": [],       # VUL-16: written-permission records for V2 safe confirmation; changed only through add/revoke_v2_permission
}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _is_hex(value, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and all(char in "0123456789abcdef" for char in value)


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def backup_manifest(records, events, files) -> dict:
    """SEC-05: the content summary stored INSIDE the encrypted backup. Restore recomputes it from what it decrypted, so a backup that is
    cut, padded, reordered or half-written by a faulty tool is refused before any live data is touched. Unkeyed on purpose: the
    destination installation has another key, so the check must not depend on the source one."""
    chain = "0" * 64
    for event in events:
        chain = hashlib.sha256(chain.encode() + canonical(event)).hexdigest()
    return {"algorithm": "SHA-256", "records": len(records), "events": len(events),
            "recordsSha256": hashlib.sha256(canonical(records)).hexdigest(), "eventsChainSha256": chain,
            "files": [{"path": item["path"], "sha256": item["sha256"]} for item in files]}


def _date(value: str) -> datetime:
    result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("Vaqt UTC offset bilan berilishi kerak.")
    return result.astimezone(timezone.utc)


def _dpapi(data: bytes, protect: bool) -> bytes:
    """User-scoped Windows DPAPI; UI prompts and machine-wide keys are disabled."""
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    incoming = DATA_BLOB(len(data), buffer)
    outgoing = DATA_BLOB()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    if protect:
        fn = crypt.CryptProtectData
        fn.argtypes = [ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.c_void_p,
                       ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
        ok = fn(ctypes.byref(incoming), "ARKON local encryption key", None, None, None, 1, ctypes.byref(outgoing))
    else:
        fn = crypt.CryptUnprotectData
        fn.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
                       ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
        ok = fn(ctypes.byref(incoming), None, None, None, None, 1, ctypes.byref(outgoing))
    if not ok:
        raise OSError(ctypes.get_last_error(), "Windows DPAPI kalitni ocholmadi.")
    try:
        return ctypes.string_at(outgoing.pbData, outgoing.cbData)
    finally:
        kernel.LocalFree(outgoing.pbData)


def _load_key(directory: Path) -> bytes:
    key_path = directory / "master.key"
    if not key_path.exists():
        if (directory / "arkon.sqlite3").exists():
            raise RuntimeError("Ma’lumotlar kaliti topilmadi. Asl master.key yoki shifrlangan zaxira kerak.")
        key = secrets.token_bytes(32)
        packed = b"DPAPI1\n" + _dpapi(key, True) if os.name == "nt" else b"POSIX1\n" + key
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(packed)
            stream.flush()
            os.fsync(stream.fileno())
        return key
    packed = key_path.read_bytes()
    if packed.startswith(b"DPAPI1\n") and os.name == "nt":
        key = _dpapi(packed[7:], False)
    elif packed.startswith(b"POSIX1\n") and os.name != "nt":
        os.chmod(key_path, 0o600)
        key = packed[7:]
    else:
        raise RuntimeError("Kalit bu operatsion tizimga mos emas; portable zaxirani tiklang.")
    if len(key) != 32:
        raise RuntimeError("Shifrlash kaliti buzilgan.")
    return key


def _identifier(value, label="ID") -> str:
    value = str(value or "")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,180}", value):
        raise ValueError(f"{label} noto‘g‘ri.")
    return value


def _password(value: str):
    if not isinstance(value, str) or not 12 <= len(value) <= 1024:
        raise ValueError("Parol 12–1024 belgidan iborat bo‘lishi kerak.")


def _scope(value):
    from .scope import _tokens, _interval
    if not isinstance(value, (str, list)) or len(canonical(value)) > 16_384:
        raise ValueError("Credential scope noto‘g‘ri.")
    tokens = _tokens(value)
    if not tokens or len(tokens) > 256:
        raise ValueError("Credential uchun aniq IP/CIDR scope kerak.")
    for token in tokens:
        if _interval(token, usable_hosts=False) is None:
            raise ValueError("Credential scope’da hostname emas, IP/CIDR/oraliq kiriting.")
    return ", ".join(tokens)


def _inventory_scope_contains(address, scope, pinned_hostname=None):
    from .scope import _interval, _tokens

    target = ipaddress.ip_address(address)
    number = int(target)
    try:
        for token in _tokens(scope):
            interval = _interval(token)
            if interval is not None:
                version, first, last = interval
                if version == target.version and first <= number <= last:
                    return True
            elif isinstance(pinned_hostname, str) and pinned_hostname.rstrip(".").casefold() == token.rstrip(".").casefold():
                return True
    except (ValueError, TypeError):
        return False
    return False


def _public_user(user):
    return {key: user.get(key) for key in ("id", "username", "role", "disabled", "createdAt")}


class Store:
    def __init__(self, data_dir):
        self.directory = Path(data_dir).expanduser().resolve()
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name != "nt":
            os.chmod(self.directory, 0o700)
        self._key = _load_key(self.directory)
        self._cipher = AESGCM(self._key)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.directory / "arkon.sqlite3", check_same_thread=False)
        self._failures = {}
        self._session_secrets: dict[str, tuple[str, float, str]] = {}  # credential id -> (password, monotonic time, who entered it); never written to disk
        try:
            version = self._schema_version()
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            # SEC-04: a migration that was interrupted is settled first (accepted if it verifies, otherwise the copy taken before it is restored).
            if migrations.resume_pending(self, SCHEMA_VERSION):
                version = self._schema_version()
            if version == 0:
                if migrations.has_data(self._db):  # a database from before versioning: copy it first, then stamp it
                    migrations.take_snapshot(self, 0, SCHEMA_VERSION)
                self._initialize_schema()
            else:
                if version < SCHEMA_VERSION:
                    self._authenticate_database()  # the key must open the data before anything is copied or changed
                    migrations.migrate(self, version, SCHEMA_VERSION)
                self._authenticate_database()
            if os.name != "nt":
                os.chmod(self.directory / "arkon.sqlite3", 0o600)
            self._recover_restore()
        except BaseException:
            self._db.close()
            raise

    def _schema_version(self):
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if not 0 <= version <= SCHEMA_VERSION:
            raise RuntimeError(f"Baza sxemasi {version}. Bu ARKON versiyasi {SCHEMA_VERSION} gacha bo‘lgan sxemani ochadi.")
        return version

    def _authenticate_database(self):
        first = self._db.execute("SELECT collection,id,payload FROM records LIMIT 1").fetchone()
        if first:
            self._decode(*first)

    def verify_records(self):
        """Decrypt and authenticate every stored body (not just the first one). Returns the number checked; raises ``RuntimeError`` on the first bad one."""
        with self._lock:
            count = 0
            for collection, ident, payload in self._db.execute("SELECT collection,id,payload FROM records"):
                self._decode(collection, ident, payload)
                count += 1
            return count

    def _initialize_schema(self):
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            legacy = self._schema_version() == 0
            if legacy:
                self._db.execute("""
                    CREATE TABLE IF NOT EXISTS records (
                      collection TEXT NOT NULL, id TEXT NOT NULL, payload BLOB NOT NULL,
                      updated_at TEXT NOT NULL, PRIMARY KEY(collection,id))
                """)
                self._db.execute("""
                    CREATE TABLE IF NOT EXISTS events (
                      seq INTEGER PRIMARY KEY, payload BLOB NOT NULL, previous TEXT NOT NULL, digest TEXT NOT NULL)
                """)
            self._authenticate_database()
            if legacy:
                # v1 marks the existing layout without changing the encrypted data format.
                self._db.execute("PRAGMA user_version=1")

    def _sync_directory(self, directory):
        if os.name != "nt":
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

    def _write_durable(self, path, blob):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(blob)
            stream.flush()
            os.fsync(stream.fileno())

    def _recover_restore(self):
        """Recover a DB+knowledge restore interrupted before/after SQLite commit.

        The durable journal is authenticated with the local master key. A commit
        marker is written inside the same SQLite transaction as restored records.
        """
        journal = self.directory / "restore.pending"
        if not journal.exists():
            return
        if journal.is_symlink() or journal.stat().st_size > 65536:
            raise RuntimeError("Restore jurnali noto‘g‘ri.")
        state = self._decode("restore-journal", "pending", journal.read_bytes())
        token = state.get("token", "")
        if not re.fullmatch(r"[0-9a-f]{32}", token):
            raise RuntimeError("Restore jurnali identifikatori noto‘g‘ri.")
        target = self.directory / "knowledge" / "current.arkkb"
        if target.is_symlink() or target.parent.is_symlink():
            raise RuntimeError("Knowledge restore yo‘li symlink bo‘lishi mumkin emas.")
        old_path = self.directory / f"restore-{token}.old"
        new_path = self.directory / f"restore-{token}.new"
        committed = (self._get("settings", "_restoreCommit") or {}).get("token") == token
        if committed:
            if not target.exists() or hashlib.sha256(target.read_bytes()).hexdigest() != state["newSha256"]:
                if new_path.exists() and hashlib.sha256(new_path.read_bytes()).hexdigest() == state["newSha256"]:
                    os.replace(new_path, target)
                else:
                    raise RuntimeError("Restore yakunlangan, lekin bilim fayli buzilgan; zaxira bilan tiklash kerak.")
        elif state["oldExists"]:
            if old_path.is_symlink() or not old_path.exists() or hashlib.sha256(old_path.read_bytes()).hexdigest() != state["oldSha256"]:
                raise RuntimeError("Restore rollback fayli topilmadi yoki buzilgan.")
            os.replace(old_path, target)
        elif target.exists():
            if hashlib.sha256(target.read_bytes()).hexdigest() != state["newSha256"]:
                raise RuntimeError("Restore vaqtida bilim fayli kutilmagan tarzda o‘zgargan.")
            target.unlink()
        self._sync_directory(target.parent)
        old_path.unlink(missing_ok=True)
        new_path.unlink(missing_ok=True)
        journal.unlink()
        self._sync_directory(self.directory)

    def _encode(self, collection, ident, value):
        raw = canonical(value)
        if len(raw) > MAX_RECORD:
            raise ValueError("Yozuv hajmi 32 MiB chegarasidan oshdi.")
        nonce = secrets.token_bytes(12)
        return nonce + self._cipher.encrypt(nonce, raw, f"{collection}\0{ident}".encode())

    def _decode(self, collection, ident, payload):
        try:
            raw = self._cipher.decrypt(payload[:12], payload[12:], f"{collection}\0{ident}".encode())
            return json.loads(raw)
        except (InvalidTag, ValueError, UnicodeError, TypeError) as exc:
            raise RuntimeError("Shifrlangan yozuv yaxlitligi tekshiruvidan o‘tmadi.") from exc

    def _get(self, collection, ident):
        row = self._db.execute("SELECT payload FROM records WHERE collection=? AND id=?", (collection, ident)).fetchone()
        return self._decode(collection, ident, row[0]) if row else None

    def _all(self, collection):
        rows = self._db.execute("SELECT id,payload FROM records WHERE collection=? ORDER BY updated_at DESC,id", (collection,)).fetchall()
        return [self._decode(collection, ident, payload) for ident, payload in rows]

    def _put(self, collection, ident, value):
        self._db.execute("INSERT INTO records(collection,id,payload,updated_at) VALUES(?,?,?,?) "
                         "ON CONFLICT(collection,id) DO UPDATE SET payload=excluded.payload,updated_at=excluded.updated_at",
                         (collection, ident, self._encode(collection, ident, value), utcnow()))

    def _append(self, actor, action, reference="", details=None):
        last = self._db.execute("SELECT seq,digest FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        seq, previous = (last[0] + 1, last[1]) if last else (1, "0" * 64)
        details = details or {}
        # SEC-20: no credential field and no secret-shaped text enters the audit event stream (redaction.py is the one rule set).
        record = {"seq": seq, "at": utcnow(), "actor": redaction.redact_text(str(actor)[:128]), "action": str(action)[:128],
                  "reference": redaction.redact_text(str(reference)[:256]), "details": redaction.redact_value(details)}
        if len(canonical(record)) > 65536:
            raise ValueError("Audit hodisasi juda katta.")
        digest = hmac.new(self._key, previous.encode() + canonical(record), hashlib.sha256).hexdigest()
        self._db.execute("INSERT INTO events VALUES(?,?,?,?)", (seq, self._encode("events", str(seq), record), previous, digest))
        return record

    def log_event(self, actor, action, reference="", details=None):
        with self._lock, self._db:
            return self._append(actor, action, reference, details)

    def event_count(self):
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def collection_counts(self):
        """How many records each collection holds (names and numbers only; used by the diagnostics bundle)."""
        with self._lock:
            return {name: count for name, count in self._db.execute("SELECT collection, COUNT(*) FROM records GROUP BY collection ORDER BY collection").fetchall()}

    def list_events(self, limit=200):
        with self._lock:
            rows = self._db.execute("SELECT seq,payload FROM events ORDER BY seq DESC LIMIT ?", (max(1, min(int(limit), 10000)),)).fetchall()
            return [self._decode("events", str(seq), payload) for seq, payload in rows]

    def _walk_log(self, want=None):
        """Walk the whole HMAC chain once. Read-only: a broken chain is reported with the first broken position, never repaired.
        ``want`` asks for the digest stored at that position (the checkpoint comparison)."""
        previous, count = "0" * 64, 0
        found = None
        for seq, payload, stored_previous, digest in self._db.execute("SELECT seq,payload,previous,digest FROM events ORDER BY seq"):
            if seq != count + 1:
                return {"valid": False, "count": count, "brokenIndex": count + 1, "reason": "gap"}, found
            try:
                record = self._decode("events", str(seq), payload)
            except RuntimeError:
                return {"valid": False, "count": count, "brokenIndex": seq, "reason": "payload"}, found
            if stored_previous != previous:
                return {"valid": False, "count": count, "brokenIndex": seq, "reason": "previous"}, found
            expected = hmac.new(self._key, previous.encode() + canonical(record), hashlib.sha256).hexdigest()
            if not self._same_text(digest, expected):
                return {"valid": False, "count": count, "brokenIndex": seq, "reason": "digest"}, found
            previous, count = digest, count + 1
            if seq == want:
                found = digest
        return {"valid": True, "count": count, "head": previous}, found

    def verify_log(self, checkpoint=None):
        """SEC-15: verify the tamper-evident journal. Without a checkpoint a removed tail cannot be told from a shorter honest log;
        with a checkpoint taken earlier (and kept outside this folder) truncation and rewriting are both detected.

        ``valid`` is true only when the chain is intact AND, if a checkpoint was given, the checkpoint still agrees with the chain.
        Nothing here writes: a broken journal stays visibly broken until a person decides what to do (restore from a backup, for example)."""
        with self._lock:
            result, found = self._walk_log(self._checkpoint_count(checkpoint))
            result["chainValid"] = result["valid"]
            if result["valid"]:
                result["limitation"] = ("Tashqi ishonchli nazorat nuqtasi bo‘lmasa jurnal oxirini olib tashlashni aniqlash kafolatlanmaydi."
                                        if checkpoint is None else "Nazorat nuqtasi bilan solishtirildi.")
            if checkpoint is not None:
                result["checkpoint"] = self._compare_checkpoint(checkpoint, result, found)
                result["valid"] = bool(result["chainValid"] and result["checkpoint"]["status"] in {"match", "extended"})
            return result

    @staticmethod
    def _same_text(left, right) -> bool:
        """Constant-time equality of two texts that may come from a damaged or forged file: anything that is not text, or text that cannot be encoded, is simply different
        (``hmac.compare_digest`` raises on non-ASCII text, which would turn a damaged file into an internal error instead of a verdict)."""
        if not isinstance(left, str) or not isinstance(right, str):
            return False
        try:
            return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
        except UnicodeError:
            return False

    @staticmethod
    def _checkpoint_count(checkpoint):
        count = checkpoint.get("count") if isinstance(checkpoint, dict) else None
        return count if type(count) is int else None

    def _installation_tag(self):
        return hmac.new(self._key, b"log-checkpoint-installation", hashlib.sha256).hexdigest()[:16]

    def _checkpoint_seal(self, body):
        return hmac.new(self._key, b"log-checkpoint\0" + canonical(body), hashlib.sha256).hexdigest()

    def log_checkpoint(self, actor="administrator"):
        """SEC-15: a small sealed statement «the journal had N entries and this head». Kept outside the data folder (USB, printout),
        it lets a later verification notice a removed tail or a rewritten past. It carries no journal content and no secret."""
        with self._lock, self._db:
            state, _ = self._walk_log()
            if not state["valid"]:
                raise RuntimeError("Audit jurnali buzilgan; nazorat nuqtasi olinmadi.")
            self._append(actor, "log.checkpoint")
            state, _ = self._walk_log()
            body = {"schema": CHECKPOINT_SCHEMA, "createdAt": utcnow(), "count": state["count"], "head": state["head"],
                    "algorithm": "HMAC-SHA256 zanjiri", "installation": self._installation_tag()}
            return {**body, "seal": self._checkpoint_seal(body)}

    def _compare_checkpoint(self, checkpoint, state, at_count):
        """Status codes: match, extended (journal grew honestly), truncated, rewritten, foreign (other installation), invalid."""
        fields = ("schema", "createdAt", "count", "head", "algorithm", "installation")
        try:
            body = {key: checkpoint[key] for key in fields}
            seal = checkpoint["seal"]
        except (KeyError, TypeError):
            return {"status": "invalid"}
        # A checkpoint file is untrusted input: every field must have the exact shape an honest checkpoint has before any of it is compared or sealed.
        # Text outside that shape (non-ASCII, lone surrogates, NaN, objects) is "invalid", never an internal error and never a match.
        if (body["schema"] != CHECKPOINT_SCHEMA or type(body["count"]) is not int or body["count"] < 0 or not _is_hex(seal, 64)
                or not _is_hex(body["head"], 64) or not _is_hex(body["installation"], 16)
                or not isinstance(body["createdAt"], str) or not isinstance(body["algorithm"], str)):
            return {"status": "invalid"}
        if not self._same_text(body["installation"], self._installation_tag()):
            return {"status": "foreign", "checkpointCount": body["count"]}
        try:
            sealed = self._checkpoint_seal(body)
        except (TypeError, ValueError, OverflowError, UnicodeError):  # for example a lone surrogate in createdAt
            return {"status": "invalid", "checkpointCount": body["count"]}
        if not self._same_text(seal, sealed):
            return {"status": "invalid", "checkpointCount": body["count"]}
        outcome = {"checkpointCount": body["count"], "createdAt": str(body["createdAt"])[:40]}
        if not state["chainValid"]:
            at = state.get("brokenIndex", 0)
            if at <= body["count"]:
                return {**outcome, "status": "rewritten"}
            # The chain is only damaged after the checkpoint: the checkpointed prefix is still intact.
        if body["count"] > state["count"]:
            return {**outcome, "status": "truncated"}
        if body["count"] > 0 and at_count != body["head"]:
            return {**outcome, "status": "rewritten"}
        return {**outcome, "status": "match" if body["count"] == state["count"] else "extended"}

    def get_settings(self):
        with self._lock:
            return {**copy.deepcopy(DEFAULT_SETTINGS), **(self._get("settings", "main") or {})}

    def save_settings(self, settings, actor="system", reason=None, source=None):
        """Merge ``settings`` into the stored ones. A ``policy`` among them becomes the next numbered version (SET-09) with its own immutable record."""
        from . import general_settings, policy_versions, retention
        if not isinstance(settings, dict) or len(canonical(settings)) > 65536:
            raise ValueError("Sozlamalar noto‘g‘ri yoki juda katta.")
        if SECRET_FIELDS.intersection(settings):
            raise ValueError("Hisob ma’lumotlarini sozlamaga emas, credential vault’ga kiriting.")
        if "v2Permissions" in settings:
            raise ValueError("Yozma ruxsat yozuvlari faqat alohida «yozma ruxsat qo‘shish» va «bekor qilish» amallari bilan o‘zgaradi.")
        reason = policy_versions.clean_reason(reason)
        with self._lock, self._db:
            current = self.get_settings()
            merged = {**current, **settings}
            new_version = None
            if "policy" in settings:
                previous = current.get("policy")
                version = previous.get("version", 1) if isinstance(previous, dict) else 1
                if not isinstance(settings["policy"], dict):
                    raise ValueError("Siyosat JSON obyekti bo‘lishi kerak.")
                policy_versions.assert_no_secrets(settings["policy"])
                merged["policy"] = {**settings["policy"], "version": version + 1}
                new_version = (previous if isinstance(previous, dict) else None, merged["policy"])
            compliance_record = None
            if "compliance" in settings:  # REP-13/14: every save of the normative catalogue is the next immutable numbered version
                compliance_record = self._compliance_version(current, merged, settings["compliance"], actor, reason)
            for key, lower, upper in (("timeoutMs", 100, 10000), ("concurrency", 1, 64), ("maxHosts", 1, 65536),
                                      ("sessionMinutes", 5, 1440), ("retentionDays", 1, 3650), ("knowledgeStaleDays", 1, 365)):
                val = merged[key]
                if isinstance(val, bool) or not isinstance(val, int) or not lower <= val <= upper:
                    raise ValueError(f"{key}: {lower}–{upper} oralig‘idagi butun son kerak.")
            if not isinstance(merged["ports"], list) or not merged["ports"] or len(merged["ports"]) > 1024 or any(type(p) is not int or not 1 <= p <= 65535 for p in merged["ports"]):
                raise ValueError("ports 1–65535 oralig‘idagi portlar ro‘yxati bo‘lishi kerak.")
            merged["ports"] = sorted(set(merged["ports"]))
            merged["organization"] = str(merged["organization"])[:200]
            general_settings.validate_general(merged)
            if "retention" in settings:  # SET-19: the three periods; ``retentionDays`` stays equal to the audit period
                merged["retention"] = retention.validate_settings(settings["retention"])
                merged["retentionDays"] = merged["retention"]["auditDays"]
            elif "retentionDays" in settings:
                merged["retention"] = {**retention.effective(current.get("retention")), "auditDays": merged["retentionDays"]}
            record = self._policy_version_record(*new_version, actor, reason, source) if new_version else None
            self._put("settings", "main", merged)
            self._append(actor, "settings.updated", details={"fields": sorted(settings)})
            if record:
                self._append(actor, "policy.version.created", str(record["version"]),
                             {"sha256": record["sha256"], "previousVersion": record["previousVersion"], "changeCount": record["changeCount"],
                              "reason": (reason or "")[:200], "source": record["source"].get("type")})
            if compliance_record:
                self._append(actor, "normative.version.created", str(compliance_record["version"]),
                             {"sha256": compliance_record["sha256"], "previousVersion": compliance_record["previousVersion"], "changeCount": len(compliance_record["changes"]),
                              "reason": (reason or "")[:200], **compliance_record["counts"]})
            return merged

    # -- REP-13/14: versions of the normative catalogue (documents, clauses, mapping of checks to clauses) -------------------------
    def _compliance_version(self, current, merged, specification, actor, reason):
        """Number and store the catalogue being saved (inside the caller's transaction); ``merged["compliance"]`` becomes the numbered, stamped catalogue."""
        from . import normative
        from .analysis import DEFAULT_COMPLIANCE
        previous = current.get("compliance") if isinstance(current.get("compliance"), dict) else None
        base = previous if previous is not None else DEFAULT_COMPLIANCE
        specification = normative.validate_specification(specification)
        number = base.get("version", 1)
        if self._get("normversion", str(number)) is None:
            self._put("normversion", str(number), normative.legacy_record(base, "legacy" if previous is not None else "default"))
        now = utcnow()
        specification = normative.stamp_manual(base, specification, actor, now)
        specification["version"] = number + 1
        merged["compliance"] = specification
        record = normative.make_version_record(specification, base, by=str(actor)[:128], at=now, reason=reason)
        self._put("normversion", str(specification["version"]), record)
        return record

    def _compliance_in_force(self):
        from .analysis import DEFAULT_COMPLIANCE
        current = self.get_settings().get("compliance")
        return (current, "legacy") if isinstance(current, dict) else (DEFAULT_COMPLIANCE, "default")

    def list_compliance_versions(self):
        """Summaries of every version of the normative catalogue, newest first (the one in force always has an entry)."""
        from . import normative
        with self._lock:
            records = {str(item["version"]): item for item in self._all("normversion") if isinstance(item, dict) and "version" in item}
            current, kind = self._compliance_in_force()
            active = current.get("version", 1)
            if str(active) not in records:
                records[str(active)] = normative.legacy_record(current, kind)
            return [{**normative.version_summary(item), "current": item["version"] == active} for item in sorted(records.values(), key=lambda item: item["version"], reverse=True)]

    def get_compliance_version(self, version):
        """The complete record (with the catalogue as it was) of one version, or None."""
        from . import normative
        if type(version) is not int or not 1 <= version <= 1000000:
            raise ValueError("Muvofiqlik katalogi versiyasi musbat butun son bo‘lsin.")
        with self._lock:
            record = self._get("normversion", str(version))
            current, kind = self._compliance_in_force()
            if record is None and current.get("version", 1) == version:
                record = normative.legacy_record(current, kind)
            return record

    # -- SET-09: versions of the organisation policy ----------------------------------------------------------
    def _policy_version_record(self, previous, policy, actor, reason, source):
        """Store the record of ``policy`` (and, when it had none, of the policy it replaces, so the diff and the old content survive). Call inside a transaction."""
        from . import policy_versions
        from .analysis import DEFAULT_POLICY
        base = previous
        if previous is None:
            base = DEFAULT_POLICY
        number = base.get("version", 1)
        if self._get("policyversion", str(number)) is None:
            self._put("policyversion", str(number), policy_versions.legacy_record(base, "legacy" if previous is not None else "default"))
        record = policy_versions.make_record(policy, base, version=policy["version"], by=actor, at=utcnow(), reason=reason, source=source)
        self._put("policyversion", str(policy["version"]), record)
        return record

    def _stored_policy_versions(self):
        records = {str(item["version"]): item for item in self._all("policyversion") if isinstance(item, dict) and "version" in item}
        return records

    def _policy_in_force(self):
        """(policy, kind): the saved policy (``legacy`` when no record exists for it) or the built-in one nobody has saved yet (``default``)."""
        from .analysis import DEFAULT_POLICY
        current = self.get_settings().get("policy")
        return (current, "legacy") if isinstance(current, dict) else (DEFAULT_POLICY, "default")

    def list_policy_versions(self):
        """Summaries of every version, newest first. The policy in force always has an entry; one saved before records existed is listed as ``legacy``."""
        from . import policy_versions
        with self._lock:
            records = self._stored_policy_versions()
            current, kind = self._policy_in_force()
            active = current.get("version", 1)
            if str(active) not in records:
                records[str(active)] = policy_versions.legacy_record(current, kind)
            ordered = sorted(records.values(), key=lambda item: item["version"], reverse=True)
            return [{**policy_versions.summary(item), "current": item["version"] == active} for item in ordered]

    def get_policy_version(self, version):
        """The complete record (including the policy as it was) of one version, or None."""
        from . import policy_versions
        if type(version) is not int or not 1 <= version <= 1000000:
            raise ValueError("Siyosat versiyasi musbat butun son bo‘lsin.")
        with self._lock:
            record = self._get("policyversion", str(version))
            current, kind = self._policy_in_force()
            if record is None and current.get("version", 1) == version:
                record = policy_versions.legacy_record(current, kind)
            return record

    # -- SET-17: the organisation's report logo (a normalised PNG, kept encrypted next to the settings) -------------------------
    def set_report_logo(self, info, actor="system"):
        """Store a logo that ``report_template.normalise_logo`` accepted, and point the template at it, in one transaction."""
        meta = {"sha256": info["sha256"], "width": info["width"], "height": info["height"], "size": info["size"], "name": info["name"], "mime": "image/png"}
        with self._lock, self._db:
            current = self.get_settings()
            template = {**(current.get("reportTemplate") or {}), "logo": {**meta, "uploadedAt": utcnow(), "uploadedBy": str(actor)[:128]}}
            self._put("asset", "report-logo", {**meta, "base64": base64.b64encode(info["png"]).decode("ascii"), "uploadedAt": utcnow()})
            self._put("settings", "main", {**current, "reportTemplate": template})
            self._append(actor, "report.logo.set", "report-logo", {"sha256": meta["sha256"], "size": meta["size"], "width": meta["width"], "height": meta["height"]})
            return template["logo"]

    def remove_report_logo(self, actor="system"):
        with self._lock, self._db:
            current = self.get_settings()
            template = current.get("reportTemplate") or {}
            had = bool(template.get("logo")) or self._get("asset", "report-logo") is not None
            self._db.execute("DELETE FROM records WHERE collection='asset' AND id='report-logo'")
            if template:
                self._put("settings", "main", {**current, "reportTemplate": {**template, "logo": None}})
            if had:
                self._append(actor, "report.logo.removed", "report-logo")
            return had

    def get_report_logo(self):
        """``{meta, png}`` of the stored logo, or None when there is none or the stored bytes no longer match the template (never a half-trusted logo)."""
        with self._lock:
            template = self.get_settings().get("reportTemplate") or {}
            meta, record = template.get("logo"), self._get("asset", "report-logo")
            if not isinstance(meta, dict) or not isinstance(record, dict):
                return None
            try:
                png = base64.b64decode(record["base64"], validate=True)
            except (KeyError, ValueError, TypeError):
                return None
            if hashlib.sha256(png).hexdigest() != meta.get("sha256") or record.get("sha256") != meta.get("sha256"):
                return None
            return {"meta": copy.deepcopy(meta), "png": png}

    # -- REP-01/16/17/20: immutable report copies, the automatic-report outcome, approvals, exports and the optional local signing key ----------------
    REPORT_COPY_MAX = 16 * 1024 * 1024    # one stored copy
    REPORT_STORE_MAX = 48 * 1024 * 1024   # all stored copies together (they travel in the portable backup, whose limit is 128 MiB)

    def report_storage(self):
        """Bytes and number of stored report copies against the space set aside for them."""
        with self._lock:
            copies = [item for item in self._all("reportcopy") if isinstance(item, dict)]
            return {"copies": len(copies), "bytes": sum(int((item.get("file") or {}).get("size") or 0) for item in copies), "limitBytes": self.REPORT_STORE_MAX, "copyLimitBytes": self.REPORT_COPY_MAX}

    def next_report_version(self, audit_id, kind, fmt):
        """The version number the next copy of this audit, report type and format gets: one more than the highest stored (a regeneration is a new version)."""
        with self._lock:
            return 1 + max([item.get("version", 0) for item in self._all("reportcopy") if isinstance(item, dict)
                            and (item.get("auditId"), item.get("type"), item.get("format")) == (audit_id, kind, fmt)] or [0])

    def add_report_copy(self, meta, blob, actor="system"):
        """Store a generated report as a new immutable copy. A stored copy is never changed or replaced; there is no method that does it."""
        if not isinstance(meta, dict) or not isinstance(blob, bytes):
            raise ValueError("Hisobot nusxasi noto‘g‘ri.")
        ident = _identifier(meta.get("id"), "Hisobot nusxasi ID")
        if len(blob) > self.REPORT_COPY_MAX:
            raise ValueError(f"Hisobot hajmi {self.REPORT_COPY_MAX // (1024 * 1024)} MiB chegarasidan katta; nusxa saqlanmadi. Kamroq bo‘lim yoki boshqa format tanlang.")
        if (meta.get("file") or {}).get("sha256") != hashlib.sha256(blob).hexdigest() or (meta.get("file") or {}).get("size") != len(blob):
            raise ValueError("Hisobot nusxasi xeshi fayl mazmuniga mos emas.")
        with self._lock, self._db:
            if self._get("reportcopy", ident) is not None:
                raise RuntimeError("Bunday hisobot nusxasi allaqachon bor: saqlangan nusxa o‘zgartirilmaydi.")
            if meta.get("version") != self.next_report_version(meta.get("auditId"), meta.get("type"), meta.get("format")):
                raise RuntimeError("Hisobot versiyasi band bo‘lib qoldi. Qayta urinib ko‘ring.")
            usage = self.report_storage()
            if usage["bytes"] + len(blob) > self.REPORT_STORE_MAX:
                raise ValueError("Hisobot nusxalari uchun ajratilgan joy to‘ldi (" + str(self.REPORT_STORE_MAX // (1024 * 1024)) + " MiB). Hisobot saqlanmadi. "
                                 "Eski auditlarni saqlash siyosati bo‘yicha tozalang yoki kichikroq hisobot yarating.")
            record = copy.deepcopy(meta)
            self._put("reportblob", ident, {"base64": base64.b64encode(blob).decode("ascii")})
            self._put("reportcopy", ident, record)
            self._append(actor, "report.generated", ident, {"auditId": record.get("auditId"), "type": record.get("type"), "format": record.get("format"), "version": record.get("version"),
                                                              "sha256": record["file"]["sha256"], "size": len(blob), "trigger": record.get("trigger"),
                                                              "marking": (record.get("confidentiality") or {}).get("marking"), "signed": (record.get("manifest", {}).get("signature") or {}).get("state") == "signed"})
            return copy.deepcopy(record)

    def list_report_copies(self, audit_id=None):
        with self._lock:
            items = [item for item in self._all("reportcopy") if isinstance(item, dict) and (audit_id is None or item.get("auditId") == audit_id)]
            return sorted(items, key=lambda item: (str(item.get("generatedAt")), item.get("id")), reverse=True)

    def get_report_copy(self, ident):
        with self._lock:
            return self._get("reportcopy", _identifier(ident, "Hisobot nusxasi ID"))

    def get_report_blob(self, ident):
        """The stored bytes of a copy, checked against the hash written when it was made; a copy that no longer matches is refused, never handed out."""
        ident = _identifier(ident, "Hisobot nusxasi ID")
        with self._lock:
            meta, record = self._get("reportcopy", ident), self._get("reportblob", ident)
            if meta is None:
                return None
            if record is None:
                raise RuntimeError("Hisobot nusxasining fayli omborda topilmadi: nusxa buzilgan, uni yuklab bo‘lmaydi.")
            try:
                blob = base64.b64decode(record["base64"], validate=True)
            except (KeyError, ValueError, TypeError) as exc:
                raise RuntimeError("Hisobot nusxasi o‘qilmadi.") from exc
            if hashlib.sha256(blob).hexdigest() != meta["file"]["sha256"]:
                raise RuntimeError("Hisobot nusxasi yaxlitligi buzilgan: saqlangan xesh mos kelmadi.")
            return blob

    def set_report_job(self, audit_id, job):
        """The outcome of the automatic report of one audit (REP-01); it is replaced when the set is generated again."""
        with self._lock, self._db:
            self._put("reportjob", _identifier(audit_id, "Audit ID"), job)
            return job

    def get_report_job(self, audit_id):
        with self._lock:
            return self._get("reportjob", _identifier(audit_id, "Audit ID"))

    def list_report_approvals(self, copy_id=None, audit_id=None):
        with self._lock:
            items = [item for item in self._all("reportapproval") if isinstance(item, dict) and (copy_id is None or item.get("copyId") == copy_id) and (audit_id is None or item.get("auditId") == audit_id)]
            return sorted(items, key=lambda item: (str(item.get("at")), item.get("id")))

    @staticmethod
    def approval_state(records):
        """``{"approved": bool, "approval": record or None}`` from the approval and revocation records of one copy (a revocation ends the approval it names)."""
        revoked = {item.get("of") for item in records if item.get("kind") == "revocation"}
        active = [item for item in records if item.get("kind") == "approval" and item.get("id") not in revoked]
        return {"approved": bool(active), "approval": active[-1] if active else None}

    def add_report_approval(self, copy_id, comment, actor):
        with self._lock, self._db:
            meta = self._get("reportcopy", _identifier(copy_id, "Hisobot nusxasi ID"))
            if meta is None:
                raise KeyError(copy_id)
            if self.approval_state(self.list_report_approvals(copy_id=copy_id))["approved"]:
                raise RuntimeError("Bu hisobot versiyasi allaqachon tasdiqlangan. Qayta tasdiqlash uchun avval tasdiqni bekor qiling.")
            comment = " ".join(str(comment or "").split())[:300]
            record = {"id": "apr-" + uuid4().hex[:20], "kind": "approval", "copyId": copy_id, "auditId": meta["auditId"], "type": meta["type"], "format": meta["format"], "version": meta["version"],
                      "sha256": meta["file"]["sha256"], "by": str(actor)[:128], "at": utcnow(), "comment": comment}
            self._put("reportapproval", record["id"], record)
            event = self._append(actor, "report.approved", copy_id, {"auditId": meta["auditId"], "type": meta["type"], "format": meta["format"], "version": meta["version"], "sha256": record["sha256"]})
            return {**record, "eventSeq": event["seq"]}

    def revoke_report_approval(self, copy_id, reason, actor):
        reason = " ".join(str(reason or "").split())
        if not 5 <= len(reason) <= 300:
            raise ValueError("Tasdiqni bekor qilish sababi 5–300 belgi bo‘lishi kerak.")
        with self._lock, self._db:
            meta = self._get("reportcopy", _identifier(copy_id, "Hisobot nusxasi ID"))
            if meta is None:
                raise KeyError(copy_id)
            current = self.approval_state(self.list_report_approvals(copy_id=copy_id))["approval"]
            if current is None:
                raise RuntimeError("Bu hisobot versiyasida amaldagi tasdiq yo‘q.")
            record = {"id": "apr-" + uuid4().hex[:20], "kind": "revocation", "of": current["id"], "copyId": copy_id, "auditId": meta["auditId"], "type": meta["type"],
                      "format": meta["format"], "version": meta["version"], "sha256": meta["file"]["sha256"], "by": str(actor)[:128], "at": utcnow(), "reason": reason}
            self._put("reportapproval", record["id"], record)
            event = self._append(actor, "report.approval.revoked", copy_id, {"auditId": meta["auditId"], "version": meta["version"], "approvalId": current["id"], "reason": reason[:200]})
            return {**record, "eventSeq": event["seq"]}

    def record_report_export(self, copy_id, actor, channel="download"):
        """One entry in the export history and one in the hash-chained log: format, who, when, hash, and whether this version was approved at that moment."""
        with self._lock, self._db:
            meta = self._get("reportcopy", _identifier(copy_id, "Hisobot nusxasi ID"))
            if meta is None:
                raise KeyError(copy_id)
            approved = self.approval_state(self.list_report_approvals(copy_id=copy_id))["approved"]
            entry = {"id": "exp-" + uuid4().hex[:20], "copyId": copy_id, "auditId": meta["auditId"], "type": meta["type"], "format": meta["format"], "version": meta["version"],
                     "sha256": meta["file"]["sha256"], "by": str(actor)[:128], "at": utcnow(), "channel": channel, "approvedAtExport": approved,
                     "marking": (meta.get("confidentiality") or {}).get("marking"), "signed": (meta.get("manifest", {}).get("signature") or {}).get("state") == "signed"}
            event = self._append(actor, "report.exported", meta["auditId"], {"format": meta["format"], "type": meta["type"], "sha256": entry["sha256"], "copyId": copy_id, "version": meta["version"],
                                                                              "channel": channel, "approved": approved})
            entry["eventSeq"] = event["seq"]
            self._put("reportexport", entry["id"], entry)
            return entry

    def list_report_exports(self, audit_id=None, copy_id=None):
        with self._lock:
            items = [item for item in self._all("reportexport") if isinstance(item, dict) and (audit_id is None or item.get("auditId") == audit_id) and (copy_id is None or item.get("copyId") == copy_id)]
            return sorted(items, key=lambda item: (str(item.get("at")), item.get("id")), reverse=True)

    def _delete_report_records(self, audit_id):
        """The report copies, approvals, exports and automatic-report outcome of an audit that retention removes (inside the caller's transaction)."""
        count = 0
        for collection in ("reportcopy", "reportapproval", "reportexport"):
            for item in self._all(collection):
                if isinstance(item, dict) and item.get("auditId") == audit_id:
                    self._db.execute("DELETE FROM records WHERE collection=? AND id=?", (collection, item["id"]))
                    if collection == "reportcopy":
                        self._db.execute("DELETE FROM records WHERE collection='reportblob' AND id=?", (item["id"],))
                        count += 1
        self._db.execute("DELETE FROM records WHERE collection='reportjob' AND id=?", (audit_id,))
        return count

    # The local signing key (REP-17, optional): without it a report is "not signed" and says so. The private key never leaves the encrypted store.
    def get_report_signing(self):
        """The stored signing key record (private key included, for the signer only) or None."""
        with self._lock:
            return self._get("asset", "report-signing-key")

    def set_report_signing(self, record, actor="system"):
        with self._lock, self._db:
            self._put("asset", "report-signing-key", record)
            self._append(actor, "report.signing.configured", "report-signing-key", {"fingerprint": record["fingerprint"], "origin": record.get("origin")})
            return record

    def remove_report_signing(self, actor="system"):
        with self._lock, self._db:
            current = self._get("asset", "report-signing-key")
            self._db.execute("DELETE FROM records WHERE collection='asset' AND id='report-signing-key'")
            if current:
                self._append(actor, "report.signing.removed", "report-signing-key", {"fingerprint": current.get("fingerprint")})
            return current is not None

    # -- VUL-16: written permission records for V2 safe confirmation ----------------------------------------
    def list_v2_permissions(self):
        with self._lock:
            return copy.deepcopy(self.get_settings().get("v2Permissions", []))

    def get_v2_permission(self, ident):
        return next((item for item in self.list_v2_permissions() if item.get("id") == ident), None)

    def add_v2_permission(self, record, actor="system"):
        with self._lock, self._db:
            current = self.get_settings()
            items = list(current.get("v2Permissions", []))
            if len(items) >= 200 or any(item.get("id") == record.get("id") for item in items):
                raise ValueError("Yozma ruxsat yozuvlari soni chegaraga yetdi yoki ID takrorlandi.")
            items.append(copy.deepcopy(record))
            self._put("settings", "main", {**current, "v2Permissions": items})
            self._append(actor, "v2permission.created", record["id"], {"documentRef": record.get("documentRef"), "expiresAt": record.get("expiresAt"),
                                                                      "scope": record.get("scope"), "exclusions": record.get("exclusions")})
            return copy.deepcopy(record)

    def revoke_v2_permission(self, ident, actor="system"):
        with self._lock, self._db:
            current = self.get_settings()
            items = copy.deepcopy(current.get("v2Permissions", []))
            target = next((item for item in items if item.get("id") == ident), None)
            if target is None:
                raise KeyError("Yozma ruxsat yozuvi topilmadi.")
            if not target.get("revokedAt"):
                target["revokedAt"], target["revokedBy"] = utcnow(), str(actor)[:128]
                self._put("settings", "main", {**current, "v2Permissions": items})
                self._append(actor, "v2permission.revoked", ident, {"documentRef": target.get("documentRef")})
            return target

    def has_users(self):
        with self._lock:
            return self._db.execute("SELECT 1 FROM records WHERE collection='users' LIMIT 1").fetchone() is not None

    def setup(self, username, password):
        with self._lock:
            if self.has_users():
                raise ValueError("Birinchi administrator allaqachon yaratilgan.")
            return self.create_user(username, password, "admin", actor="initial-setup")

    def create_user(self, username, password, role="viewer", actor="system"):
        if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username):
            raise ValueError("Login 3–64 harf, raqam, nuqta, - yoki _ dan iborat bo‘lsin.")
        _password(password)
        if not isinstance(role, str) or role not in ROLES:
            raise ValueError("Rol admin, auditor yoki viewer bo‘lishi kerak.")
        ident = username.casefold()
        with self._lock, self._db:
            if self._get("users", ident):
                raise ValueError("Bu login mavjud.")
            salt = secrets.token_bytes(16)
            password_hash = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536).derive_phc_encoded(password.encode())
            user = {"id": ident, "username": username, "role": role, "disabled": False, "createdAt": utcnow(),
                    "passwordHash": password_hash, "passwordAlgorithm": "Argon2id"}
            self._put("users", ident, user)
            self._append(actor, "user.created", ident, {"role": role})
            return _public_user(user)

    def list_users(self):
        with self._lock:
            return [_public_user(user) for user in self._all("users")]

    def change_password(self, user_id, current_password, new_password):
        _password(new_password)
        ident = _identifier(str(user_id).casefold(), "User ID")
        with self._lock, self._db:
            user = self._get("users", ident)
            if not user or not self.authenticate(ident, current_password):
                raise ValueError("Joriy parol noto‘g‘ri yoki hisob faol emas.")
            if hmac.compare_digest(str(current_password).encode(), new_password.encode()):
                raise ValueError("Yangi parol joriy paroldan farq qilishi kerak.")
            user["passwordHash"] = Argon2id(salt=secrets.token_bytes(16), length=32, iterations=3, lanes=4, memory_cost=65536).derive_phc_encoded(new_password.encode())
            user["passwordAlgorithm"] = "Argon2id"
            user["passwordChangedAt"] = utcnow()
            self._put("users", ident, user)
            self._append(ident, "user.password_changed", ident)
            return _public_user(user)

    def update_user(self, user_id, patch, actor="administrator"):
        ident = _identifier(str(user_id).casefold(), "User ID")
        if not isinstance(patch, dict) or not patch or set(patch) - {"role", "disabled"}:
            raise ValueError("Faqat role va disabled maydonlarini yangilash mumkin.")
        if "role" in patch and (not isinstance(patch["role"], str) or patch["role"] not in ROLES):
            raise ValueError("Foydalanuvchi roli noto‘g‘ri.")
        if "disabled" in patch and type(patch["disabled"]) is not bool:
            raise ValueError("disabled true/false bo‘lishi kerak.")
        with self._lock, self._db:
            user = self._get("users", ident)
            if user is None:
                raise KeyError("Foydalanuvchi topilmadi.")
            changed = {**user, **patch}
            if user["role"] == "admin" and not user.get("disabled") and (changed["role"] != "admin" or changed.get("disabled")):
                active = [item for item in self._all("users") if item["role"] == "admin" and not item.get("disabled")]
                if len(active) <= 1:
                    raise ValueError("Oxirgi faol administratorni o‘chirish yoki rolini tushirish mumkin emas.")
            changed["updatedAt"] = utcnow()
            self._put("users", ident, changed)
            self._append(actor, "user.updated", ident, patch)
            return _public_user(changed)

    def authenticate(self, username, password):
        ident = str(username).casefold()[:64]
        if not isinstance(password, str) or len(password) > 1024:
            return None
        with self._lock, self._db:
            attempts, locked_until = self._failures.get(ident, (0, None))
            if locked_until and locked_until > datetime.now(timezone.utc):
                return None
            user = self._get("users", ident)
            valid = False
            if user:
                try:
                    Argon2id.verify_phc_encoded(password.encode(), user["passwordHash"])
                    valid = True
                except (InvalidKey, ValueError, KeyError):
                    pass
            else:
                # Equal-cost dummy work for unknown usernames.
                Argon2id(salt=b"ARKON-no-user-01", length=32, iterations=3, lanes=4, memory_cost=65536).derive(password.encode())
            if not valid or not user or user.get("disabled"):
                attempts += 1
                self._failures[ident] = (attempts, datetime.now(timezone.utc) + timedelta(seconds=60) if attempts >= 5 else None)
                self._append("anonymous", "auth.failed", ident)
                return None
            self._failures.pop(ident, None)
            self._append(ident, "auth.succeeded", ident)
            return _public_user(user)

    def vault_put(self, record, actor="system"):
        if not isinstance(record, dict):
            raise ValueError("Credential yozuvi noto‘g‘ri.")
        ident = _identifier(record.get("id") or f"cred-{uuid4().hex}")
        with self._lock, self._db:
            old = self._get("vault", ident) or {}
            value = {**old, **record, "id": ident}
            kind = value.get("kind")
            if not isinstance(kind, str) or kind not in {"windows", "ssh", "ad", "snmp", "onvif", "restconf"}:
                raise ValueError("Hisob turi Windows, SSH, AD, SNMPv3, ONVIF yoki RESTCONF bo‘lishi kerak.")
            if kind in {"onvif", "restconf"}:
                value.setdefault("port", 443)
            scope = value.get("scope") or value.get("scopes")
            profile = value.get("equipmentProfile")
            if profile not in (None, ""):
                if kind != "snmp" or not isinstance(profile, str) or profile not in SNMP_EQUIPMENT_PROFILES:
                    raise ValueError("Qurilma profili qo‘llab-quvvatlanadigan SNMPv3 hisobiga tegishli bo‘lishi kerak.")
                oid = model_oid(value.get("expectedSysObjectId"))
                if oid is None:
                    raise ValueError("SNMPv3 qurilma profili uchun raqamli sysObjectID kiriting.")
                value["expectedSysObjectId"] = oid
            elif "equipmentProfile" in record:
                value.pop("expectedSysObjectId", None)
            elif value.get("expectedSysObjectId") not in (None, ""):
                raise ValueError("sysObjectID faqat SNMPv3 qurilma profili bilan saqlanadi.")
            device_profile = value.get("deviceProfile")
            if device_profile in (None, ""):
                value.pop("deviceProfile", None)
            elif kind != "snmp" or not isinstance(device_profile, str) or device_profile not in DEVICE_PROFILES:
                raise ValueError("Printer va IT IoT profili faqat SNMPv3 hisobiga tegishli bo‘lishi kerak.")
            if kind == "restconf" or profile not in (None, ""):
                address = single_target_ip(scope)
                if address is None:
                    raise ValueError("Bevosita qurilma o‘qishi uchun doira bitta raqamli IP manzil bo‘lishi kerak.")
                value["scope"] = address
            else:
                value["scope"] = _scope(scope)
            if kind == "restconf":
                model = expected_model(value.get("expectedModel"))
                username, password = value.get("username"), value.get("password")
                has_username = isinstance(username, str) and username.strip() and ":" not in username
                has_password = isinstance(password, str) and bool(password)
                if model is None or not has_username or not has_password:
                    raise ValueError("RESTCONF uchun model, foydalanuvchi nomi va parol kerak.")
                value["expectedModel"] = model
                for key, validate in (("expectedHostname", certificate_name), ("caCertPath", local_ca_path)):
                    if value.get(key) not in (None, ""):
                        normalized = validate(value[key])
                        if normalized is None:
                            raise ValueError("RESTCONF uchun sertifikat nomi yoki mahalliy CA fayl yo‘li yaroqsiz.")
                        value[key] = normalized
            value.pop("scopes", None)
            normalize_connection_settings(value["kind"], record, value)
            if "domainAdmin" in value and type(value["domainAdmin"]) is not bool:
                raise ValueError("domainAdmin true/false bo‘lishi kerak.")
            if "advanced" in value and type(value["advanced"]) is not bool:
                raise ValueError("advanced true/false bo‘lishi kerak.")
            if "advanced" in value and value["kind"] != "ad":
                raise ValueError("Katalogni o‘qish sozlamasi faqat Active Directory hisobiga tegishli.")
            value["domainAdmin"] = value.get("domainAdmin", False)
            if value["domainAdmin"] and value["kind"] != "ad":
                raise ValueError("Domain Admin faqat AD tekshiruvlari uchun alohida hisob bo‘lishi mumkin.")
            if "savePassword" in value and type(value["savePassword"]) is not bool:
                raise ValueError("savePassword true/false bo‘lishi kerak.")
            if value.get("savePassword") and not value["domainAdmin"]:
                raise ValueError("Parolni omborda saqlash tanlovi faqat Domain Admin hisobiga tegishli: boshqa hisoblar doim shifrlangan omborda saqlanadi.")
            # TZ 8.1: a Domain Admin password is not stored permanently unless the administrator explicitly chooses so. By default the profile
            # keeps only its non-secret fields in the vault and the password lives in this process's memory (see ``vault_get``).
            # The default applies to profiles created with the new flag. A Domain Admin record written before the opt-in existed has no ``savePassword`` key; when it
            # already holds a vault-encrypted password, that password keeps being honoured (an edit never discards it). Only an explicit ``savePassword: false`` moves it to memory.
            legacy_saved = (value["domainAdmin"] and old.get("domainAdmin") is True and "savePassword" not in value
                            and isinstance(old.get("password"), str) and bool(old["password"]))
            if legacy_saved:
                value["savePassword"] = True
            session_only = value["domainAdmin"] and value.get("savePassword") is not True
            session_secret = None
            if value["domainAdmin"]:
                value["savePassword"] = not session_only
            else:
                value.pop("savePassword", None)
            if session_only:
                supplied = record.get("password")
                session_secret = supplied if isinstance(supplied, str) and supplied else None
                value.pop("password", None)
            elif value["domainAdmin"] and not (isinstance(value.get("password"), str) and value["password"]):
                raise ValueError("Domain Admin parolini shifrlangan omborda saqlash tanlandi: parolni kiriting.")
            if value.get("community"):
                raise ValueError("SNMP hisoblari uchun SNMPv3 ishlatiladi; community saqlanmaydi.")
            if value.get("port") is not None and (type(value["port"]) is not int or not 1 <= value["port"] <= 65535):
                raise ValueError("Credential port 1–65535 oralig‘ida bo‘lishi kerak.")
            for key, item in value.items():
                if isinstance(item, str) and len(item) > (65536 if key in {"privateKey", "knownHosts"} else 4096):
                    raise ValueError(f"Credential maydoni juda katta: {key}")
            value["name"] = str(value.get("name") or value.get("username") or value["kind"])[:120]
            value["createdAt"] = old.get("createdAt", utcnow())
            value["updatedAt"] = utcnow()
            self._put("vault", ident, value)
            if session_only:
                if session_secret is not None:
                    self._session_secrets[ident] = (session_secret, time.monotonic(), str(actor))
            else:
                self._session_secrets.pop(ident, None)
            meta = {"kind": value["kind"], "scope": value["scope"], "domainAdmin": value["domainAdmin"]}
            if value["domainAdmin"]:
                meta["passwordStorage"] = "session" if session_only else "vault"
                if legacy_saved:
                    meta["legacySavedPassword"] = True  # an older record: its encrypted vault password was kept and is now marked as saved
            self._append(actor, "credential.updated" if old else "credential.created", ident, meta)
            return self._redact_credential(value, self._session_secret(ident) is not None)

    @staticmethod
    def _is_session_only(value):
        """True for a Domain Admin profile whose password is held only in memory. A record without the ``savePassword`` key is older than the opt-in: if it holds a
        vault-encrypted password the password is saved (``vault``), not session-only; without one it follows the new default."""
        if not isinstance(value, dict) or value.get("domainAdmin") is not True:
            return False
        if "savePassword" not in value:
            return not (isinstance(value.get("password"), str) and bool(value["password"]))
        return value["savePassword"] is not True

    def _session_secret(self, ident):
        """The in-memory password of a session-only Domain Admin profile, or None when absent or older than ``SESSION_SECRET_SECONDS``."""
        held = self._session_secrets.get(ident)
        if held is None:
            return None
        if time.monotonic() - held[1] > SESSION_SECRET_SECONDS:
            self._session_secrets.pop(ident, None)
            return None
        return held[0]

    @staticmethod
    def _redact_credential(value, session_secret=False):
        secret_names = {field.casefold() for field in SECRET_FIELDS | {"knownHosts"}}
        redacted = {k: v for k, v in value.items() if str(k).casefold() not in secret_names}
        session_only = Store._is_session_only(value)
        redacted.update({"hasPassword": bool(value.get("password")) or (session_only and session_secret), "hasPrivateKey": bool(value.get("privateKey")),
                         "hasKnownHosts": bool(value.get("knownHosts")), "hasAuthKey": bool(value.get("authKey")),
                         "hasPrivKey": bool(value.get("privKey")),
                         # where the password is kept: the encrypted vault, or (Domain Admin default) only in memory for the running audit
                         "passwordStorage": "session" if session_only else ("vault" if value.get("password") else None)})
        return redacted

    def vault_list(self):
        with self._lock:
            return [self._redact_credential(value, self._is_session_only(value) and self._session_secret(value.get("id")) is not None)
                    for value in self._all("vault")]

    def vault_get(self, ident):
        """Engine-only secret retrieval. Never expose directly as an HTTP endpoint.

        A session-only Domain Admin profile gets its password from process memory; once that is gone (restart, release, expiry) the profile has none."""
        with self._lock:
            ident = _identifier(ident)
            value = self._get("vault", ident)
            if self._is_session_only(value):
                secret = self._session_secret(ident)
                value.pop("password", None)
                if secret is not None:
                    value["password"] = secret
            return value

    def vault_release_session(self, identifiers):
        """Forget the in-memory passwords of session-only profiles (called when the audit that used them ends)."""
        with self._lock:
            for ident in identifiers if isinstance(identifiers, (list, tuple, set)) else ():
                if isinstance(ident, str):
                    self._session_secrets.pop(ident, None)

    def vault_release_owner(self, username):
        """SEC-08: a person's session ended (logout, lock, idle expiry, revocation): forget every in-memory high-privilege password that person entered."""
        who = str(username)
        with self._lock:
            for ident in [key for key, held in self._session_secrets.items() if len(held) > 2 and held[2] == who]:
                self._session_secrets.pop(ident, None)

    def vault_is_privileged(self, ident):
        """True when the stored profile is a Domain Admin one (using it needs the operator to confirm their own password again)."""
        with self._lock:
            record = self._get("vault", _identifier(ident))
            return bool(record and record.get("domainAdmin") is True)

    def vault_delete(self, ident, actor="system"):
        ident = _identifier(ident)
        with self._lock, self._db:
            found = self._get("vault", ident) is not None
            self._session_secrets.pop(ident, None)
            if found:
                self._db.execute("DELETE FROM records WHERE collection='vault' AND id=?", (ident,))
                self._append(actor, "credential.deleted", ident)
            return found

    def save_run(self, snapshot, actor="engine"):
        if not isinstance(snapshot, dict):
            raise ValueError("Audit natijasi obyekt bo‘lishi kerak.")
        # SEC-20: a snapshot never keeps a credential. A credential-named field or a private-key / hash / header shape that reached it is replaced before it is stored (evidence mode: gentle, deterministic, idempotent).
        value = redaction.redact_value(snapshot, evidence=True)  # builds new containers; strings are immutable, so no separate deep copy is needed
        value.pop("findingWorkflow", None)
        value.pop("snapshotIntegrity", None)
        ident = _identifier(value.get("auditId") or value.get("id"), "Audit ID")
        value["auditId"] = ident
        if not isinstance(value.get("devices", []), list) or not isinstance(value.get("findings", []), list):
            raise ValueError("devices/findings ro‘yxat bo‘lishi kerak.")
        terminal = bool(value.get("complete")) or value.get("resultStatus") in {"complete", "stopped", "failed", "interrupted"}
        with self._lock, self._db:
            old = self._get("runs", ident)
            if old and (old.get("complete") or old.get("resultStatus") in {"complete", "stopped", "failed", "interrupted"}):
                if canonical(old) != canonical(value):
                    raise ValueError("Yakunlangan audit snapshot’i o‘zgarmas; yangi audit yarating.")
                return self.get_run(ident)
            self._put("runs", ident, value)
            if not old or terminal:
                self._append(actor, "audit.finalized" if terminal else "audit.started", ident,
                             {"source": value.get("source"), "sha256": hashlib.sha256(canonical(value)).hexdigest(), "partial": bool(value.get("partial"))})
            return self.get_run(ident)

    def get_run(self, ident):
        ident = _identifier(ident, "Audit ID")
        with self._lock:
            value = self._get("runs", ident)
            if value is None:
                return None
            digest = hashlib.sha256(canonical(value)).hexdigest()
            value["findingWorkflow"] = {item["findingId"]: item for item in self._all("workflow") if item.get("auditId") == ident}
            value["snapshotIntegrity"] = {"algorithm": "SHA-256", "sha256": digest, "encryptedRecordAuthenticated": True}
            return value

    def save_neighbor_capture(self, snapshot, scope_intervals, actor):
        # Record IDs are visible in the SQLite index. Use a keyed scope tag to protect the IP range.
        scope_key = hmac.new(self._key, b"neighbor-scope\0" + canonical(scope_intervals), hashlib.sha256).hexdigest()[:20]
        prefix = f"neighbor-{scope_key}-"
        fingerprint = snapshot["provenance"]["inventoryFingerprint"]
        with self._lock:
            latest = self._db.execute(
                "SELECT id,payload FROM records WHERE collection='runs' AND id GLOB ? ORDER BY updated_at DESC,rowid DESC LIMIT 1",
                (prefix + "*",),
            ).fetchone()
            if latest:
                previous = self._decode("runs", latest[0], latest[1])
                if previous.get("provenance", {}).get("inventoryFingerprint") == fingerprint:
                    return latest[0], False
            ident = prefix + uuid4().hex
            self.save_run({**snapshot, "auditId": ident}, actor=actor)
            return ident, True

    def list_runs(self, limit=100):
        with self._lock:
            rows = self._db.execute("SELECT id FROM records WHERE collection='runs' AND id NOT GLOB 'neighbor-*' "
                                    "ORDER BY updated_at DESC,id LIMIT ?", (max(1, min(int(limit), 10000)),)).fetchall()
            return [self.get_run(row[0]) for row in rows]

    @staticmethod
    def workflow_ids(run) -> set:
        """Identifiers the finding workflow may be kept for in one audit: its findings and its candidate-only vulnerability records."""
        from .vuln_records import build_records
        ids = set()
        for item in list(run.get("findings", [])) + [f for device in run.get("devices", []) if isinstance(device, dict) for f in device.get("findings", [])]:
            if isinstance(item, dict):
                ids.add(str(item.get("id") or item.get("findingId")))
        records = run.get("vulnerabilities") if isinstance(run.get("vulnerabilities"), list) else build_records(run)
        ids.update(str(item["workflowId"]) for item in records if isinstance(item, dict) and item.get("workflowId"))
        return ids

    def update_finding(self, run_id, finding_id, patch, actor="system"):
        run_id, finding_id = _identifier(run_id), _identifier(finding_id)
        if not isinstance(patch, dict) or len(canonical(patch)) > 65536:
            raise ValueError("Finding o‘zgarishi noto‘g‘ri yoki juda katta.")
        allowed = {"status", "owner", "dueDate", "note", "evidence", "riskExpiresAt", "falsePositiveReason"}
        if set(patch) - allowed:
            raise ValueError("O‘zgartirishga ruxsat etilmagan finding maydoni bor.")
        with self._lock, self._db:
            run = self._get("runs", run_id)
            if run is None:
                raise KeyError("Audit topilmadi.")
            if finding_id not in self.workflow_ids(run):
                raise KeyError("Finding shu auditda topilmadi.")
            key = f"{run_id}:{finding_id}"
            old = self._get("workflow", key) or {"auditId": run_id, "findingId": finding_id, "status": "discovered", "history": []}
            reason = patch.get("falsePositiveReason")
            value = {**old, **{field: item for field, item in patch.items() if field != "falsePositiveReason"}}
            if not isinstance(value["status"], str) or value["status"] not in FINDING_STATES:
                raise ValueError("Finding holati noto‘g‘ri.")
            if any(field in value and value[field] is not None and not isinstance(value[field], str) for field in ("owner", "note", "dueDate", "riskExpiresAt")):
                raise ValueError("Finding matn/sana maydonlari satr bo‘lishi kerak.")
            proof = value.get("evidence")
            evidence_present = bool(proof.strip()) if isinstance(proof, str) else isinstance(proof, (dict, list)) and bool(proof)
            if value["status"] in {"resolved", "false_positive"} and not evidence_present:
                raise ValueError("Yopilgan yoki false positive finding uchun dalil kerak.")
            if value["status"] == "risk_accepted":
                if not str(value.get("note", "")).strip() or not value.get("riskExpiresAt"):
                    raise ValueError("Qabul qilingan risk uchun sabab va amal qilish muddati kerak.")
                if _date(value["riskExpiresAt"]) <= datetime.now(timezone.utc):
                    raise ValueError("Risk muddati kelajakda bo‘lishi kerak.")
            if value.get("dueDate"):
                datetime.fromisoformat(str(value["dueDate"]).replace("Z", "+00:00"))
            if len(str(value.get("owner", ""))) > 120 or len(str(value.get("note", ""))) > 10000:
                raise ValueError("Owner yoki izoh juda katta.")
            event = {"at": utcnow(), "actor": str(actor)[:128], "changes": copy.deepcopy(patch)}
            if patch.get("status") == "false_positive":
                # VUL-12: an explicit operator decision with a written reason, its author and date; the evidence of the finding is never touched.
                text = " ".join(reason.split()) if isinstance(reason, str) else ""
                if not 10 <= len(text) <= 2000 or not text.isprintable():
                    raise ValueError("«Soxta topilma» uchun sabab (10–2000 belgi, oddiy matn) majburiy: nega bu topilma noto‘g‘ri ekanini yozing.")
                value["falsePositive"] = {"reason": text, "by": event["actor"], "at": event["at"]}
            elif isinstance(reason, str) and reason.strip():
                raise ValueError("Sabab faqat «Soxta topilma» holati bilan beriladi.")
            if old.get("status") == "false_positive" and value["status"] != "false_positive" and isinstance(old.get("falsePositive"), dict):
                value["falsePositiveHistory"] = list(old.get("falsePositiveHistory") or []) + [
                    {**old["falsePositive"], "withdrawnAt": event["at"], "withdrawnBy": event["actor"], "newStatus": value["status"]}]
                value["falsePositive"] = None
            value["history"] = old["history"] + [event]
            value["updatedAt"] = event["at"]
            self._put("workflow", key, value)
            self._append(actor, "finding.updated", key, {"status": value["status"], "fields": sorted(patch)})
            return value

    def record_retest(self, run_id, finding_id, entry, actor="system"):
        """VUL-17: keep one retest result in the finding workflow of an audit; the audit snapshot itself is never changed.

        Only a ``closed`` outcome (fresh pass evidence, verified device) may mark the finding resolved. ``present`` reopens a
        resolved finding and sends a "retest" one back to remediation; ``insufficient`` never closes anything.
        """
        run_id, finding_id = _identifier(run_id), _identifier(finding_id)
        if not isinstance(entry, dict) or entry.get("outcome") not in {"closed", "present", "insufficient"} or len(canonical(entry)) > 1024 * 1024:
            raise ValueError("Qayta tekshiruv natijasi noto‘g‘ri yoki juda katta.")
        with self._lock, self._db:
            run = self._get("runs", run_id)
            if run is None:
                raise KeyError("Audit topilmadi.")
            if finding_id not in self.workflow_ids(run):
                raise KeyError("Finding shu auditda topilmadi.")
            key = f"{run_id}:{finding_id}"
            old = self._get("workflow", key) or {"auditId": run_id, "findingId": finding_id, "status": "discovered", "history": []}
            status = old.get("status", "discovered")
            if entry["outcome"] == "closed":
                status = "resolved"
            elif entry["outcome"] == "present":
                status = "reappeared" if status == "resolved" else ("remediation" if status == "retest" else status)
            elif status in {"retest", "remediation"}:
                status = "insufficient_evidence"
            at = utcnow()
            value = {**old, "status": status, "retests": list(old.get("retests") or []) + [entry]}
            if entry["outcome"] == "closed":
                value["evidence"] = "Qayta tekshiruv " + entry["id"] + ": " + str(entry.get("reason", ""))[:1000]
            if old.get("status") == "false_positive" and status != "false_positive" and isinstance(old.get("falsePositive"), dict):
                # The same rule as an operator's own status change: a «soxta topilma» mark that no longer holds moves to the history, it is not deleted.
                value["falsePositiveHistory"] = list(old.get("falsePositiveHistory") or []) + [
                    {**old["falsePositive"], "withdrawnAt": at, "withdrawnBy": str(actor)[:128], "newStatus": status, "withdrawnByRetest": entry["id"]}]
                value["falsePositive"] = None
            event = {"at": at, "actor": str(actor)[:128], "changes": {"retest": {"id": entry["id"], "outcome": entry["outcome"], "sha256": entry.get("sha256")},
                                                                        **({"status": status} if status != old.get("status", "discovered") else {})}}
            value["history"] = list(old["history"]) + [event]
            value["updatedAt"] = at
            self._put("workflow", key, value)
            self._append(actor, "finding.retested", key, {"outcome": entry["outcome"], "status": status, "retest": entry["id"]})
            return value

    # ---- RISK-03 / RISK-05 / RISK-06 / RISK-16: the operator's records of the risk formula (workflow layer; an audit snapshot never holds them)

    def get_risk_asset(self, kind, key):
        from .risk_inputs import validate_asset_key
        key = validate_asset_key(kind, key)
        with self._lock:
            return self._get("riskasset", f"{kind}:{key}")

    def list_risk_assets(self):
        with self._lock:
            return sorted(self._all("riskasset"), key=lambda item: (str(item.get("kind")), str(item.get("key"))))

    def set_risk_asset(self, kind, key, patch, actor="system"):
        """Set or clear the criticality (device or group) and the internet-facing flag (device) of one asset. Records the author, date and reason."""
        from .risk_inputs import apply_asset_patch, validate_asset_key
        key = validate_asset_key(kind, key)
        with self._lock, self._db:
            value = apply_asset_patch(self._get("riskasset", f"{kind}:{key}"), kind, key, patch, str(actor)[:128], utcnow())
            self._put("riskasset", f"{kind}:{key}", value)
            self._append(actor, "risk.asset.updated", f"{kind}:{key}", {"fields": sorted(patch), "criticality": (value["criticality"] or {}).get("level"),
                                                                       "internetFacing": (value["internetFacing"] or {}).get("value")})
            return value

    def set_asset_profile(self, asset_id, patch, actor="system"):
        """LAN-06: owner and location of one inventory asset, written by an operator. Audit-logged; never touches a stored audit."""
        from .asset_profiles import PROFILE_LIMIT, apply_patch
        from .risk_inputs import validate_asset_key
        asset_id = validate_asset_key("device", asset_id)
        with self._lock, self._db:
            old = self._get("assetprofile", asset_id)
            if old is None and len(self._all("assetprofile")) >= PROFILE_LIMIT:
                raise ValueError("Aktiv kartalari soni operatsion chegaradan oshdi.")
            value = apply_patch(old, asset_id, patch, str(actor)[:128], utcnow())
            self._put("assetprofile", asset_id, value)
            self._append(actor, "inventory.profile.updated", asset_id, {"fields": sorted(patch)})
            return value

    def list_mitigations(self):
        with self._lock:
            return sorted(self._all("mitigation"), key=lambda item: (str(item.get("createdAt")), str(item.get("id"))), reverse=True)

    def add_mitigation(self, payload, known_record, actor="system"):
        """RISK-06: a confirmed mitigation of one vulnerability record. ``known_record`` is the record (from a stored snapshot) the id points at."""
        from .risk_inputs import validate_mitigation
        with self._lock, self._db:
            value = validate_mitigation(payload, known_record=known_record, actor=str(actor)[:128], now=utcnow())
            if len(self._all("mitigation")) >= 5000:
                raise ValueError("Himoya choralari soni operatsion chegaradan oshdi; muddati o‘tgan yozuvlar saqlangan holda yangilari qo‘shilmaydi.")
            value["id"] = "mit-" + uuid4().hex[:20]
            self._put("mitigation", value["id"], value)
            self._append(actor, "risk.mitigation.added", value["id"], {"recordId": value["recordId"], "expiresAt": value["expiresAt"]})
            return value

    def revoke_mitigation(self, ident, reason, actor="system"):
        from .risk_inputs import revoke_mitigation
        ident = _identifier(ident, "Himoya chorasi ID")
        with self._lock, self._db:
            old = self._get("mitigation", ident)
            if old is None:
                raise KeyError("Himoya chorasi topilmadi.")
            value = revoke_mitigation(old, reason, str(actor)[:128], utcnow())
            self._put("mitigation", ident, value)
            self._append(actor, "risk.mitigation.revoked", ident, {"recordId": value["recordId"]})
            return value

    # -- SET-12: exceptions to findings --------------------------------------------------------------------
    def list_exceptions(self):
        with self._lock:
            return sorted(self._all("exception"), key=lambda item: (str(item.get("createdAt")), str(item.get("id"))), reverse=True)

    def add_exception(self, payload, actor="system"):
        from .finding_exceptions import ACTIVE_LIMIT, validate_new
        with self._lock, self._db:
            value = validate_new(payload, actor=actor, now=datetime.now(timezone.utc))
            if len(self._all("exception")) >= ACTIVE_LIMIT:
                raise ValueError("Istisnolar soni operatsion chegaradan oshdi; keraksiz yozuvlarni bekor qiling.")
            value["id"] = "exc-" + uuid4().hex[:20]
            self._put("exception", value["id"], value)
            self._append(actor, "exception.created", value["id"], {"checkId": value["object"]["checkId"], "device": value["object"]["device"], "expiresAt": value["expiresAt"]})
            return value

    def revoke_exception(self, ident, reason, actor="system"):
        from .finding_exceptions import revoke
        ident = _identifier(ident, "Istisno ID")
        with self._lock, self._db:
            old = self._get("exception", ident)
            if old is None:
                raise KeyError("Istisno topilmadi.")
            value = revoke(old, reason, actor, datetime.now(timezone.utc))
            self._put("exception", ident, value)
            self._append(actor, "exception.revoked", ident, {"checkId": value["object"]["checkId"]})
            return value

    def risk_inputs(self):
        """The operator's inputs as they stand now (no clock: the caller adds ``at``)."""
        from .risk_inputs import build_inputs
        with self._lock:
            return build_inputs(self._all("riskasset"), self._all("mitigation"))

    def list_reassessments(self, audit_id):
        audit_id = _identifier(audit_id, "Audit ID")
        with self._lock:
            return sorted((item for item in self._all("reassessment") if item.get("auditId") == audit_id), key=lambda item: item.get("version", 0))

    def add_reassessment(self, audit_id, build, actor="system"):
        """RISK-16: store a new version next to the original snapshot. ``build(run, versions)`` returns the record (without number and author) or raises."""
        audit_id = _identifier(audit_id, "Audit ID")
        with self._lock, self._db:
            run = self._get("runs", audit_id)
            if run is None:
                raise KeyError("Audit topilmadi.")
            versions = sorted((item for item in self._all("reassessment") if item.get("auditId") == audit_id), key=lambda item: item.get("version", 0))
            number = (versions[-1]["version"] if versions else 0) + 1
            value = build(run, versions)
            value = {**value, "auditId": audit_id, "version": number, "by": str(actor)[:128], "at": utcnow()}
            self._put("reassessment", f"{audit_id}:{number}", value)
            self._append(actor, "risk.reassessed", f"{audit_id}:{number}", {"version": number, "reason": str(value.get("reason", ""))[:200]})
            return value

    def get_inventory(self):
        from .configuration_evidence import is_configuration_snapshot
        from .asset_profiles import card_view
        from .device_classification import classify
        from .scope import address_in_scope
        with self._lock:
            runs = sorted(self._all("runs"), key=lambda item: item.get("finishedAt") or item.get("startedAt") or "")
        assets = {}
        no_response_states = {"unreachable", "no_response", "not_responding"}
        inconclusive_states = {"pending", "checking", "error", "failed"}
        for run in runs:
            if is_configuration_snapshot(run):
                continue
            at = run.get("finishedAt") or run.get("startedAt") or ""
            network = run.get("source") == "network"
            seen_or_inconclusive = set()
            unanswered = set()
            has_target_results = False
            for device in run.get("devices", []):
                if not isinstance(device, dict) or not isinstance(device.get("ip"), str):
                    continue
                try:
                    address = str(ipaddress.ip_address(device["ip"]))
                except ValueError:
                    continue
                status = str(device.get("status", "")).lower()
                responsive = device.get("responsive")
                has_target_results |= "responsive" in device or "completedNetworkChecks" in device or status in no_response_states
                if status in no_response_states and responsive is not True and device.get("completedNetworkChecks") is not False:
                    unanswered.add(address)
                    continue
                seen_or_inconclusive.add(address)
                if status in no_response_states or status in inconclusive_states or (network and responsive is False):
                    continue
                mac = normalize_mac(device.get("mac"))
                ident = inventory_id(address, mac)
                previous = assets.get(ident)
                was_missing = previous is not None and previous["lifecycle"] == "missing"
                observation = "new" if previous is None else "observed"
                if was_missing and network:
                    observation = "reappeared"
                keep_missing = was_missing and not network
                history = (previous.get("history", []) if previous else []) + [{"auditId": run["auditId"], "at": at, "state": observation, "source": run.get("source")}]
                assets[ident] = {**copy.deepcopy(device), "id": ident, "ip": address, "mac": mac,
                                 "identityBasis": "ip_mac" if mac else "ip_only",
                                 "lifecycle": "missing" if keep_missing else observation,
                                 "firstSeen": previous["firstSeen"] if previous else at, "lastSeen": at,
                                 "lastAuditId": run["auditId"], "lastDeviceId": device.get("id"),
                                 "observationCount": (previous["observationCount"] if previous else 0) + 1,
                                 "history": history[-200:]}
                if keep_missing:
                    assets[ident]["observationNote"] = previous["observationNote"]
                if previous and run.get("source") == "neighbor_cache":
                    earlier = previous.get("earlierEvidence") if previous.get("source") == "neighbor_cache" else {
                        "auditId": previous["lastAuditId"], "deviceId": previous["lastDeviceId"],
                    }
                    if earlier and earlier.get("deviceId"):
                        assets[ident]["earlierEvidence"] = earlier
                        for field in ("name", "type", "category", "vendor", "os", "model", "owner", "location"):
                            if previous.get(field):
                                assets[ident][field] = previous[field]
            # Imported/partial runs cannot prove another asset disappeared.
            if not network or run.get("complete") is not True or run.get("partial") or run.get("resultStatus") not in (None, "complete"):
                continue
            configuration = run.get("configuration", {})
            if not isinstance(configuration, dict):
                continue
            exclusions = configuration.get("exclusions", [])
            pinned = configuration.get("resolvedHostnames")
            legacy_aggregate = not has_target_results and "resolvedHostnames" not in configuration
            for asset in assets.values():
                address = asset["ip"]
                if address in seen_or_inconclusive or (not legacy_aggregate and address not in unanswered):
                    continue
                hostname = pinned.get(address) if address in unanswered and isinstance(pinned, dict) else None
                if not _inventory_scope_contains(address, run.get("scope", ""), hostname) or address_in_scope(address, exclusions):
                    continue
                asset["lifecycle"] = "missing"
                asset["history"] = (asset["history"] + [{"auditId": run["auditId"], "at": at, "state": "missing", "source": "network"}])[-200:]
                asset["observationNote"] = "So‘nggi tegishli auditda javob kuzatilmadi; qurilma o‘chirilganligi isbotlanmagan."
        with self._lock:
            profiles = {item.get("assetId"): item for item in self._all("assetprofile")}
            criticality = {item.get("key"): item.get("criticality") for item in self._all("riskasset") if item.get("kind") == "device"}
        for asset in assets.values():
            if not isinstance(asset.get("classification"), dict):  # an audit made before LAN-05 stored none: derive it from the stored evidence, marked as computed now
                asset["classification"] = {**classify(asset), "computedOnRead": True}
            # LAN-06: what the operator wrote on the card (owner, location) and the device-level criticality they set; the audit evidence itself is untouched.
            asset["profile"] = {**card_view(profiles.get(asset["id"]), asset), "criticality": criticality.get(asset["id"])}
        return sorted(assets.values(), key=lambda item: (ipaddress.ip_address(item["ip"]).version, int(ipaddress.ip_address(item["ip"])), item["id"]))

    def prune_runs(self, days, actor="administrator"):
        """Explicit administrative retention action; never called automatically.

        Finished snapshots older than the retention interval and their separate
        workflow records are removed together. Audit log hashes remain. Running,
        paused, undated and recently finished snapshots are always retained.
        """
        if type(days) is not int or not 1 <= days <= 36500:
            raise ValueError("Saqlash muddati 1–36500 kun oralig‘ida bo‘lishi kerak.")
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        deleted, retained_running, held = [], 0, 0
        with self._lock, self._db:
            holds = self._active_hold_ids()
            for run in self._all("runs"):
                terminal = bool(run.get("complete")) or run.get("resultStatus") in {"complete", "stopped", "failed", "interrupted"}
                if not terminal or run.get("resultStatus") in {"running", "paused"}:
                    retained_running += 1
                    continue
                if run.get("auditId") in holds:  # SET-19: an audit under legal hold is never removed by a retention action
                    held += 1
                    continue
                try:
                    finished = _date(run.get("finishedAt"))
                except (ValueError, TypeError):
                    continue
                if finished < cutoff:
                    deleted.append(run["auditId"])
            if deleted:
                self._db.executemany("DELETE FROM records WHERE collection='runs' AND id=?", [(ident,) for ident in deleted])
                removed = set(deleted)
                for workflow in self._all("workflow"):
                    if workflow.get("auditId") in removed:
                        key = f"{workflow['auditId']}:{workflow['findingId']}"
                        self._db.execute("DELETE FROM records WHERE collection='workflow' AND id=?", (key,))
                for version in self._all("reassessment"):
                    if version.get("auditId") in removed:
                        self._db.execute("DELETE FROM records WHERE collection='reassessment' AND id=?", (f"{version['auditId']}:{version['version']}",))
                for ident in deleted:
                    self._delete_report_records(ident)
            result = {"deletedCount": len(deleted), "deletedIds": deleted, "retainedRunning": retained_running, "retainedLegalHold": held,
                      "cutoff": cutoff.isoformat().replace("+00:00", "Z"), "retentionDays": days}
            self._append(actor, "retention.pruned", details={key: value for key, value in result.items() if key != "deletedIds"})
            return result

    # -- SET-19: legal holds, the dry-run of a retention action, archives and the confirmed deletion ---------------------------------
    def _active_hold_ids(self):
        return {item["auditId"] for item in self._all("legalhold") if isinstance(item, dict) and item.get("auditId") and not item.get("releasedAt")}

    def list_legal_holds(self):
        with self._lock:
            return sorted(self._all("legalhold"), key=lambda item: (str(item.get("at")), str(item.get("auditId"))), reverse=True)

    def set_legal_hold(self, audit_id, reason, actor="system"):
        from .policy_versions import clean_reason
        audit_id = _identifier(audit_id, "Audit ID")
        reason = clean_reason(reason, required=True)
        with self._lock, self._db:
            if self._get("runs", audit_id) is None:
                raise KeyError("Audit topilmadi.")
            old = self._get("legalhold", audit_id) or {}
            if old and not old.get("releasedAt"):
                raise ValueError("Bu audit allaqachon yuridik ushlab turish ostida.")
            history = list(old.get("history") or [])
            if old:
                history.append({key: old.get(key) for key in ("reason", "by", "at", "releasedAt", "releasedBy", "releaseReason")})
            value = {"auditId": audit_id, "reason": reason, "by": str(actor)[:128], "at": utcnow(), "releasedAt": None, "releasedBy": None, "releaseReason": None, "history": history[-50:]}
            self._put("legalhold", audit_id, value)
            self._append(actor, "retention.hold.set", audit_id, {"reason": reason[:200]})
            return value

    def release_legal_hold(self, audit_id, reason, actor="system"):
        from .policy_versions import clean_reason
        audit_id = _identifier(audit_id, "Audit ID")
        reason = clean_reason(reason, required=True)
        with self._lock, self._db:
            old = self._get("legalhold", audit_id)
            if old is None or old.get("releasedAt"):
                raise KeyError("Bu audit uchun faol ushlab turish yo‘q.")
            value = {**old, "releasedAt": utcnow(), "releasedBy": str(actor)[:128], "releaseReason": reason}
            self._put("legalhold", audit_id, value)
            self._append(actor, "retention.hold.released", audit_id, {"reason": reason[:200]})
            return value

    def retention_rows(self):
        """One light row per stored audit (no snapshot content): what a retention plan needs to decide, including the snapshot's SHA-256."""
        with self._lock:
            holds = self._active_hold_ids()
            workflow = {}
            for item in self._all("workflow"):
                workflow[item.get("auditId")] = workflow.get(item.get("auditId"), 0) + 1
            rows = []
            for run in self._all("runs"):
                status = run.get("resultStatus")
                terminal = (bool(run.get("complete")) or status in {"complete", "stopped", "failed", "interrupted"}) and status not in {"running", "paused"}
                ident = run.get("auditId")
                rows.append({"id": ident, "source": run.get("source"), "scope": str(run.get("scope") or "")[:200], "startedAt": run.get("startedAt"), "finishedAt": run.get("finishedAt"),
                             "status": status, "terminal": terminal, "findingCount": len(run.get("findings") or []), "deviceCount": len(run.get("devices") or []),
                             "sha256": hashlib.sha256(canonical(run)).hexdigest(), "workflowCount": workflow.get(ident, 0), "legalHold": ident in holds})
            return rows

    def prune_preview(self, days, now=None):
        """What ``prune_runs(days)`` would remove, counted without a batch limit: ``{"candidates", "withWorkflow", "workflowRecords", "held"}``."""
        cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=days)
        result = {"candidates": 0, "withWorkflow": 0, "workflowRecords": 0, "held": 0}
        for row in self.retention_rows():
            if not row["terminal"]:
                continue
            try:
                if _date(row["finishedAt"]) >= cutoff:
                    continue
            except (ValueError, TypeError):
                continue
            if row["legalHold"]:
                result["held"] += 1
                continue
            result["candidates"] += 1
            if row["workflowCount"]:
                result["withWorkflow"] += 1
                result["workflowRecords"] += row["workflowCount"]
        return result

    def retention_plan(self, classes=None, overrides=None, now=None):
        """The dry-run: nothing is changed. ``archiveSha256`` identifies exactly the audits a deletion of ``classes`` would remove."""
        from . import retention
        settings = self.get_settings()
        now = now or datetime.now(timezone.utc)
        selected = retention.clean_classes(classes) if classes is not None else list(retention.DELETABLE)
        selected = [item for item in selected if item in retention.DELETABLE]
        plan = retention.build_plan(self.retention_rows(), settings.get("retention"), settings.get("retentionDays"), now, selected, overrides)
        ordered = [item for kind in selected for item in plan["classes"][kind]["items"] if not item["blocked"]]
        plan["archiveSha256"] = retention.archive_digest(ordered)
        plan["selected"] = selected
        plan["logs"] = self.log_retention_summary(plan["periods"]["logDays"], now)
        return plan

    def log_retention_summary(self, days, now):
        from . import retention
        cutoff = (now - timedelta(days=days)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        with self._lock:
            total = self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            older = sum(1 for _ in self._events_before(cutoff, retention.LOG_ARCHIVE_LIMIT))
        return {"days": days, "cutoff": cutoff, "eventCount": total, "olderCount": older, "deletable": False, "note": retention.LOG_NOTE}

    def _events_before(self, cutoff, limit):
        for seq, payload in self._db.execute("SELECT seq,payload FROM events ORDER BY seq"):
            event = self._decode("events", str(seq), payload)
            if str(event.get("at")) >= cutoff or limit <= 0:
                return
            limit -= 1
            yield event

    def log_archive(self, days, actor="system", now=None):
        """The events older than ``days`` as a read-only export. The log itself is not changed."""
        from . import retention
        now = now or datetime.now(timezone.utc)
        cutoff = (now - timedelta(days=days)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        with self._lock, self._db:
            events = list(self._events_before(cutoff, retention.LOG_ARCHIVE_LIMIT))
            verification = self.verify_log()
            blob, digest = retention.build_log_archive(events, days=days, cutoff=cutoff, created_at=utcnow(), created_by=str(actor)[:128], verification=verification)
            self._append(actor, "retention.log_archived", details={"days": days, "count": len(events), "sha256": digest})
        return blob, digest, len(events)

    def retention_archive(self, classes, overrides, actor="system", now=None):
        """The read-only archive of the audits ``apply_retention`` would remove for the same selection, and its SHA-256 (``archiveSha256``)."""
        from . import retention
        with self._lock, self._db:
            plan = self.retention_plan(classes, overrides, now)
            ids = [item["id"] for kind in plan["selected"] for item in plan["classes"][kind]["items"] if not item["blocked"]]
            runs = [self.get_run(ident) for ident in ids]
            runs = [run for run in runs if run is not None]
            blob, digest = retention.build_archive(runs, kind="+".join(plan["selected"]), created_at=utcnow(), created_by=str(actor)[:128], periods=plan["periods"])
            if digest != plan["archiveSha256"]:
                raise RuntimeError("Arxiv tarkibi rejaga mos kelmadi.")
            self._append(actor, "retention.archived", details={"classes": plan["selected"], "count": len(runs), "archiveSha256": digest})
        return blob, digest, len(runs)

    def apply_retention(self, request, actor="system", now=None):
        """Delete what the plan lists, after every confirmation in ``request`` (see ``retention.validate_apply``) holds. Nothing is deleted otherwise."""
        with self._lock, self._db:
            plan = self.retention_plan(request["classes"], request["overrides"], now)
            selected = plan["selected"]
            items = [(kind, item) for kind in selected for item in plan["classes"][kind]["items"] if not item["blocked"]]
            archived = False
            if request["archiveSha256"]:
                if request["archiveSha256"] != plan["archiveSha256"]:
                    raise ValueError("Arxiv hozirgi o‘chirish ro‘yxatiga mos emas (ro‘yxat o‘zgargan). Arxivni qayta oling.")
                archived = True
            elif not request["withoutArchive"]:
                raise ValueError("Arxiv yoki «arxivsiz o‘chirish» tasdig‘i kerak.")
            with_workflow = [item for _, item in items if item["workflowCount"]]
            if with_workflow and not request["confirmWorkflow"]:
                raise ValueError(f"{len(with_workflow)} ta audit topilma jarayoni yozuvlari bilan bog‘langan ({sum(item['workflowCount'] for item in with_workflow)} yozuv). "
                                 "Ular ham o‘chirilishini aniq tasdiqlang; aks holda hech narsa o‘chirilmaydi.")
            deleted, workflow_deleted, reassessments = [], 0, 0
            holds = self._active_hold_ids()
            for kind, item in items:
                ident = item["id"]
                run = self._get("runs", ident)
                if run is None or ident in holds:
                    continue
                if hashlib.sha256(canonical(run)).hexdigest() != item["sha256"]:
                    continue
                self._db.execute("DELETE FROM records WHERE collection='runs' AND id=?", (ident,))
                removed = 0
                for flow in self._all("workflow"):
                    if flow.get("auditId") == ident:
                        self._db.execute("DELETE FROM records WHERE collection='workflow' AND id=?", (f"{ident}:{flow['findingId']}",))
                        removed += 1
                for version in self._all("reassessment"):
                    if version.get("auditId") == ident:
                        self._db.execute("DELETE FROM records WHERE collection='reassessment' AND id=?", (f"{ident}:{version['version']}",))
                        reassessments += 1
                workflow_deleted += removed
                report_copies = self._delete_report_records(ident)
                deleted.append((kind, ident))
                self._append(actor, "retention.deleted", ident, {"class": kind, "sha256": item["sha256"], "finishedAt": item["finishedAt"], "source": item["source"],
                                                                 "workflowRecords": removed, "reportCopies": report_copies, "archived": archived, "archiveSha256": request["archiveSha256"]})
            per_class = {kind: sum(1 for entry in deleted if entry[0] == kind) for kind in selected}
            result = {"deletedCount": len(deleted), "deletedIds": [ident for _, ident in deleted][:200], "perClass": per_class, "workflowRecordsDeleted": workflow_deleted,
                      "reassessmentsDeleted": reassessments, "blockedByHold": sum(plan["classes"][kind]["blockedByHold"] for kind in selected),
                      "moreCandidates": sum(plan["classes"][kind]["moreCount"] for kind in selected), "archived": archived,
                      "archiveSha256": request["archiveSha256"], "periods": plan["periods"], "asOf": plan["asOf"]}
            self._append(actor, "retention.applied", details={key: value for key, value in result.items() if key != "deletedIds"} | {"confirmedWorkflow": request["confirmWorkflow"]})
            return result

    def backup(self, password):
        _password(password)
        with self._lock, self._db:
            if not self.verify_log()["valid"]:
                raise RuntimeError("Audit jurnali buzilgan; zaxira yaratish to‘xtatildi.")
            self._append("administrator", "backup.created")
            records = [{"collection": c, "id": i, "value": self._decode(c, i, p)} for c, i, p in self._db.execute("SELECT collection,id,payload FROM records ORDER BY collection,id")]
            events = list(reversed(self.list_events(10000)))
            # Export the entire chain, not an silently truncated tail.
            total = self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if total > 10000:
                events = [self._decode("events", str(seq), payload) for seq, payload in self._db.execute("SELECT seq,payload FROM events ORDER BY seq")]
            files = []
            knowledge_path = self.directory / "knowledge" / "current.arkkb"
            if knowledge_path.is_symlink() or knowledge_path.parent.is_symlink():
                raise ValueError("Knowledge zaxira yo‘li symlink bo‘lishi mumkin emas.")
            if knowledge_path.exists():
                if knowledge_path.stat().st_size > 32 * 1024 * 1024:
                    raise ValueError("Bilim paketi 32 MiB chegarasidan katta.")
                knowledge_blob = knowledge_path.read_bytes()
                files.append({"path": "knowledge/current.arkkb", "sha256": hashlib.sha256(knowledge_blob).hexdigest(),
                              "base64": base64.b64encode(knowledge_blob).decode("ascii")})
            raw = canonical({"schemaVersion": "1.0", "createdAt": utcnow(), "records": records, "events": events, "files": files,
                             "manifest": backup_manifest(records, events, files)})
        if len(raw) > MAX_BACKUP:
            raise ValueError("Portable zaxira 128 MiB chegarasidan katta.")
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF_ROUNDS)
        return BACKUP_MAGIC + salt + nonce + AESGCM(key).encrypt(nonce, raw, BACKUP_MAGIC + salt)

    def restore(self, password, blob, knowledge_validator=None):
        _password(password)
        if not isinstance(blob, bytes) or not blob.startswith(BACKUP_MAGIC) or not len(BACKUP_MAGIC) + 44 <= len(blob) <= MAX_BACKUP + 100:
            raise ValueError("Zaxira formati yoki hajmi noto‘g‘ri.")
        offset = len(BACKUP_MAGIC)
        salt, nonce = blob[offset:offset + 16], blob[offset + 16:offset + 28]
        key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF_ROUNDS)
        try:
            raw = AESGCM(key).decrypt(nonce, blob[offset + 28:], BACKUP_MAGIC + salt)
            data = json.loads(raw)
        except (InvalidTag, ValueError, UnicodeError) as exc:
            raise ValueError("Zaxira paroli noto‘g‘ri yoki fayl buzilgan.") from exc
        if not isinstance(data, dict) or data.get("schemaVersion") != "1.0" or not isinstance(data.get("records"), list) or not isinstance(data.get("events"), list):
            raise ValueError("Zaxira sxemasi qo‘llanmaydi.")
        if len(data["records"]) > 100000 or len(data["events"]) > 500000:
            raise ValueError("Zaxiradagi yozuvlar operatsion chegaradan oshdi.")
        seen = set()
        for record in data["records"]:
            if not isinstance(record, dict) or record.get("collection") not in COLLECTIONS or not isinstance(record.get("value"), dict):
                raise ValueError("Zaxira yozuvi noto‘g‘ri.")
            ident = str(record.get("id") or "")
            if record["collection"] in COMPOSITE_COLLECTIONS:
                if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,361}", ident):
                    raise ValueError("Zaxira workflow ID noto‘g‘ri.")
            else:
                ident = _identifier(ident)
            pair = (record["collection"], ident)
            if pair in seen or len(canonical(record["value"])) > MAX_RECORD:
                raise ValueError("Zaxirada takror yoki juda katta yozuv bor.")
            seen.add(pair)
        for index, event in enumerate(data["events"], 1):
            if not isinstance(event, dict) or event.get("seq") != index or not all(key in event for key in ("at", "actor", "action", "reference")) or len(canonical(event)) > 65536:
                raise ValueError("Zaxira jurnali noto‘g‘ri.")
        manifest_verified = self._verify_backup_manifest(data)
        users = [r["value"] for r in data["records"] if r["collection"] == "users"]
        if not users or not any(user.get("role") == "admin" and not user.get("disabled") for user in users):
            raise ValueError("Zaxirada faol administrator bo‘lishi kerak.")
        for user in users:
            if user.get("role") not in ROLES or user.get("passwordAlgorithm") != "Argon2id":
                raise ValueError("Zaxira foydalanuvchisi noto‘g‘ri.")
            encoded = str(user.get("passwordHash", ""))
            if not re.fullmatch(r"\$argon2id\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}", encoded):
                raise ValueError("Zaxira Argon2id parol xeshi noto‘g‘ri.")
        files = data.get("files", [])
        if not isinstance(files, list) or len(files) > 1:
            raise ValueError("Zaxira ilovalari noto‘g‘ri.")
        knowledge_blob = None
        if files:
            attachment = files[0]
            if not isinstance(attachment, dict) or attachment.get("path") != "knowledge/current.arkkb":
                raise ValueError("Zaxirada ruxsat etilmagan fayl yo‘li bor.")
            try:
                knowledge_blob = base64.b64decode(attachment["base64"], validate=True)
            except (ValueError, TypeError, KeyError) as exc:
                raise ValueError("Bilim ilovasi o‘qilmadi.") from exc
            if len(knowledge_blob) > 32 * 1024 * 1024 or hashlib.sha256(knowledge_blob).hexdigest() != attachment.get("sha256"):
                raise ValueError("Bilim ilovasi hajmi/xeshi noto‘g‘ri.")
            if not callable(knowledge_validator):
                raise ValueError("Bilim paketini tiklash uchun sozlangan public key bilan validator kerak.")
            knowledge_validator(knowledge_blob)
        with self._lock:
            self._recover_restore()
            token, new_path = None, None
            if knowledge_blob is not None:
                target = self.directory / "knowledge" / "current.arkkb"
                if target.is_symlink() or target.parent.is_symlink():
                    raise ValueError("Knowledge restore yo‘li symlink bo‘lishi mumkin emas.")
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                old_blob = target.read_bytes() if target.exists() else None
                token = uuid4().hex
                new_path = self.directory / f"restore-{token}.new"
                old_path = self.directory / f"restore-{token}.old"
                self._write_durable(new_path, knowledge_blob)
                if old_blob is not None:
                    self._write_durable(old_path, old_blob)
                state = {"token": token, "newSha256": hashlib.sha256(knowledge_blob).hexdigest(),
                         "oldExists": old_blob is not None, "oldSha256": hashlib.sha256(old_blob).hexdigest() if old_blob is not None else None}
                self._write_durable(self.directory / "restore.pending", self._encode("restore-journal", "pending", state))
                self._sync_directory(self.directory)
            try:
                with self._db:
                    self._db.execute("DELETE FROM records")
                    self._db.execute("DELETE FROM events")
                    for record in data["records"]:
                        self._put(record["collection"], record["id"], record["value"])
                    previous = "0" * 64
                    for event in data["events"]:
                        digest = hmac.new(self._key, previous.encode() + canonical(event), hashlib.sha256).hexdigest()
                        self._db.execute("INSERT INTO events VALUES(?,?,?,?)", (event["seq"], self._encode("events", str(event["seq"]), event), previous, digest))
                        previous = digest
                    self._append("administrator", "backup.restored", details={"createdAt": data.get("createdAt"), "recordCount": len(seen), "knowledgeRestored": knowledge_blob is not None})
                    if token:
                        self._put("settings", "_restoreCommit", {"token": token})
                        os.replace(new_path, target)
                        self._sync_directory(target.parent)
            except BaseException:
                self._db.rollback()
                if token:
                    self._recover_restore()
                raise
            if token:
                self._recover_restore()
            self._failures.clear()
            self._session_secrets.clear()
        return {"restored": True, "records": len(seen), "events": len(data["events"]), "createdAt": data.get("createdAt"),
                "knowledgeRestored": knowledge_blob is not None, "sessionsMustBeRevoked": True, "manifestVerified": manifest_verified}

    @staticmethod
    def _verify_backup_manifest(data):
        """True when the manifest inside the backup matches its content. A backup made before manifests existed has none: it is accepted
        (the AES-GCM tag still proves it was not altered) but reported as NOT manifest-verified, never as verified."""
        manifest = data.get("manifest")
        if manifest is None:
            return False
        files = data.get("files", [])
        if not isinstance(manifest, dict) or not isinstance(files, list) or not all(isinstance(item, dict) and "path" in item and "sha256" in item for item in files):
            raise ValueError("Zaxira yaxlitligi tekshiruvidan o‘tmadi: mundarija noto‘g‘ri.")
        try:
            expected = backup_manifest(data["records"], data["events"], files)
        except (TypeError, ValueError) as exc:
            raise ValueError("Zaxira yaxlitligi tekshiruvidan o‘tmadi: mundarijani hisoblab bo‘lmadi.") from exc
        if canonical(manifest) != canonical(expected):
            raise ValueError("Zaxira yaxlitligi tekshiruvidan o‘tmadi: mundarija yozuvlar bilan mos emas. Hech narsa tiklanmadi.")
        return True

    def close(self):
        with self._lock:
            self._session_secrets.clear()
            self._db.close()
