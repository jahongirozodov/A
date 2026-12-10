"""SEC-04: controlled database migration. A copy of the encrypted database is taken and verified first; the migration runs in one transaction;
the result is verified; any failure puts the copy back and the application refuses to start on a half-migrated database.

The copy holds the same AES-GCM-encrypted bodies as the live database, so it needs the same protection (it sits in the data folder next to it).
Today the schema is version 1 and only a database from before versioning (0 -> 1) has a step, a stamp without rewriting any record; ``STEPS`` is
where a later version registers its transformation. A step receives the ``Store``, may read and write records through it, and must not commit."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

KEEP_SNAPSHOTS = 3
STEPS: dict = {}      # {from_version: callable(store)} moves the data from from_version to from_version + 1
VERIFIERS: dict = {}  # {to_version: callable(store)} extra checks that must pass after the step; raise to refuse


class MigrationError(RuntimeError):
    """The migration did not complete. The database is as it was before (or the message says exactly what could not be put back)."""


def _folder(store) -> Path:
    folder = store.directory / "migrations"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    return folder


def table_state(db) -> dict:
    """What «the same database» means for the comparison: row counts and a hash of every stored body, per table."""
    state = {}
    for table, order in (("records", "collection,id"), ("events", "seq")):
        digest, count = hashlib.sha256(), 0
        for row in db.execute(f"SELECT * FROM {table} ORDER BY {order}"):
            digest.update(repr(row).encode("utf-8", "surrogatepass"))
            count += 1
        state[table] = {"count": count, "sha256": digest.hexdigest()}
    state["userVersion"] = db.execute("PRAGMA user_version").fetchone()[0]
    return state


def has_data(db) -> bool:
    try:
        return any(db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() for table in ("records", "events"))
    except sqlite3.OperationalError:
        return False  # no tables yet: a brand-new database


def take_snapshot(store, from_version: int, to_version: int) -> dict:
    """Copy the live database to ``migrations/`` and prove the copy equals it. Raises ``MigrationError`` before anything is changed."""
    folder = _folder(store)
    name = f"before-v{from_version}-to-v{to_version}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}.sqlite3"
    path = folder / name
    expected = table_state(store._db)
    try:
        copy = sqlite3.connect(path)
        try:
            store._db.backup(copy)
            copy.commit()
            if copy.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise MigrationError("Migratsiyadan oldingi nusxa butunlik tekshiruvidan o‘tmadi.")
            actual = table_state(copy)
        finally:
            copy.close()
    except (OSError, sqlite3.Error) as exc:
        path.unlink(missing_ok=True)
        raise MigrationError("Migratsiyadan oldin bazaning nusxasini olib bo‘lmadi; baza o‘zgartirilmadi: " + str(exc)[:160]) from exc
    except MigrationError:
        path.unlink(missing_ok=True)
        raise
    if actual != expected:
        path.unlink(missing_ok=True)
        raise MigrationError("Migratsiyadan oldingi nusxa asl baza bilan mos kelmadi; baza o‘zgartirilmadi.")
    if os.name != "nt":
        os.chmod(path, 0o600)
    for old in sorted(folder.glob("before-v*.sqlite3"))[:-KEEP_SNAPSHOTS]:
        old.unlink(missing_ok=True)
    return {"path": path, "state": expected, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def restore_snapshot(store, snapshot: dict):
    """Put the copy back into the live database and prove it is the same as before the migration. The backup API replaces every page,
    the version header included."""
    source = sqlite3.connect(snapshot["path"])
    try:
        source.backup(store._db)
    finally:
        source.close()
    store._db.commit()
    if table_state(store._db) != snapshot["state"]:
        raise MigrationError("Oldingi holatni tiklash tekshiruvdan o‘tmadi. Migratsiya papkasidagi nusxani qo‘lda tiklang: " + str(snapshot["path"]))


def _verify(store, to_version: int):
    try:
        store.verify_records()
    except RuntimeError as exc:
        raise MigrationError("Migratsiyadan keyin yozuvlardan biri shifr tekshiruvidan o‘tmadi.") from exc
    log = store.verify_log()
    if not log["valid"]:
        raise MigrationError(f"Migratsiyadan keyin audit jurnali zanjiri buzilgan ({log.get('brokenIndex')}-yozuv).")
    if store._db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise MigrationError("Migratsiyadan keyin baza butunlik tekshiruvidan o‘tmadi.")
    check = VERIFIERS.get(to_version)
    if check is not None:
        check(store)


def _marker(store) -> Path:
    return _folder(store) / "pending.json"


def migrate(store, from_version: int, to_version: int):
    """Move the database from ``from_version`` to ``to_version`` one step at a time. Backup first, verify last, restore on any failure."""
    missing = [version for version in range(from_version, to_version) if version not in STEPS]
    if missing:
        raise MigrationError(f"Baza sxemasi {from_version} dan {to_version} ga o‘tkazish uchun {missing[0]}-qadam yo‘q; baza o‘zgartirilmadi.")
    snapshot = take_snapshot(store, from_version, to_version)
    marker = _marker(store)
    marker.write_text(json.dumps({"from": from_version, "to": to_version, "snapshot": snapshot["path"].name, "sha256": snapshot["sha256"]}), "utf-8")
    try:
        with store._lock:
            store._db.execute("BEGIN IMMEDIATE")
            try:
                for version in range(from_version, to_version):
                    STEPS[version](store)
                store._db.execute(f"PRAGMA user_version={int(to_version)}")
                store._db.commit()
            except BaseException:
                store._db.rollback()
                raise
            _verify(store, to_version)
    except BaseException as exc:
        try:
            with store._lock:
                restore_snapshot(store, snapshot)
        except (MigrationError, sqlite3.Error, OSError) as restore_error:
            raise MigrationError("Migratsiya muvaffaqiyatsiz bo‘ldi va oldingi holatni tiklab bo‘lmadi: " + str(restore_error)[:240]) from exc
        marker.unlink(missing_ok=True)
        raise MigrationError("Baza migratsiyasi muvaffaqiyatsiz bo‘ldi; oldingi holat tiklandi va tekshirildi: " + (str(exc) or type(exc).__name__)[:200]) from exc
    marker.unlink(missing_ok=True)
    return snapshot


def resume_pending(store, schema_version: int):
    """A start that finds the marker of a migration that never finished: if the database passes verification the migration is accepted, otherwise the
    copy taken before it is put back. Either way the marker is cleared and the outcome is certain."""
    marker = _marker(store) if (store.directory / "migrations" / "pending.json").exists() else None
    if marker is None:
        return None
    try:
        pending = json.loads(marker.read_text("utf-8"))
        path = _folder(store) / pending["snapshot"]
        if not re.fullmatch(r"before-v\d+-to-v\d+-\d{8}T\d{12}Z\.sqlite3", pending["snapshot"]) or not path.is_file():
            raise ValueError("snapshot")
    except (OSError, ValueError, KeyError, TypeError):
        raise MigrationError("Tugallanmagan migratsiya belgisi bor, lekin uning nusxasi topilmadi. Bazani qo‘lda tekshiring.") from None
    version = store._db.execute("PRAGMA user_version").fetchone()[0]
    try:
        if version != pending["to"]:
            raise MigrationError("not committed")
        _verify(store, pending["to"])
        outcome = "accepted"
    except (MigrationError, RuntimeError, sqlite3.Error):
        if hashlib.sha256(path.read_bytes()).hexdigest() != pending["sha256"]:
            raise MigrationError("Tugallanmagan migratsiya nusxasi o‘zgargan; avtomatik tiklanmadi.") from None
        source = sqlite3.connect(path)
        try:
            source.backup(store._db)
        finally:
            source.close()
        store._db.commit()
        outcome = "restored"
    marker.unlink(missing_ok=True)
    return outcome
