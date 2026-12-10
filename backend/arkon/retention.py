"""SET-19: saqlash muddatlari, arxivlash va tasdiqlangan o‘chirish.

Hech narsa o‘z-o‘zidan o‘chirilmaydi: muddatlar faqat «nimani o‘chirish mumkin» ro‘yxatini (quruq ko‘rib chiqish) belgilaydi.

Uch toifa:

* ``audits``   — tarmoq auditlari (manba ``network``, ``neighbor_cache`` va boshqalar), yakunlangan va ``finishedAt`` dan keyin muddat o‘tgan;
* ``evidence`` — import qilingan dalillar (manba ``import``: fayl, oflayn konfiguratsiya), real audit dalilidan alohida muddat bilan;
* ``logs``     — amallar jurnali. Jurnal HMAC zanjiri bilan bog‘langan: o‘rtadan yoki boshdan yozuv olib tashlansa zanjir buziladi, shu sabab
  jurnal yozuvlari **o‘chirilmaydi**; muddatdan eski yozuvlar faqat o‘qiladigan arxiv fayliga eksport qilinadi.

Himoya qoidalari (kodda tekshiriladi):

* yuridik ushlab turish (legal hold) ostidagi audit hech qachon o‘chirilmaydi; avval ushlab turish alohida, jurnalga yozilgan amal bilan olinadi;
* topilma jarayoni (workflow) yozuvlari bor audit faqat «jarayon yozuvlari ham o‘chirilishini» aniq tasdiqlasa o‘chiriladi;
* yakunlanmagan (ishlayotgan, pauzadagi), sanasiz yoki yangi audit hech qachon o‘chirilmaydi;
* o‘chirishdan oldin arxiv fayli olingan bo‘lishi (uning SHA-256 qiymati bilan) yoki «arxivsiz» aniq tasdiqlanishi kerak;
* har bir o‘chirilgan audit jurnalga alohida yoziladi (ID, snapshot SHA-256, sana, toifa, jarayon yozuvlari soni).
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

from . import redaction

CLASSES = ("audits", "evidence", "logs")
CLASS_LABELS = {"audits": "Tarmoq auditlari", "evidence": "Import qilingan dalillar", "logs": "Amallar jurnali"}
DELETABLE = ("audits", "evidence")
DEFAULTS = {"auditDays": 365, "evidenceDays": 365, "logDays": 730}
KEYS = {"audits": "auditDays", "evidence": "evidenceDays", "logs": "logDays"}
MIN_DAYS, MAX_DAYS = 1, 3650
BATCH_LIMIT = 500
ARCHIVE_LIMIT_BYTES = 64 * 1024 * 1024
LOG_ARCHIVE_LIMIT = 100000
TERMINAL = {"complete", "stopped", "failed", "interrupted"}
LOG_NOTE = ("Jurnal yozuvlari o‘chirilmaydi: ular zanjir bilan bog‘langan va olib tashlansa jurnal yaxlitligi tekshiruvi buziladi. "
            "Muddatdan eski yozuvlar faqat o‘qiladigan arxiv fayliga eksport qilinadi.")


def effective(value, legacy_days=None):
    """The three periods. A record from before SET-19 has only ``retentionDays`` (the audit period)."""
    result = dict(DEFAULTS)
    if isinstance(legacy_days, int) and not isinstance(legacy_days, bool) and MIN_DAYS <= legacy_days <= MAX_DAYS:
        result["auditDays"] = legacy_days
    if isinstance(value, dict):
        for key in DEFAULTS:
            if key in value:
                result[key] = value[key]
    return result


def validate_settings(value):
    if not isinstance(value, dict):
        raise ValueError("Saqlash muddatlari obyekt bo‘lishi kerak.")
    unknown = sorted(set(value) - set(DEFAULTS))
    if unknown:
        raise ValueError("Saqlash muddatlarida noma’lum maydon: " + ", ".join(str(item) for item in unknown[:5]) + ".")
    result = dict(DEFAULTS)
    for key, item in value.items():
        if isinstance(item, bool) or not isinstance(item, int) or not MIN_DAYS <= item <= MAX_DAYS:
            raise ValueError(f"Saqlash muddati ({key}) {MIN_DAYS}–{MAX_DAYS} kun oralig‘idagi butun son bo‘lishi kerak.")
        result[key] = item
    return result


def clean_classes(value):
    if value is None:
        return list(DELETABLE)
    if not isinstance(value, list) or not value or any(item not in CLASSES for item in value) or len(set(value)) != len(value):
        raise ValueError("Toifalar ro‘yxati bo‘sh bo‘lmasligi va faqat audits, evidence yoki logs dan iborat bo‘lishi kerak.")
    return list(value)


def row_class(row):
    return "evidence" if row.get("source") == "import" else "audits"


def _when(value):
    try:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    return result.astimezone(timezone.utc) if result.tzinfo else None


def plan_class(rows, kind, days, now):
    """The dry-run of one class: which finished audits are older than ``days`` and what stops each of them."""
    cutoff = now - timedelta(days=days)
    candidates, running, recent, undated = [], 0, 0, 0
    for row in rows:
        if row_class(row) != kind:
            continue
        if not row["terminal"]:
            running += 1
            continue
        finished = _when(row.get("finishedAt"))
        if finished is None:
            undated += 1
            continue
        if finished >= cutoff:
            recent += 1
            continue
        candidates.append(row)
    candidates.sort(key=lambda item: (str(item.get("finishedAt")), item["id"]))
    shown = candidates[:BATCH_LIMIT]
    items = []
    for row in shown:
        blocked = "legal_hold" if row["legalHold"] else None
        items.append({"id": row["id"], "source": row.get("source"), "scope": row.get("scope"), "startedAt": row.get("startedAt"), "finishedAt": row.get("finishedAt"),
                      "status": row.get("status"), "findingCount": row["findingCount"], "deviceCount": row["deviceCount"], "sha256": row["sha256"],
                      "workflowCount": row["workflowCount"], "legalHold": row["legalHold"], "blocked": blocked,
                      "needsWorkflowConfirmation": bool(row["workflowCount"]) and not blocked})
    deletable = [item for item in items if not item["blocked"]]
    return {"class": kind, "label": CLASS_LABELS[kind], "days": days, "cutoff": cutoff.isoformat(timespec="seconds").replace("+00:00", "Z"), "items": items,
            "olderCount": len(candidates), "shownCount": len(items), "moreCount": max(0, len(candidates) - len(shown)),
            "deletableCount": len(deletable), "blockedByHold": sum(1 for item in items if item["blocked"]),
            "needsWorkflowConfirmation": sum(1 for item in deletable if item["needsWorkflowConfirmation"]),
            "workflowRecords": sum(item["workflowCount"] for item in deletable),
            "retainedRunning": running, "retainedRecent": recent, "retainedUndated": undated}


def archive_digest(items):
    """SHA-256 over the audits an archive holds (id and snapshot hash, in order): the proof that an archive belongs to exactly this selection."""
    body = json.dumps([[item["id"], item["sha256"]] for item in items], separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def build_plan(rows, settings_value, legacy_days, now, classes=None, overrides=None):
    """The complete dry-run. ``overrides`` (days per class) let the operator preview another period before saving it."""
    periods = effective(settings_value, legacy_days)
    periods.update({key: value for key, value in (overrides or {}).items() if key in periods})
    selected = clean_classes(classes) if classes is not None else list(CLASSES)
    result = {"dryRun": True, "asOf": now.isoformat(timespec="seconds").replace("+00:00", "Z"), "periods": periods, "classes": {}}
    for kind in selected:
        if kind == "logs":
            continue
        part = plan_class(rows, kind, periods[KEYS[kind]], now)
        part["archiveSha256"] = archive_digest([item for item in part["items"] if not item["blocked"]])
        result["classes"][kind] = part
    return result


def validate_apply(payload):
    """The explicit confirmations of one deletion. Returns the normalised request; raises ``ValueError`` (nothing is deleted) when any is missing."""
    if not isinstance(payload, dict):
        raise ValueError("Tozalash so‘rovi JSON obyekt bo‘lishi kerak.")
    unknown = sorted(set(payload) - {"classes", "confirmed", "confirmWorkflow", "archiveSha256", "withoutArchive", "days", "auditDays", "evidenceDays"})
    if unknown:
        raise ValueError("Tozalash so‘rovida noma’lum maydon: " + ", ".join(str(item) for item in unknown[:5]) + ".")
    classes = clean_classes(payload.get("classes"))
    if "logs" in classes:
        raise ValueError("Jurnal yozuvlari o‘chirilmaydi (zanjir yaxlitligi uchun); ularni arxiv fayliga eksport qiling.")
    if payload.get("confirmed") is not True:
        raise ValueError("O‘chirishni aniq tasdiqlang.")
    for key in ("confirmWorkflow", "withoutArchive"):
        if key in payload and not isinstance(payload[key], bool):
            raise ValueError(f"{key} true yoki false bo‘lishi kerak.")
    archive = payload.get("archiveSha256")
    if archive is not None and (not isinstance(archive, str) or len(archive) != 64):
        raise ValueError("Arxiv SHA-256 qiymati noto‘g‘ri.")
    if not archive and payload.get("withoutArchive") is not True:
        raise ValueError("O‘chirishdan oldin arxiv faylini oling (uning SHA-256 qiymatini yuboring) yoki «arxivsiz o‘chirish»ni aniq tasdiqlang.")
    overrides = {}
    for key in ("auditDays", "evidenceDays"):
        if key in payload:
            item = payload[key]
            if isinstance(item, bool) or not isinstance(item, int) or not MIN_DAYS <= item <= MAX_DAYS:
                raise ValueError(f"{key} {MIN_DAYS}–{MAX_DAYS} kun oralig‘idagi butun son bo‘lishi kerak.")
            overrides[key] = item
    if "days" in payload:
        item = payload["days"]
        if isinstance(item, bool) or not isinstance(item, int) or not MIN_DAYS <= item <= 36500:
            raise ValueError("Muddat 1–36500 kun oralig‘ida bo‘lishi kerak.")
        for key in ("auditDays", "evidenceDays"):
            overrides.setdefault(key, item)
    return {"classes": classes, "confirmWorkflow": payload.get("confirmWorkflow") is True, "archiveSha256": archive, "withoutArchive": payload.get("withoutArchive") is True,
            "overrides": overrides}


def build_archive(runs, *, kind, created_at, created_by, periods):
    """A read-only JSON archive of audits that are about to be deleted. No secret is in a snapshot; the file is plain text like any report export."""
    items = [{"auditId": run["auditId"], "snapshotSha256": run["snapshotIntegrity"]["sha256"], "snapshot": {key: value for key, value in run.items() if key not in {"findingWorkflow", "snapshotIntegrity"}},
              "findingWorkflow": run.get("findingWorkflow") or {}} for run in runs]
    manifest = [{"id": item["auditId"], "sha256": item["snapshotSha256"]} for item in items]
    document = {"archiveVersion": "1.0", "kind": "arkon-retention-archive", "class": kind, "createdAt": created_at, "createdBy": created_by, "periods": periods,
                "count": len(items), "archiveSha256": archive_digest(manifest),
                "note": "Bu fayl o‘chirilishi mumkin bo‘lgan auditlarning o‘qiladigan nusxasi. Snapshot xeshi har bir yozuvda; arxivdan tiklash ARKONda mavjud emas.",
                "items": items}
    blob = json.dumps(document, ensure_ascii=False, sort_keys=True, allow_nan=False).encode("utf-8")
    if len(blob) > ARCHIVE_LIMIT_BYTES:
        raise ValueError("Arxiv 64 MiB dan katta bo‘ladi. Tanlangan muddatni qisqartirib, qismlarga bo‘lib bajaring.")
    return blob, document["archiveSha256"]


def build_log_archive(events, *, days, cutoff, created_at, created_by, verification):
    """Events older than ``cutoff`` (read-only export; nothing is removed from the log)."""
    document = {"archiveVersion": "1.0", "kind": "arkon-log-archive", "createdAt": created_at, "createdBy": created_by, "days": days, "cutoff": cutoff,
                "count": len(events), "logIntegrity": verification, "deleted": False, "note": LOG_NOTE, "events": redaction.redact_value(events)}
    blob = json.dumps(document, ensure_ascii=False, sort_keys=True, allow_nan=False).encode("utf-8")
    return blob, hashlib.sha256(blob).hexdigest()
