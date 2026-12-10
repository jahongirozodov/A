"""SET-12: exceptions to the organisation's findings, each with an object, a reason, an owner and an expiry.

An exception says that the organisation knows about a finding of one check (optionally on one device and one port) and has decided to live with it
until a date. What it does and what it never does:

* While it is **active** the matching findings of every audit are marked as covered by it (who, why, until when). Marking happens when an audit is
  read; the stored snapshot, its hash and the finding counts never change, and a covered finding is never turned into a pass or removed from a report.
* The moment its expiry passes (or it is revoked) it stops applying: the findings are shown as ordinary findings again, and an expired exception is
  reported as such. Nothing has to be done for that: the state is computed from the clock when the audit is read.
* Reports list every exception with its state and the findings it covers (or covered), so a reader can see which findings were set aside and until when.
* An exception for an object that matches nothing is not an error; it simply covers nothing and the report says so.

Only an administrator records an exception (it lowers how a finding is presented, like a risk acceptance); an auditor may revoke one (revoking only
puts findings back in front of the reader).
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

MAX_DAYS = 730
MIN_REASON, MAX_REASON = 5, 500
CHECK_ID = re.compile(r"[A-Za-z0-9_.:-]{1,80}")
ACTIVE_LIMIT = 5000
STATE_LABELS = {"active": "Amalda", "expired": "Muddati tugagan", "revoked": "Bekor qilingan"}
_FIELDS = {"object", "reason", "owner", "expiresAt"}
_OBJECT_FIELDS = {"checkId", "device", "port"}


def instant(value):
    """A timezone-aware UTC time from an ISO text; a bare date means the end of that day. None for anything else."""
    if not isinstance(value, str) or not 8 <= len(value.strip()) <= 40:
        return None
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if len(text) == 10:
        parsed = parsed.replace(hour=23, minute=59, second=59)
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def _line(value, label, low, high):
    text = " ".join(value.split()) if isinstance(value, str) else ""
    if not low <= len(text) <= high or not text.isprintable():
        raise ValueError(f"{label} {low}–{high} belgilik oddiy matn bo‘lishi kerak.")
    return text


def validate_new(payload, *, actor, now) -> dict:
    """The stored record for a new exception, or ValueError (Uzbek). ``now`` is an aware datetime."""
    if not isinstance(payload, dict) or set(payload) - _FIELDS:
        raise ValueError("Istisnoda faqat object, reason, owner va expiresAt maydonlari bo‘ladi.")
    target = payload.get("object")
    if not isinstance(target, dict) or set(target) - _OBJECT_FIELDS:
        raise ValueError("Istisno obyekti checkId, device va ixtiyoriy port maydonlaridan iborat bo‘lishi kerak.")
    check = target.get("checkId")
    if not isinstance(check, str) or not CHECK_ID.fullmatch(check):
        raise ValueError("Tekshiruv identifikatori (masalan, WIN-POLICY-SOFTWARE-DENIED) lotin harf, raqam, nuqta, tire yoki ikki nuqtadan iborat bo‘lishi kerak.")
    device = _line(target.get("device"), "Qurilma (IP, nom yoki «*» hamma qurilma uchun)", 1, 255)
    record_object = {"checkId": check, "device": device}
    if target.get("port") is not None:
        port = target["port"]
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Port 1–65535 oralig‘idagi butun son bo‘lishi kerak.")
        record_object["port"] = port
    expiry = instant(payload.get("expiresAt"))
    if expiry is None:
        raise ValueError("Amal qilish muddati sana ko‘rinishida bo‘lishi kerak (masalan, 2027-06-30).")
    if expiry <= now:
        raise ValueError("Amal qilish muddati o‘tib ketgan: istisno kelajakdagi sanagacha beriladi.")
    if expiry > now + timedelta(days=MAX_DAYS):
        raise ValueError(f"Istisno {MAX_DAYS} kundan uzoqqa berilmaydi: muddatni qisqartiring va keyin yangilang.")
    return {"object": record_object, "reason": _line(payload.get("reason"), "Sabab", MIN_REASON, MAX_REASON), "owner": _line(payload.get("owner"), "Mas’ul shaxs", 2, 120),
            "expiresAt": payload["expiresAt"].strip(), "createdAt": now.isoformat(timespec="seconds").replace("+00:00", "Z"), "createdBy": str(actor)[:128],
            "revokedAt": None, "revokedBy": None, "revokeReason": None}


def revoke(record, reason, actor, now) -> dict:
    if record.get("revokedAt"):
        raise ValueError("Istisno allaqachon bekor qilingan.")
    return {**record, "revokedAt": now.isoformat(timespec="seconds").replace("+00:00", "Z"), "revokedBy": str(actor)[:128], "revokeReason": _line(reason, "Bekor qilish sababi", MIN_REASON, MAX_REASON)}


def state(record, at) -> str:
    """``revoked``, ``expired`` or ``active``; an expiry that cannot be read counts as expired (a permission that cannot be dated is not valid)."""
    if not isinstance(record, dict):
        return "expired"
    if record.get("revokedAt"):
        return "revoked"
    expiry = instant(record.get("expiresAt"))
    return "active" if expiry is not None and expiry > at else "expired"


def matches(record, finding) -> bool:
    target = record.get("object") if isinstance(record.get("object"), dict) else {}
    if not isinstance(finding, dict) or finding.get("checkId") != target.get("checkId"):
        return False
    if target.get("port") is not None and finding.get("port") != target["port"]:
        return False
    wanted = str(target.get("device", "")).casefold()
    if wanted == "*":
        return True
    return wanted in {str(finding.get(key)).casefold() for key in ("ip", "device", "deviceId") if finding.get(key) is not None}


def view(record, at) -> dict:
    return {**record, "state": state(record, at), "stateLabel": STATE_LABELS[state(record, at)]}


def annotate(findings, records, at) -> None:
    """Mark ``findings`` (a list of dicts, changed in place) with the active exception that covers each, or with the expired one that used to.

    ``exception`` is set only for an active exception; ``exceptionExpired`` for an expired one (the finding is then to be read as an ordinary finding).
    A revoked exception leaves no mark on the finding. When several apply, the one that expires last wins.
    """
    prepared = sorted(((state(record, at), instant(record.get("expiresAt")) or datetime.min.replace(tzinfo=timezone.utc), record) for record in records
                       if isinstance(record, dict)), key=lambda item: item[1], reverse=True)
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        finding.pop("exception", None)
        finding.pop("exceptionExpired", None)
        for kind, _expiry, record in prepared:
            if kind == "revoked" or not matches(record, finding):
                continue
            brief = {"id": record["id"], "owner": record.get("owner"), "reason": record.get("reason"), "expiresAt": record.get("expiresAt"), "by": record.get("createdBy")}
            finding["exception" if kind == "active" else "exceptionExpired"] = brief
            break  # active ones expire later than expired ones, so the first match in this order is the active one when there is one


def report_rows(findings, records, at) -> list[dict]:
    """One row per exception for the report: its data, state and the findings it covers now (active) or covered (expired). Revoked ones are listed too, covering nothing."""
    rows = []
    for record in sorted((item for item in records if isinstance(item, dict)), key=lambda item: str(item.get("createdAt")), reverse=True):
        kind = state(record, at)
        hit = [f for f in findings if isinstance(f, dict) and matches(record, f)] if kind != "revoked" else []
        rows.append({**record, "state": kind, "stateLabel": STATE_LABELS[kind], "findingIds": [str(f.get("id")) for f in hit],
                     "findingCount": len(hit), "applies": kind == "active"})
    return rows
