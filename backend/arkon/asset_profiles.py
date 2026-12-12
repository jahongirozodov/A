"""LAN-06: what the operator writes on an inventory card (who is responsible, where the device is).

The audit evidence of an asset (``Store.get_inventory``) is derived from stored audits and is never edited. Owner and location are facts the
network cannot show, so they live in a separate operator record per inventory id: it names who wrote it and when, keeps a bounded history and
never changes a stored audit snapshot. A value that arrived with an imported file stays visible next to it (its source is named); the
operator value is shown first, the imported one is never erased.
"""

from __future__ import annotations

FIELDS = ("owner", "location")
LABELS = {"owner": "Mas’ul", "location": "Joy"}
MAX_TEXT = 120  # the message above states this number
HISTORY_LIMIT = 100
PROFILE_LIMIT = 20000


def _text(value, field):
    """One cleaned value, or ``None`` to clear. Control characters and over-long text are refused, never trimmed silently."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("Mas’ul va joy matn bo‘lishi kerak.")
    text = " ".join(value.split())
    if not text:
        return None
    if len(text) > MAX_TEXT or not text.isprintable():
        raise ValueError("Mas’ul va joy 1–120 belgilik oddiy matn bo‘lishi kerak (boshqaruv belgilarisiz).")
    return text


def apply_patch(old: dict | None, asset_id: str, patch, actor: str, now: str) -> dict:
    """The new stored record after a change by ``actor``; ValueError for an invalid change. ``old`` is never modified."""
    if not isinstance(patch, dict) or not patch or set(patch) - set(FIELDS):
        raise ValueError("Faqat owner va location maydonlari o‘zgaradi.")
    record = {"assetId": asset_id, "owner": None, "location": None, "history": [], **(old or {})}
    record["history"] = list(record.get("history") or [])
    changes = {}
    for field in FIELDS:
        if field not in patch:
            continue
        value = _text(patch[field], field)
        current = (record.get(field) or {}).get("value")
        if value == current:
            continue
        record[field] = {"value": value, "by": actor, "at": now} if value else None
        changes[field] = value
    if not changes:
        raise ValueError("Qiymat o‘zgarmagan: saqlash uchun yangi matn kiriting yoki maydonni bo‘shating.")
    record["history"].append({"at": now, "by": actor, "changes": changes})
    record["history"] = record["history"][-HISTORY_LIMIT:]
    record["updatedAt"], record["updatedBy"] = now, actor
    return record


def card_view(profile: dict | None, asset: dict) -> dict:
    """The profile of one inventory asset as the API shows it: the operator value first, an imported value next to it with its source."""
    profile = profile if isinstance(profile, dict) else {}
    view = {}
    for field in FIELDS:
        operator = profile.get(field) if isinstance(profile.get(field), dict) else None
        evidence = asset.get(field) if isinstance(asset.get(field), str) and asset.get(field).strip() else None
        view[field] = {
            "value": operator["value"] if operator else evidence,
            "source": "operator" if operator else ("evidence" if evidence else None),
            "by": operator.get("by") if operator else None,
            "at": operator.get("at") if operator else None,
            # An imported or earlier-evidence value that the operator replaced stays visible: it is never erased.
            "evidenceValue": evidence if operator and evidence and evidence != operator["value"] else None,
        }
    view["history"] = list(profile.get("history") or [])[-20:]
    view["updatedAt"] = profile.get("updatedAt")
    return view
