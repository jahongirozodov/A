"""VUL-19: how old the offline CVE base is, measured against the threshold the organisation sets.

The base date is the signed package's own ``createdAt``. The age is counted in whole days from that date to a reference
moment: the start of the audit for a stored audit snapshot (so the statement never changes when the snapshot is read
later) and the present moment for the live banner. A base older than the threshold is *stale*: new vulnerabilities may be
missing from it, so a clean result is weaker. A missing base is a different state (nothing was matched at all) and is
reported as such, never as fresh and never as stale. A base dated in the future (a wrong clock or package date) is ``unknown``,
never ``fresh``: its age cannot be trusted.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

DEFAULT_STALE_DAYS = 30
MIN_STALE_DAYS = 1
MAX_STALE_DAYS = 365
CLOCK_SKEW = timedelta(days=1)  # a package date this far ahead of the reference is time-zone slack, not a wrong clock


def stale_days(settings) -> int:
    """The configured threshold in days; a missing or out-of-range stored value falls back to the default."""
    value = settings.get("knowledgeStaleDays") if isinstance(settings, dict) else None
    return value if type(value) is int and MIN_STALE_DAYS <= value <= MAX_STALE_DAYS else DEFAULT_STALE_DAYS


def _moment(value):
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def base_state(status, *, threshold_days: int, at=None) -> dict:
    """The base date, its age and whether it is stale, with a plain Uzbek sentence.

    ``status`` is a knowledge status (``KnowledgeStore.status()``, or the one pinned into an audit); ``at`` is the reference
    moment (a datetime or ISO text; the present when omitted or unreadable).
    """
    reference = _moment(at) or datetime.now(timezone.utc)
    if not isinstance(status, dict) or not status.get("installed"):
        return {"state": "absent", "stale": False, "date": None, "createdAt": None, "sequence": None, "ageDays": None, "staleAfterDays": threshold_days,
                "text": "Oflayn CVE bazasi o‘rnatilmagan yoki bu natijada ishlatilmagan: zaifliklar (CVE) solishtirilmadi."}
    created = _moment(status.get("createdAt"))
    if created is None:
        return {"state": "unknown", "stale": False, "date": None, "createdAt": None, "sequence": status.get("sequence"), "ageDays": None,
                "staleAfterDays": threshold_days, "text": "CVE bazasining sanasi o‘qilmadi; uning dolzarbligi baholanmadi."}
    date = created.date().isoformat()
    if created > reference + CLOCK_SKEW:
        # A base dated after the reference moment cannot be aged: either the computer clock or the package date is wrong, and a wrong clock must not make a stale base look fresh.
        return {"state": "unknown", "stale": False, "date": date, "createdAt": status.get("createdAt"), "sequence": status.get("sequence"), "ageDays": None,
                "staleAfterDays": threshold_days,
                "text": f"CVE bazasining sanasi ({date}) kelajakda ko‘rinadi: kompyuter soati yoki paket sanasi noto‘g‘ri bo‘lishi mumkin. Bazaning dolzarbligi baholanmadi; «zaiflik topilmadi» degani ishonchli emas."}
    age = max(0, (reference - created).days)
    stale = age > threshold_days
    where = "Audit boshlanganda" if at is not None else "Hozir"
    if stale:
        text = (f"CVE bazasi eskirgan: sanasi {date} ({where.lower()} {age} kun oldin; chegara {threshold_days} kun). Yangi zaifliklar unda bo‘lmasligi mumkin, "
                "shuning uchun «zaiflik topilmadi» degani ishonchli emas. Ishonchli manbadan yangi imzolangan paket o‘rnating.")
    else:
        text = f"CVE bazasi sanasi {date} ({where.lower()} {age} kun oldin; chegara {threshold_days} kun)."
    return {"state": "stale" if stale else "fresh", "stale": stale, "date": date, "createdAt": status.get("createdAt"), "sequence": status.get("sequence"),
            "ageDays": age, "staleAfterDays": threshold_days, "text": text}


def compact(state: dict) -> dict:
    """The few fields coverage and risk summaries carry."""
    return {key: state.get(key) for key in ("state", "stale", "date", "sequence", "ageDays", "staleAfterDays", "text")}


def with_threshold(status: dict, threshold_days: int) -> dict:
    """A knowledge status whose ``stale`` flags follow the configured threshold (the signed package keeps its own fixed one for dataset freshness)."""
    state = base_state(status, threshold_days=threshold_days)
    result = {**status, "baseState": state}
    if status.get("installed"):
        result.update(stale=state["stale"], staleAfterDays=threshold_days)
    return result
