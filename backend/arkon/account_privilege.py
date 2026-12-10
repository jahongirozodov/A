"""CON-07: what rights the account used by a collector turned out to have, judged only from the read-only checks it performed.

The result is one of three honest levels and never an assumption:

* ``full``    (To‘liq): every read this collector attempted answered, no read was refused and none was left undecided.
  It says nothing about rights that were not exercised (group membership, token privileges); ARKON does not read them.
* ``limited`` (Cheklangan): at least one read was refused for lack of rights. The refused checks are listed, with their reasons.
* ``unknown`` (Noma’lum): the connection failed, nothing was read, or some reads did not answer for a reason other than a refused right
  (error, stop, truncated list). Those checks are listed, so the reader can see what is undecided.

A denied read is never retried with other rights: no sudo, no runas, no delegation, no second account. The level only describes what happened.
"""
from __future__ import annotations

LEVELS = {"full": "To‘liq", "limited": "Cheklangan", "unknown": "Noma’lum"}
PREFIXES = {"windows": "WIN-", "ssh": "LIN-", "ad": "AD-"}
EXCLUDED = {"WIN-CONNECT", "LIN-CONNECT", "AD-CONNECT", "AD-ADVANCED"}
ANSWERED = {"observed", "pass", "finding"}
NOT_ABOUT_RIGHTS = {"not_applicable"}
MAX_LISTED = 40
NOTE = "ARKON huquqni oshirishga urinmaydi (sudo, runas, delegatsiya, boshqa hisob ishlatilmaydi); daraja faqat bajarilgan o‘qishlar natijasidan olinadi."


def _relevant(kind: str, checks) -> list:
    prefix = PREFIXES.get(kind)
    return [item for item in checks or [] if prefix and isinstance(item, dict) and str(item.get("id", "")).startswith(prefix)
            and item.get("id") not in EXCLUDED and not str(item.get("id", "")).endswith("-COVERAGE")]


def _row(item: dict) -> dict:
    return {"id": item.get("id"), "title": str(item.get("title") or "")[:160], "outcome": item.get("outcome"), "reason": str(item.get("reason") or "")[:240]}


def evaluate(kind: str, checks, *, connected: bool) -> dict:
    """The privilege level of one collector run: ``{level, label, text, answered, denied, undecided, affected, note}``."""
    if not connected:
        return {"level": "unknown", "label": LEVELS["unknown"], "answered": 0, "denied": 0, "undecided": 0, "affected": [], "note": NOTE,
                "text": "Ulanish bajarilmadi, hech narsa o‘qilmadi: hisob huquqlari baholanmadi."}
    rows = _relevant(kind, checks)
    answered = [item for item in rows if item.get("outcome") in ANSWERED]
    denied = [item for item in rows if item.get("outcome") == "permission_denied"]
    undecided = [item for item in rows if item.get("outcome") not in ANSWERED | NOT_ABOUT_RIGHTS | {"permission_denied"}]
    counts = {"answered": len(answered), "denied": len(denied), "undecided": len(undecided), "note": NOTE}
    if denied:
        listed = [_row(item) for item in denied[:MAX_LISTED]]
        return {"level": "limited", "label": LEVELS["limited"], **counts, "affected": listed,
                "text": f"{len(denied)} ta o‘qish huquq yetishmagani sabab rad etildi; shu tekshiruvlar to‘liq emas. Hisobga faqat o‘qish uchun kerakli huquq berilsa, ular to‘ldiriladi."}
    if undecided or not answered:
        listed = [_row(item) for item in undecided[:MAX_LISTED]]
        text = ("Hech bir o‘qish javob bermadi: huquqlar baholanmadi." if not answered
                else f"{len(undecided)} ta o‘qish javob bermadi, lekin sababi ruxsat yetishmasligi ekani tasdiqlanmadi; huquqlar to‘liq baholanmadi.")
        return {"level": "unknown", "label": LEVELS["unknown"], **counts, "affected": listed, "text": text}
    return {"level": "full", "label": LEVELS["full"], **counts, "affected": [],
            "text": f"Bajarilgan {len(answered)} ta o‘qishning barchasi javob berdi, hech biri rad etilmadi. Bu hisobning boshqa huquqlari (guruh a’zoligi, imtiyozlar) tasdiqlangani degani emas."}
