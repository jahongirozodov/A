"""VUL-16: written-permission record and per-run confirmation for V2 safe confirmation.

TZ 14.1 defines four levels. ``O`` (detection) and ``V1`` (evidence-based confirmation) read what the audit is
already allowed to read. ``V2`` is a pre-reviewed, non-damaging check and needs more than the audit's own
authorization: a written permission record (who gave it, the document, scope, exclusions, expiry) and the
operator's confirmation for this particular run. Without both, the V2 step is skipped with a plain reason; it is
never started on a best-effort basis. ``E`` (exploitation) does not exist here: no field, step or level of a
permission record can ask for it, and unknown fields are refused.

The only V2 step is the reviewed read-only Nuclei template run (``nuclei_template``). Banner and configuration
reads are V1 and need no extra permission.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Callable
from uuid import uuid4

from .scope import _interval, _tokens, address_in_scope

V2_STEPS = {"nuclei_template": "Ko‘rib chiqilgan Nuclei shablonlari (faqat GET/HEAD so‘rovlari)"}
MAX_VALIDITY_DAYS = 365
MAX_RECORDS = 200
_FIELDS = {"grantedBy", "documentRef", "scope", "exclusions", "expiresAt", "steps", "level"}


def _text(value, label, low, high):
    if not isinstance(value, str):
        raise ValueError(f"{label} matn bo‘lishi kerak.")
    text = " ".join(value.split())
    if not low <= len(text) <= high or not text.isprintable():
        raise ValueError(f"{label} {low}–{high} belgidan iborat oddiy matn bo‘lishi kerak.")
    return text


def _ranges(value, label, *, required):
    """IP, CIDR or range tokens only: a hostname would need DNS at use time, which a permission never allows."""
    if value is None and not required:
        return []
    if not isinstance(value, (str, list)) or isinstance(value, list) and any(not isinstance(item, str) for item in value):
        raise ValueError(f"{label} IP, CIDR yoki IP oralig‘i ro‘yxati bo‘lishi kerak.")
    tokens = _tokens(value)
    if required and not tokens:
        raise ValueError(f"{label} bo‘sh bo‘lmasligi kerak.")
    if len(tokens) > 256:
        raise ValueError(f"{label}da 256 tadan ko‘p yozuv bo‘lmasin.")
    for token in tokens:
        if len(token) > 128 or _interval(token, usable_hosts=False) is None:
            raise ValueError(f"{label}da hostname emas, aniq IP, CIDR yoki IP oralig‘i bo‘lishi kerak: {token[:60]}")
    return tokens


def _expiry(value, now):
    if not isinstance(value, str):
        raise ValueError("Ruxsat muddati (expiresAt) ISO sana-vaqt shaklida bo‘lishi kerak.")
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("Ruxsat muddati ISO sana-vaqt shaklida bo‘lishi kerak.") from error
    if moment.tzinfo is None:
        raise ValueError("Ruxsat muddati vaqt mintaqasi bilan kiritilishi kerak.")
    moment = moment.astimezone(timezone.utc)
    if moment <= now:
        raise ValueError("Yozma ruxsatning muddati allaqachon tugagan.")
    if moment > now + timedelta(days=MAX_VALIDITY_DAYS):
        raise ValueError(f"Yozma ruxsat muddati {MAX_VALIDITY_DAYS} kundan uzoq bo‘lmasin.")
    return moment.isoformat()


def validate_permission(value, *, actor: str, now: datetime | None = None) -> dict:
    """A new permission record from the operator's form; raises ValueError (Uzbek) for anything incomplete or outside the rules."""
    now = now or datetime.now(timezone.utc)
    if not isinstance(value, dict):
        raise ValueError("Yozma ruxsat yozuvi obyekt bo‘lishi kerak.")
    unknown = set(value) - _FIELDS
    if unknown:
        raise ValueError("Yozma ruxsat yozuvida qo‘llanmaydigan maydon bor: " + ", ".join(sorted(str(item)[:40] for item in unknown))
                         + ". Ekspluatatsiya (E) darajasi bu dasturda mavjud emas.")
    if value.get("level", "V2") != "V2":
        raise ValueError("Faqat V2 (xavfsiz tasdiqlash) uchun ruxsat yozish mumkin; ekspluatatsiya (E) bu dasturda mavjud emas.")
    steps = value.get("steps", list(V2_STEPS))
    if not isinstance(steps, list) or not steps or len(set(steps)) != len(steps) or any(step not in V2_STEPS for step in steps):
        raise ValueError("Ruxsat qadamlari faqat ro‘yxatdagi oldindan ko‘rib chiqilgan xavfsiz tekshiruvlardan iborat bo‘lishi kerak.")
    record = {"id": "v2p-" + uuid4().hex[:16], "level": "V2",
              "grantedBy": _text(value.get("grantedBy"), "Ruxsat bergan shaxs (F.I.Sh., lavozim)", 3, 200),
              "documentRef": _text(value.get("documentRef"), "Yozma ruxsat hujjati (raqami va sanasi)", 3, 200),
              "scope": _ranges(value.get("scope"), "Ruxsat qamrovi", required=True),
              "exclusions": _ranges(value.get("exclusions"), "Ruxsat istisnolari", required=False),
              "expiresAt": _expiry(value.get("expiresAt"), now), "steps": list(steps),
              "createdAt": now.isoformat(), "createdBy": str(actor)[:128], "revokedAt": None, "revokedBy": None}
    return record


class SafeConfirmation:
    """One audit's V2 permission: the written record plus the operator who confirmed it for this run.

    ``allows`` is asked for every device and step at the moment the step would start, so an expiry, a revocation
    or an out-of-scope device stops it even in the middle of an audit.
    """

    def __init__(self, permission: dict, confirmed_by: str, confirmed_at: str | None = None, still_valid: Callable[[], bool] | None = None):
        self.permission = dict(permission)
        self.confirmed_by = str(confirmed_by)[:128]
        self.confirmed_at = confirmed_at or datetime.now(timezone.utc).isoformat()
        self._still_valid = still_valid

    @property
    def expires_at(self) -> datetime:
        return datetime.fromisoformat(self.permission["expiresAt"])

    def allows(self, ip: str, step: str, now: datetime | None = None) -> tuple[bool, str]:
        now = now or datetime.now(timezone.utc)
        record = self.permission
        if step not in record.get("steps", []) or step not in V2_STEPS:
            return False, "Bu xavfsiz tekshiruv yozma ruxsatda ko‘rsatilmagan; bajarilmadi."
        if record.get("revokedAt") or (self._still_valid is not None and not self._still_valid()):
            return False, "Yozma ruxsat bekor qilingan; xavfsiz tasdiqlash (V2) bajarilmadi."
        if now >= self.expires_at:
            return False, "Yozma ruxsat muddati tugagan; xavfsiz tasdiqlash (V2) bajarilmadi."
        if not address_in_scope(ip, record.get("scope", [])):
            return False, "Qurilma manzili yozma ruxsatdagi qamrovga kirmaydi; xavfsiz tasdiqlash (V2) bajarilmadi."
        if record.get("exclusions") and address_in_scope(ip, record["exclusions"]):
            return False, "Qurilma yozma ruxsatdagi istisnolar ro‘yxatida; xavfsiz tasdiqlash (V2) bajarilmadi."
        return True, ""

    def summary(self) -> dict:
        """What is stored with the audit and its evidence: who permitted what, by which document, until when, and who confirmed this run."""
        record = self.permission
        return {"level": "V2", "permissionId": record["id"], "grantedBy": record["grantedBy"], "documentRef": record["documentRef"],
                "scope": list(record["scope"]), "exclusions": list(record.get("exclusions", [])), "expiresAt": record["expiresAt"],
                "steps": list(record["steps"]), "confirmedBy": self.confirmed_by, "confirmedAt": self.confirmed_at}


def confirmation_from_request(value, find: Callable[[str], dict | None], operator: str, now: datetime | None = None,
                              still_valid: Callable[[str], bool] | None = None) -> SafeConfirmation | None:
    """The operator's per-run choice. ``None`` means plain O/V1 (no V2). A choice that cannot be honoured is refused, never ignored."""
    if value in (None, {}, False):
        return None
    if not isinstance(value, dict) or set(value) - {"permissionId", "confirmed"}:
        raise ValueError("Xavfsiz tasdiqlash tanlovi faqat permissionId va confirmed maydonlaridan iborat bo‘lishi kerak.")
    if value.get("confirmed") is not True:
        raise ValueError("Xavfsiz tasdiqlash (V2) uchun operator tasdig‘i (confirmed=true) talab qilinadi.")
    ident = value.get("permissionId")
    record = find(ident) if isinstance(ident, str) and ident else None
    if record is None:
        raise ValueError("Tanlangan yozma ruxsat yozuvi topilmadi.")
    now = now or datetime.now(timezone.utc)
    if record.get("revokedAt"):
        raise ValueError("Tanlangan yozma ruxsat bekor qilingan.")
    if now >= datetime.fromisoformat(record["expiresAt"]):
        raise ValueError("Tanlangan yozma ruxsatning muddati tugagan.")
    check = (lambda: still_valid(record["id"])) if still_valid else None
    return SafeConfirmation(record, operator, now.isoformat(), check)
