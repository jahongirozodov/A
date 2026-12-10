"""SET-21: oflayn litsenziya holati — imzo mahalliy ochiq kalit bilan tekshiriladi, tarmoqqa hech qachon chiqilmaydi.

``describe`` o‘rnatilgan litsenziyani (yoki yo‘qligini) bitta aniq holatga keltiradi va operatorga nima ko‘rsatilishini belgilaydi:

* imzo tasdiqlanmasa (``invalid``) yoki ochiq kalit yo‘q bo‘lsa (``unverifiable``) litsenziya ichidagi HECH QANDAY qiymat
  (tashkilot, muddat, ID) ko‘rsatilmaydi: imzosiz matn soxta bo‘lishi mumkin;
* imzo tasdiqlangan bo‘lsa-yu, muddat tugagan, tashkilot yoki qurilma mos kelmasa, litsenziya egasi va muddati ko‘rsatiladi:
  bu matn haqiqiy emitentdan, faqat shu kompyuterda amal qilmaydi;
* ``valid`` faqat imzo, vaqt, tashkilot va qurilma to‘liq mos bo‘lganda ``True``; ``expiring`` ham ``valid`` (muddat 30 kundan kam).

Litsenziya IP yoki audit soniga hech qanday sonli chegara qo‘ymaydi; bitta auditning texnik chegarasi (``engine.MAX_HOSTS_LIMIT``,
``engine.MAX_CONCURRENCY``) yuklamani cheklaydi va litsenziyaga bog‘liq emas. ``--enforce-license`` rejimida amaldagi litsenziyasiz yangi audit
va qayta tekshirish boshlanmaydi; tarix, hisobotlar va eksport doim ochiq qoladi. Modul faqat ``knowledge.open_license`` va
``knowledge.license_problem`` ni chaqiradi: ular fayl o‘qimaydi va tarmoqqa chiqmaydi.
"""
from __future__ import annotations

import base64
import binascii
from datetime import datetime, timezone

from . import engine, general_settings
from .knowledge import _public_key, _when, license_problem, open_license

STATES = {
    "none": "Litsenziya o‘rnatilmagan",
    "unverifiable": "Litsenziyani tekshirib bo‘lmaydi",
    "invalid": "Litsenziya yaroqsiz",
    "time_invalid": "Litsenziya sanalari noto‘g‘ri",
    "not_yet_valid": "Litsenziya hali kuchga kirmagan",
    "expired": "Litsenziya muddati tugagan",
    "wrong_organization": "Litsenziya boshqa tashkilot uchun",
    "wrong_device": "Litsenziya boshqa qurilma uchun",
    "valid": "Litsenziya amalda",
    "expiring": "Litsenziya amalda, muddati yaqin",
}
# States whose content the operator may see: the signature was verified before any of it was read.
SIGNED = frozenset({"valid", "expiring", "expired", "not_yet_valid", "wrong_organization", "wrong_device", "time_invalid"})
USABLE = frozenset({"valid", "expiring"})
_PROBLEM_STATE = {"time_invalid": "time_invalid", "not_yet_valid": "not_yet_valid", "expired": "expired",
                  "wrong_organization": "wrong_organization", "wrong_device": "wrong_device"}
_MESSAGES = {
    "none": "Litsenziya o‘rnatilmagan.",
    "unverifiable": "Bu o‘rnatishda litsenziya imzosini tekshiradigan ochiq kalit (trust/license-public.pem) yo‘q, shuning uchun o‘rnatilgan litsenziyaga ishonib bo‘lmaydi. Ilovani yetkazgan tomondan to‘liq o‘rnatuvchi so‘rang.",
    "invalid": "Litsenziya imzosi tasdiqlanmadi: fayl o‘zgartirilgan, buzilgan yoki boshqa kalit bilan imzolangan. Undagi hech qanday ma’lumot ko‘rsatilmaydi. Emitentdan yangi litsenziya faylini oling.",
    "time_invalid": "Litsenziya imzosi to‘g‘ri, lekin undagi sanalar mantiqsiz (tugash sanasi berilgan sanadan keyin emas). Emitentdan yangisini so‘rang.",
    "not_yet_valid": "Litsenziya imzosi to‘g‘ri, lekin u hali kuchga kirmagan (berilgan sana kelajakda). Kompyuter soatini tekshiring yoki emitentga murojaat qiling.",
    "expired": "Litsenziya imzosi to‘g‘ri, lekin muddati tugagan. Yangisini emitentdan oling va «Litsenziya faylini yuklash» orqali o‘rnating.",
    "wrong_organization": "Litsenziya imzosi to‘g‘ri, lekin u Sozlamalardagi tashkilot nomi uchun berilmagan. Tashkilot nomini litsenziyadagi bilan bir xil yozing yoki shu tashkilot uchun litsenziya so‘rang.",
    "wrong_device": "Litsenziya imzosi to‘g‘ri, lekin u boshqa kompyuterga bog‘langan. Shu kompyuter uchun yangi so‘rov faylini yuborib, litsenziya oling.",
    "valid": "Litsenziya imzosi, muddati, tashkilot va qurilma tekshiruvidan o‘tdi.",
    "expiring": "Litsenziya amalda, lekin muddati tugashiga {days} kun qoldi. Uzilishsiz ishlash uchun yangisini oldindan oling.",
    "expiring_today": "Litsenziya amalda, lekin muddati 24 soatdan kamroq vaqtda tugaydi. Uzilishsiz ishlash uchun yangisini hoziroq oling.",
    "malformed": "Litsenziya maydonlari to‘liq emas yoki noto‘g‘ri (ID, tashkilot yoki imkoniyatlar ro‘yxati). Undagi ma’lumot ko‘rsatilmaydi.",
}


def behaviour(state, enforced):
    """What the program does with this licence. Written out because "expired" must not mean "locked out of your own evidence"."""
    usable = state in USABLE
    always = "Audit tarixi, hisobotlar, topilmalar va eksport litsenziyadan qat’i nazar doim ochiq."
    if not enforced:
        return {"mode": "development", "newAudits": "allowed", "history": "open",
                "text": "Manba/laboratoriya rejimi: litsenziya talab qilinmaydi va yangi auditlar cheklanmaydi (tijorat faollashtirilmagan). " + always}
    if usable:
        return {"mode": "licensed", "newAudits": "allowed", "history": "open",
                "text": "Litsenziya amalda: yangi audit va qayta tekshirish ruxsat etiladi. " + always}
    return {"mode": "licensed", "newAudits": "blocked", "history": "open",
            "text": "Amaldagi litsenziya yo‘q: yangi audit va qayta tekshirish boshlanmaydi. " + always}


def limits():
    return {"ipLimit": None, "auditLimit": None,
            "text": "Litsenziya IP manzillar yoki auditlar soniga chegara qo‘ymaydi. Bitta audit uchun texnik yuklama chegarasi (litsenziyaga bog‘liq emas) bor.",
            "technical": {"maxHosts": engine.MAX_HOSTS_LIMIT, "concurrency": engine.MAX_CONCURRENCY}}


def _days_left(expires, now):
    return int((expires - now).total_seconds() // 86400) if expires > now else -int(((now - expires).total_seconds()) // 86400)


def _malformed(payload):
    """True when a signed payload has no usable id, holder or feature list (the same limits ``license_problem`` applies)."""
    ident, holder, features = payload.get("licenseId"), payload.get("organization"), payload.get("features")
    return (not isinstance(ident, str) or not 1 <= len(ident) <= 128 or not isinstance(holder, str) or not 1 <= len(holder) <= 200
            or (features is not None and (not isinstance(features, list) or any(not isinstance(item, str) for item in features))))


def describe(stored, public_key, *, organization=None, device_id=None, enforced=False, now=None):
    """The structured licence state. ``stored`` is the base64 text kept in settings (or empty); nothing here touches the network or the disk."""
    now = now or datetime.now(timezone.utc)
    result = {"state": "none", "valid": False, "label": STATES["none"], "message": _MESSAGES["none"], "holder": None, "licenseId": None,
              "issuedAt": None, "expiresAt": None, "daysLeft": None, "features": None, "deviceBound": None, "sha256": None,
              "limits": limits(), "offline": "Litsenziya faqat shu kompyuterdagi ochiq kalit bilan tekshiriladi; tarmoqqa chiqilmaydi.",
              "warningDays": general_settings.LICENSE_WARNING_DAYS}

    def finish(state, message=None, payload=None, digest=None, expires=None):
        result.update(state=state, valid=state in USABLE, label=STATES[state], message=message or _MESSAGES[state], sha256=digest)
        if payload is not None:
            result.update(holder=payload["organization"], licenseId=payload["licenseId"], issuedAt=payload["issuedAt"], expiresAt=payload["expiresAt"],
                          features=list(payload["features"]) if isinstance(payload.get("features"), list) else None,
                          deviceBound=bool(payload.get("deviceId")))
            if expires is not None:
                result["daysLeft"] = _days_left(expires, now)
        result["behaviour"] = behaviour(state, enforced)
        return result

    if not stored:
        return finish("none")
    try:
        key = _public_key(public_key)
    except ValueError:
        return finish("unverifiable")
    try:
        blob = base64.b64decode(stored, validate=True)
        payload, digest = open_license(blob, key)
    except (ValueError, TypeError, binascii.Error):
        return finish("invalid")
    # The structure is judged first: a date problem (expired, not yet valid) must not be reported for a payload that lacks the holder or the id,
    # and nothing below may read a field that is missing or is not text.
    if _malformed(payload):
        return finish("invalid", _MESSAGES["malformed"], digest=digest)
    try:
        problem = license_problem(payload, organization, device_id, now)
    except ValueError:
        # Signed, but a date is not a date: show nothing that cannot be relied on.
        return finish("invalid", _MESSAGES["time_invalid"], digest=digest)
    if problem and problem[0] in {"id_missing", "organization_missing", "features_invalid"}:
        return finish("invalid", _MESSAGES["malformed"], digest=digest)
    expires = _when(payload["expiresAt"])
    if problem:
        return finish(_PROBLEM_STATE[problem[0]], payload=payload, digest=digest, expires=expires)
    days = _days_left(expires, now)
    if days <= general_settings.LICENSE_WARNING_DAYS:
        message = _MESSAGES["expiring"].format(days=days) if days else _MESSAGES["expiring_today"]
        return finish("expiring", message, payload, digest, expires)
    return finish("valid", payload=payload, digest=digest, expires=expires)
