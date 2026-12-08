"""Evaluate the already-collected default Active Directory domain policy."""
from __future__ import annotations

import re

from .network import check, finding


_INT64_MIN = -(1 << 63)
_TICKS_PER_SECOND = 10_000_000
_FLAG_CONTROLS = (
    (
        "AD-PASSWORD-COMPLEXITY", "Domen paroli murakkabligi", 1, True,
        "Domenning asosiy parol siyosatida murakkablik talabi o‘chirilgan", "O‘rta",
        "Domenning asosiy parol siyosatida murakkablik talabini yoqishni administrator bilan ko‘rib chiqing.",
    ),
    (
        "AD-REVERSIBLE", "Parolni qaytariladigan shaklda saqlash", 16, False,
        "Domen siyosatida qayta tiklanadigan parol saqlash yoqilgan", "Yuqori",
        "Parolni qaytariladigan shaklda saqlashni o‘chirish imkonini administrator bilan tekshiring.",
    ),
)
_COUNT_CONTROLS = (
    ("minPwdLength", "AD-PASSWORD-MIN-LENGTH", "Domen parolining minimal uzunligi", "belgi"),
    ("pwdHistoryLength", "AD-PASSWORD-HISTORY", "Domen parollari tarixi", "ta parol"),
    ("lockoutThreshold", "AD-LOCKOUT-THRESHOLD", "Domen hisobini bloklash chegarasi", "ta muvaffaqiyatsiz urinish"),
)


def _integer(value: object, minimum: int, maximum: int) -> int | None:
    if isinstance(value, list):
        if len(value) != 1:
            return None
        value = value[0]
    if isinstance(value, str):
        value = value.strip()
        if not re.fullmatch(r"-?[0-9]{1,19}", value):
            return None
        value = int(value)
    return value if type(value) is int and minimum <= value <= maximum else None


def _duration(ticks: int) -> str:
    seconds, fraction = divmod(-ticks, _TICKS_PER_SECOND)
    if fraction:
        return f"{seconds}.{fraction:07d}".rstrip("0") + " soniya"
    for divisor, unit in ((86_400, "kun"), (3_600, "soat"), (60, "daqiqa")):
        if seconds >= divisor and seconds % divisor == 0:
            return f"{seconds // divisor} {unit}"
    return f"{seconds} soniya"


def evaluate_domain_policy(ip: str, port: int, proof: dict | None, unavailable: str = "not_checked",
                           reason: str = "") -> tuple[list[dict], list[dict]]:
    """Check default policy flags and observe numeric values without an organization baseline."""
    details = proof.get("details") if proof else None
    attributes = details.get("attributes") if isinstance(details, dict) else None
    attributes = attributes if isinstance(attributes, dict) else {}
    unknown = unavailable if proof is None else "not_checked"
    missing_reason = reason or "Domenning asosiy siyosatiga oid yaroqli dalil yetishmaydi."
    checks, findings = [], []

    flags = _integer(attributes.get("pwdProperties"), 0, (1 << 31) - 1)
    for identifier, title, mask, expected, finding_title, severity, recommendation in _FLAG_CONTROLS:
        outcome, control_reason = unknown, missing_reason
        if flags is not None:
            outcome, control_reason = "pass", "Domenning asosiy siyosatidan baholandi."
            if bool(flags & mask) != expected:
                outcome = "finding"
                findings.append(finding(ip, port, identifier, finding_title, severity, proof, recommendation))
        checks.append(check(identifier, title, outcome, proof, control_reason))

    threshold = _integer(attributes.get("lockoutThreshold"), 0, 65_535)
    for name, identifier, title, unit in _COUNT_CONTROLS:
        value = _integer(attributes.get(name), 0, 65_535)
        control_reason = missing_reason
        if value is not None:
            control_reason = f"Domenning asosiy siyosatidagi qiymat {value} {unit}."
            if name == "lockoutThreshold" and value == 0:
                control_reason = "Domenning asosiy siyosatida avtomatik bloklash chegarasi o‘chirilgan."
        checks.append(check(identifier, title, "observed" if value is not None else unknown, proof, control_reason))

    min_age = _integer(attributes.get("minPwdAge"), _INT64_MIN + 1, 0)
    max_age = _integer(attributes.get("maxPwdAge"), _INT64_MIN, 0)
    age_observed = min_age is not None and max_age is not None
    age_reason = missing_reason
    if age_observed:
        minimum = _duration(min_age)
        maximum = "cheklanmagan" if max_age in (0, _INT64_MIN) else _duration(max_age)
        age_reason = f"Domenning asosiy siyosatida minimal muddat {minimum}, maksimal muddat {maximum}."
    checks.append(check("AD-PASSWORD-AGE", "Domen parolining amal qilish muddati",
                        "observed" if age_observed else unknown, proof, age_reason))

    lockout_time = _integer(attributes.get("lockoutDuration"), _INT64_MIN, 0)
    duration_reason = missing_reason
    if lockout_time is not None:
        duration_reason = "Bloklangan hisobni qo‘lda ochish sozlangan." if lockout_time in (0, _INT64_MIN) else (
            f"Domenning asosiy siyosatidagi bloklash muddati {_duration(lockout_time)}."
        )
        if threshold == 0:
            duration_reason += " Avtomatik bloklash chegarasi o‘chirilgan."
    checks.append(check("AD-LOCKOUT-DURATION", "Domen hisobini bloklash muddati",
                        "observed" if lockout_time is not None else unknown, proof, duration_reason))
    return checks, findings
