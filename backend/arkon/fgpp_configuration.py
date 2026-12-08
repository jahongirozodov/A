"""Evaluate supplied fine-grained password policy definitions offline."""
from __future__ import annotations


_MAX_POLICIES = 100
_POLICY_ID = "AD-FGPP-POLICIES"
_POLICY_TITLE = "AD maxsus parol siyosati ta’riflari"
_SCOPE = "Baho faylda berilgan siyosat ta’riflariga tegishli."
_FLAG_CONTROLS = (
    ("complexityEnabled", True, "AD-FGPP-COMPLEXITY", "AD maxsus parol siyosatida murakkablik",
     "murakkablik talabi o‘chirilgan"),
    ("reversibleEncryptionEnabled", False, "AD-FGPP-REVERSIBLE", "AD maxsus siyosatida qaytariladigan shaklda saqlash",
     "parolni qaytariladigan shaklda saqlash yoqilgan"),
)
_NUMERIC_LIMITS = {"minPasswordLength": 255, "passwordHistoryCount": 1024, "lockoutThreshold": 65535}
_FIELDS = (*_NUMERIC_LIMITS, *(flag[0] for flag in _FLAG_CONTROLS))


def _policy_values(row: object) -> dict:
    if not isinstance(row, dict):
        return {}
    values = {}
    for field, maximum in _NUMERIC_LIMITS.items():
        value = row.get(field)
        if type(value) is int and 0 <= value <= maximum:
            values[field] = value
    for field, *_ in _FLAG_CONTROLS:
        value = row.get(field)
        if type(value) is bool:
            values[field] = value
    return values


def evaluate_fgpp_configuration(settings: object) -> list[tuple[str, str, str, dict, str]]:
    """Evaluate whitelisted settings, without resolving which policy applies to a principal."""
    settings = settings if isinstance(settings, dict) else {}
    complete = settings.get("complete")
    policies = settings.get("policies")
    count = len(policies) if isinstance(policies, list) else None
    source = {"reportedComplete": complete if type(complete) is bool else None, "policyCount": count}
    if count is None or count > _MAX_POLICIES:
        reason = (f"Siyosatlar ro‘yxati {_MAX_POLICIES} ta yozuv chegarasidan oshgan." if count is not None
                  else "Maxsus parol siyosatlarining ro‘yxati yetishmaydi yoki yaroqsiz.")
        checks = [(_POLICY_ID, _POLICY_TITLE, "not_checked", source, reason)]
        checks.extend((identifier, title, "not_checked", source, reason)
                      for _, _, identifier, title, _ in _FLAG_CONTROLS)
        return checks

    sanitized = []
    missing = dict.fromkeys(_FIELDS, count)
    for ordinal, policy in enumerate(policies, 1):
        values = _policy_values(policy)
        if values:
            sanitized.append({"ordinal": ordinal, **values})
            for field in values:
                missing[field] -= 1

    summary_status = "observed" if sanitized or (count == 0 and complete is True) else "not_checked"
    summary_reason = (f"Ro‘yxatda {count} ta ta’rif, ulardan {len(sanitized)} tasida yaroqli qiymat bor."
                      if count else "Taqdim etilgan ro‘yxatda maxsus parol siyosati ta’riflari yo‘q.")
    summary = {**source, "usablePolicyCount": len(sanitized), "missingByField": missing, "policies": sanitized}
    checks = [(_POLICY_ID, _POLICY_TITLE, summary_status, summary, f"{summary_reason} {_SCOPE}")]

    for field, expected, identifier, title, deviation in _FLAG_CONTROLS:
        affected = [policy["ordinal"] for policy in sanitized if field in policy and policy[field] is not expected]
        if affected:
            assessment = "finding"
            reason = f"Taqdim etilgan {len(affected)} ta siyosat ta’rifida {deviation}."
        elif complete is True and count > 0 and missing[field] == 0:
            assessment = "pass"
            reason = "Taqdim etilgan to‘liq ro‘yxatdagi barcha siyosatlarda ushbu sozlama talabga mos."
        else:
            assessment = "not_checked"
            reason = "Baholashga yetarli qiymatlar yoki to‘liqlik belgisi yetishmaydi."
        details = {**source, "knownPolicyCount": count - missing[field], "deviationOrdinals": affected}
        checks.append((identifier, title, assessment, details, f"{reason} {_SCOPE}"))

    return checks
