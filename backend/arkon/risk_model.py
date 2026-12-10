"""RISK-01 ... RISK-06: the one documented, deterministic ARKON risk formula.

The same inputs always give the same result: nothing here reads a clock, a file or a random source except the instant that the
caller passes in ``inputs["at"]`` (used only to decide whether a recorded mitigation is still valid). The result is explained
factor by factor, and every factor says which axis of the matrix it moves and by how many steps (its weight).

Formula (``MODEL`` below is the same text in data form and is served by ``GET /api/risk/model``)::

    impact     = max(technical severity, device criticality)            # criticality only raises, never lowers
    likelihood = KEV listed -> highest;  else EPSS band;  else the stated default (O‘rta, the result is then provisional)
    likelihood = likelihood + 1 if the operator marked the device internet-facing        (capped at the highest)
    unmitigated level = MATRIX[likelihood][impact]
    likelihood = likelihood - 1 while a confirmed mitigation is valid                      (floored at the lowest)
    level      = MATRIX[likelihood][impact]

CVSS is never changed or mixed into the score: it is carried next to the result as the separate technical number. Unknown
inputs (no criticality, no KEV or EPSS data, an EPSS value older than 30 days, unknown exposure) add nothing and never lower
the risk; only an explicit, valid, unexpired mitigation record lowers it, and the result keeps the unmitigated level beside it.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from datetime import datetime, timezone

from . import risk_settings
from .candidate_risk import explain_epss, explain_kev
from .vuln_confidence import valid_hash
from .vuln_records import device_asset

ALGORITHM = "arkon-matrix-2.0"
LEVELS = ["Past", "O‘rta", "Yuqori", "Kritik"]
LIKELIHOODS = ["Past", "O‘rta", "Yuqori", "Juda yuqori"]
MATRIX = [
    ["Past", "Past", "O‘rta", "Yuqori"],
    ["Past", "O‘rta", "Yuqori", "Yuqori"],
    ["O‘rta", "Yuqori", "Yuqori", "Kritik"],
    ["O‘rta", "Yuqori", "Kritik", "Kritik"],
]
DEFAULT_REMEDIATION_DAYS = {"Kritik": 3, "Yuqori": 7, "O‘rta": 30, "Past": 90}
CRITICALITY_NAMES = {1: "Past", 2: "O‘rta", 3: "Yuqori", 4: "Kritik"}
EPSS_BANDS = ((0.5, 3), (0.1, 2), (0.01, 1), (0.0, 0))
DEFAULT_LIKELIHOOD = 1
EXPOSURE_STEPS = 1
MITIGATION_STEPS = 1
_SEVERITY_NAMES = {"critical": "Kritik", "high": "Yuqori", "medium": "O‘rta", "low": "Past"}

MODEL = {
    "id": ALGORITHM,
    "title": "ARKON kontekstli xavf formulasi",
    "summary": ("Xavf darajasi ta’sir va ehtimol matritsasidan olinadi. CVSS texnik bahosi o‘zgartirilmaydi va formulaga aralashtirilmaydi. "
                "Noma’lum omil hech qachon xavfni pasaytirmaydi; faqat yaroqli, muddati o‘tmagan tasdiqlangan himoya chorasi pasaytiradi."),
    "levels": LEVELS, "likelihoods": LIKELIHOODS, "matrix": MATRIX,
    "matrixNote": "Qator: ehtimol (Past … Juda yuqori); ustun: ta’sir (Past … Kritik).",
    "steps": [
        "1. Ta’sir = eng kattasi (texnik jiddiylik, qurilma muhimligi). Muhimlik ta’sirni faqat ko‘taradi.",
        "2. Ehtimol: KEV ro‘yxatida bo‘lsa eng yuqori; bo‘lmasa EPSS oralig‘i; ikkalasi ham yo‘q bo‘lsa «O‘rta» va baho dastlabki.",
        "3. Operator qurilmani internetga ochiq deb belgilagan bo‘lsa ehtimol 1 pog‘onaga oshadi (eng yuqoridan oshmaydi).",
        "4. Himoyasiz daraja = matritsa[ehtimol][ta’sir].",
        "5. Tasdiqlangan himoya chorasi amalda bo‘lsa ehtimol 1 pog‘onaga kamayadi (eng pastdan tushmaydi); himoyasiz daraja yoniga yoziladi.",
        "6. Ustuvorlik: Kritik P0, Yuqori P1, O‘rta P2, Past P3; muddat siyosatdagi kunlar bo‘yicha.",
    ],
    "factors": [
        {"id": "severity", "label": "Texnik jiddiylik", "axis": "impact", "mode": "base", "weights": {"Past": 1, "O‘rta": 2, "Yuqori": 3, "Kritik": 4},
         "rule": "Topilma jiddiyligi ta’sirning asosi. Noma’lum jiddiylik O‘rta deb olinadi."},
        {"id": "criticality", "label": "Qurilma muhimligi", "axis": "impact", "mode": "floor", "weights": {"Past": 1, "O‘rta": 2, "Yuqori": 3, "Kritik": 4},
         "rule": "Operator belgilagan muhimlik ta’sirning pastki chegarasi bo‘ladi: ta’sir = eng kattasi (jiddiylik, muhimlik). Belgilanmagan bo‘lsa taxmin qilinmaydi va baho dastlabki."},
        {"id": "kev", "label": "CISA KEV", "axis": "likelihood", "mode": "set", "weight": 4,
         "rule": "KEV ro‘yxatida bo‘lsa ehtimol «Juda yuqori». Ro‘yxatda yo‘qligi yoki ma’lumot yo‘qligi ehtimolni pasaytirmaydi."},
        {"id": "epss", "label": "EPSS", "axis": "likelihood", "mode": "set",
         "bands": [{"min": 0.5, "weight": 4}, {"min": 0.1, "weight": 3}, {"min": 0.01, "weight": 2}, {"min": 0.0, "weight": 1}],
         "rule": "KEV bo‘lmasa EPSS oralig‘i ehtimolni belgilaydi. 30 kundan eski yoki yaroqsiz qiymat hisobga olinmaydi va sababi yoziladi."},
        {"id": "default", "label": "Boshlang‘ich ehtimol", "axis": "likelihood", "mode": "set", "weight": DEFAULT_LIKELIHOOD + 1,
         "rule": "KEV ham, EPSS ham bo‘lmasa ehtimol «O‘rta» deb olinadi va baho dastlabki deb belgilanadi."},
        {"id": "exposure", "label": "Tarmoqqa ochiqlik", "axis": "likelihood", "mode": "add", "weight": EXPOSURE_STEPS,
         "rule": "Operator qurilmani internetga ochiq deb belgilasa +1 (eng yuqoridan oshmaydi). Xizmat audit kompyuteridan ko‘rinishi tasdiqlangan ochiqlik sifatida yoziladi, lekin ehtimolni o‘zgartirmaydi. Noma’lum ochiqlik hech narsani o‘zgartirmaydi."},
        {"id": "mitigation", "label": "Tasdiqlangan himoya chorasi", "axis": "likelihood", "mode": "add", "weight": -MITIGATION_STEPS,
         "rule": "Dalil havolasi, muallif, sana va amal muddati bor, bekor qilinmagan va muddati o‘tmagan chora -1 (eng pastdan tushmaydi). Muddati o‘tgan chora hisobga olinmaydi."},
    ],
    "priorities": {"Kritik": "P0", "Yuqori": "P1", "O‘rta": "P2", "Past": "P3"},
    "defaults": {"likelihood": LIKELIHOODS[DEFAULT_LIKELIHOOD], "remediationDays": DEFAULT_REMEDIATION_DAYS, "epssStaleAfterDays": 30},
}


def fingerprint() -> str:
    """A hash of the whole documented model: a changed weight or matrix without a new algorithm id is caught by a test."""
    return hashlib.sha256(json.dumps(MODEL, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def instant(value):
    """A UTC datetime from an ISO-8601 text (a bare date or a time without zone is read as UTC), or None when it is not a date."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not isinstance(value, str) or not 8 <= len(value.strip()) <= 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def _text(value, limit=160) -> str:
    return " ".join(str(value or "").split())[:limit]


def _level_name(value):
    """A criticality given as 1..4 or as its name, as the number; anything else (a bool, 0, 7, text) is not a criticality."""
    if type(value) is int:
        return value if value in CRITICALITY_NAMES else None
    if isinstance(value, str):
        for number, name in CRITICALITY_NAMES.items():
            if value.strip().casefold() == name.casefold():
                return number
    return None


def resolve_criticality(device, policy, inputs) -> dict:
    """The criticality that applies to one device and where it comes from.

    Precedence: the operator's value for this very device, then the operator's value for the device's group (its category), then the
    value in the organisation policy (by device id). Nothing is guessed: with none of them the result is ``level None`` (belgilanmagan).
    """
    device = device if isinstance(device, dict) else {}
    asset = device_asset(device)
    operator = inputs.get("criticality") if isinstance(inputs, dict) and isinstance(inputs.get("criticality"), dict) else {}
    for source, table, key in (("device", operator.get("devices"), asset), ("group", operator.get("groups"), device.get("category"))):
        entry = table.get(key) if isinstance(table, dict) and isinstance(key, str) else None
        level = _level_name(entry.get("level")) if isinstance(entry, dict) else None
        if level is not None:
            return {"level": level, "name": CRITICALITY_NAMES[level], "source": source, "by": entry.get("by"), "at": entry.get("at"),
                    "reason": entry.get("reason"), "group": key if source == "group" else None}
    by_policy = (policy or {}).get("assetCriticality") if isinstance((policy or {}).get("assetCriticality"), dict) else {}
    level = by_policy.get(device.get("id"))
    if type(level) is int and level in CRITICALITY_NAMES:
        return {"level": level, "name": CRITICALITY_NAMES[level], "source": "policy", "by": None, "at": None, "reason": None, "group": None}
    # SET-13: the administrator's stated default for the device category, the last resort; a category without an entry stays unset.
    category = device.get("category")
    default = risk_settings.effective(policy)["criticalityDefaults"].get(category) if isinstance(category, str) else None
    if type(default) is int and default in CRITICALITY_NAMES:
        return {"level": default, "name": CRITICALITY_NAMES[default], "source": "default", "by": None, "at": None, "reason": None, "group": category}
    return {"level": None, "name": None, "source": None, "by": None, "at": None, "reason": None, "group": None}


def _criticality_factor(resolved) -> dict:
    base = {"id": "criticality", "label": "Aktiv muhimligi", "axis": "impact", "mode": "floor"}
    if resolved["level"] is None:
        return {**base, "state": "unknown", "weight": 0,
                "text": "Aktiv muhimligi: belgilanmagan. Ta’sir texnik jiddiylikdan olindi; muhimlik taxmin qilinmadi va baho dastlabki."}
    where = {"device": "shu qurilma uchun operator belgilagan", "group": f"«{resolved['group']}» guruhi uchun operator belgilagan",
             "policy": "tashkilot siyosatidagi", "default": f"tashkilot siyosatidagi «{resolved['group']}» turi uchun standart (administrator belgilagan, qurilmaga xos emas)"}[resolved["source"]]
    text = f"Aktiv muhimligi: {resolved['name']} ({where}). Ta’sir kamida «{LEVELS[resolved['level'] - 1]}» deb olindi."
    if resolved["source"] not in {"policy", "default"} and resolved.get("by"):
        text += f" Belgilagan: {resolved['by']}, {str(resolved.get('at') or '')[:10]}."
    return {**base, "state": "used", "weight": resolved["level"], "value": resolved["level"], "source": resolved["source"], "text": text}


def _observed_reachable(subject, device) -> dict | None:
    """The service of the finding's own port, when this audit computer reached it (a stored, hashed tcp_connect observation)."""
    port = subject.get("port")
    if type(port) is not int or port < 1:
        return None
    for service in device.get("services") or []:
        proof = service.get("evidence") if isinstance(service, dict) else None
        details = proof.get("details") if isinstance(proof, dict) else None
        if (isinstance(service, dict) and service.get("port") == port and isinstance(details, dict) and details.get("state") == "open"
                and proof.get("method") == "tcp_connect" and valid_hash(proof.get("sha256"))):
            return {"port": port, "sha256": proof["sha256"]}
    return None


def _zone(policy, device):
    """The name of the organisation's segmentation zone that holds the device address, or None (never raises on a damaged policy)."""
    try:
        address = ipaddress.ip_address(device.get("ip"))
        for zone in (policy.get("segmentation") or {}).get("zones") or []:
            if any(address in ipaddress.ip_network(cidr, strict=False) for cidr in zone.get("cidrs") or []):
                return str(zone.get("name"))[:120]
    except (ValueError, TypeError, AttributeError):
        return None
    return None


def _exposure(subject, device, inputs, asset, zone=None, steps=EXPOSURE_STEPS) -> tuple[dict, int]:
    base = {"id": "exposure", "label": "Tarmoqqa ochiqlik", "axis": "likelihood", "mode": "add"}
    flags = inputs.get("exposure") if isinstance(inputs, dict) and isinstance(inputs.get("exposure"), dict) else {}
    entry = flags.get(asset) if isinstance(flags, dict) else None
    declared = entry.get("internetFacing") if isinstance(entry, dict) else None
    where = f" Qurilma manzili bo‘yicha siyosatdagi «{zone}» zonasida." if zone else ""
    if declared is True:
        by = f" Belgilagan: {entry.get('by')}, {str(entry.get('at') or '')[:10]}." if entry.get("by") else ""
        return {**base, "state": "internet", "weight": steps, "source": "operator",
                "text": f"Operator qurilmani internetga ochiq deb belgilagan (dalil emas, operator bayoni): ehtimol {steps} pog‘onaga oshirildi." + by + where}, steps
    reached = _observed_reachable(subject, device)
    if reached is not None:
        inside = " Operator qurilmani ichki deb belgilagan; bu xavfni pasaytirmaydi." if declared is False else ""
        return {**base, "state": "reachable", "weight": 0, "source": "audit", "port": reached["port"], "evidenceSha256": reached["sha256"],
                "text": f"TCP/{reached['port']} xizmati audit kompyuteridan ulanish orqali tasdiqlandi. Bu internetdan ochiqligini isbotlamaydi; ehtimol o‘zgarmadi." + inside + where}, 0
    if declared is False:
        return {**base, "state": "internal_declared", "weight": 0, "source": "operator",
                "text": "Operator qurilmani ichki deb belgilagan. Bu dalil emas va xavfni pasaytirmaydi." + where}, 0
    return {**base, "state": "unknown", "weight": 0, "source": None,
            "text": "Ochiqlik dalili yo‘q: noma’lum. Noma’lum ochiqlik xavfni pasaytirmaydi." + where}, 0


def _mitigation(record_id, inputs, at, steps=MITIGATION_STEPS) -> tuple[dict, int]:
    base = {"id": "mitigation", "label": "Tasdiqlangan himoya chorasi", "axis": "likelihood", "mode": "add"}
    rows = [item for item in (inputs.get("mitigations") if isinstance(inputs, dict) and isinstance(inputs.get("mitigations"), list) else [])
            if isinstance(item, dict) and record_id and item.get("recordId") == record_id]
    if not rows:
        return {**base, "state": "none", "weight": 0, "text": "Tasdiqlangan himoya chorasi qayd etilmagan."}, 0
    states = []
    for item in rows:
        started, ends, revoked = instant(item.get("createdAt")), instant(item.get("expiresAt")), instant(item.get("revokedAt"))
        complete = all(isinstance(item.get(key), str) and item[key].strip() for key in ("evidenceRef", "by", "description"))
        if not complete or started is None or ends is None:
            state = "invalid"
        elif revoked is not None and revoked <= at:
            state = "revoked"
        elif started > at:
            state = "not_started"
        elif ends <= at:
            state = "expired"
        else:
            state = "active"
        states.append((state, item, ends))
    active = [row for row in states if row[0] == "active"]
    if active:
        soonest = min(active, key=lambda row: row[2])[1]
        text = (f"Tasdiqlangan himoya chorasi amalda: «{_text(soonest.get('description'), 120)}» (dalil: {_text(soonest.get('evidenceRef'), 80)}; "
                f"{_text(soonest.get('by'), 60)}, {str(soonest.get('createdAt'))[:10]}; amal qilish muddati {str(soonest.get('expiresAt'))[:10]}). ")
        if steps == 0:
            # SET-13: the organisation chose that mitigations give no credit; the record is shown, the likelihood is unchanged.
            return {**base, "state": "active", "weight": 0, "ids": [row[1].get("id") for row in active], "expiresAt": soonest.get("expiresAt"),
                    "text": text + "Tashkilot sozlamasida himoya choralari xavfni pasaytirmaydi (0 pog‘ona): ehtimol o‘zgarmadi."}, 0
        text += f"Ehtimol {steps} pog‘onaga kamaytirildi; himoyasiz daraja yonida ko‘rsatiladi."
        return {**base, "state": "active", "weight": -steps, "ids": [row[1].get("id") for row in active],
                "expiresAt": soonest.get("expiresAt"), "text": text}, steps
    newest = max(states, key=lambda row: (row[2] or datetime.min.replace(tzinfo=timezone.utc)))
    reason = {"expired": f"muddati {str(newest[1].get('expiresAt'))[:10]} da tugagan", "revoked": "bekor qilingan",
              "invalid": "yozuvi to‘liq emas (dalil, muallif yoki sana yo‘q)", "not_started": "hali boshlanmagan"}[newest[0]]
    return {**base, "state": newest[0], "weight": 0, "ids": [row[1].get("id") for row in states],
            "text": f"Himoya chorasi {reason}: xavf pasaytirilmadi. Yangi dalil bilan yangilang yoki topilmani bartaraf eting."}, 0


def assess(subject, device=None, policy=None, inputs=None, *, record_id=None, scores=None) -> dict:
    """The explained ARKON risk of one finding-like item. ``subject`` carries ``severity`` (and optionally ``cvss``, ``port``, ``kev``, ``epss``).

    ``scores`` is a pinned score block of the CVE the item belongs to (as the audit stored it with the CVE candidate); when it
    is given it replaces the plain ``kev``/``epss`` of ``subject``. ``inputs`` are the operator records (criticality, exposure, mitigations)
    and the instant ``at`` the mitigation validity is judged at.
    """
    subject = subject if isinstance(subject, dict) else {}
    device = device if isinstance(device, dict) else {}
    policy = policy if isinstance(policy, dict) else {}
    inputs = inputs if isinstance(inputs, dict) else {}
    settings = risk_settings.effective(policy)
    at = instant(inputs.get("at")) or datetime.now(timezone.utc)
    asset = device_asset(device)
    reasons, factors = [], []
    severity = subject.get("severity", "O‘rta")
    severity = _SEVERITY_NAMES.get(str(severity).lower(), severity)
    technical = LEVELS.index(severity) if severity in LEVELS else 1
    factors.append({"id": "severity", "label": "Texnik jiddiylik", "axis": "impact", "mode": "base", "state": "used" if severity in LEVELS else "unknown", "weight": technical + 1,
                    "text": (f"Topilma jiddiyligi: {severity}." if severity in LEVELS else "Jiddiylik noma’lum: O‘rta deb olindi.")
                    + " CVSS bahosi alohida saqlanadi va formulaga qo‘shilmaydi."})
    resolved = resolve_criticality(device, policy, inputs)
    criticality = resolved["level"]
    # A category default (SET-13) is a blanket decision, not a confirmed value for this device: it is used, and the result stays provisional.
    provisional = criticality is None or resolved["source"] == "default"
    impact = max(technical, criticality - 1) if criticality is not None else technical
    reasons.append("Ta’sir texnik jiddiylikdan olindi." if criticality is None else
                   "Qurilma turi uchun tashkilot standart muhimligi hisobga olindi (qurilmaga xos tasdiq emas, baho dastlabki)." if resolved["source"] == "default"
                   else "Aktivning tasdiqlangan biznes muhimligi hisobga olindi.")
    factors.append(_criticality_factor(resolved))
    # likelihood: KEV, then EPSS, then the stated default
    kev_info = epss_info = None
    if isinstance(scores, dict):
        kev_info, kev_flag = explain_kev(scores)
        epss_info, epss_value = explain_epss(scores, settings["epssStaleAfterDays"])
        kev = kev_flag is True
    else:
        kev, epss_value = subject.get("kev") is True, subject.get("epss")
    epss_usable = type(epss_value) in (int, float) and math.isfinite(epss_value) and 0 <= epss_value <= 1
    if kev:
        likelihood = 3
        reasons.append("Ishonchli bazada KEV belgisi mavjud.")
    elif epss_usable:
        likelihood = next(band for floor, band in risk_settings.epss_bands(settings) if epss_value >= floor)
        reasons.append("Bazadagi EPSS ehtimoli: " + str(epss_value))
    else:
        likelihood = risk_settings.default_likelihood_index(settings)
        provisional = True
        reasons.append(f"KEV/EPSS dalili yo‘q; ehtimol {LIKELIHOODS[likelihood].lower()} deb dastlabki baholandi.")
    if epss_info is not None and epss_info.get("state") in {"stale", "unknown"}:
        reasons.append("EPSS hisobga olinmadi: " + epss_info["text"])
    factors.append({"id": "kev", "label": "CISA KEV", "axis": "likelihood", "mode": "set", "state": kev_info["state"] if kev_info else ("listed" if kev else "unknown"),
                    "weight": 4 if kev else 0,
                    "text": kev_info["text"] if kev_info else ("KEV belgisi bor: ehtimol eng yuqori." if kev else "KEV ma’lumoti yo‘q: ehtimolga ta’sir qilmadi.")})
    epss_applied = epss_usable and not kev
    factors.append({"id": "epss", "label": "EPSS", "axis": "likelihood", "mode": "set",
                    "state": epss_info["state"] if epss_info else ("used" if epss_usable else "unknown"), "weight": likelihood + 1 if epss_applied else 0,
                    "text": epss_info["text"] if epss_info else (f"EPSS {epss_value}: ehtimol oralig‘i belgilandi." if epss_usable else "EPSS ma’lumoti yo‘q: ehtimolga ta’sir qilmadi.")})
    if not kev and not epss_usable:
        factors.append({"id": "default", "label": "Boshlang‘ich ehtimol", "axis": "likelihood", "mode": "set", "state": "assumed", "weight": likelihood + 1,
                        "text": f"KEV ham, EPSS ham yo‘q: ehtimol «{LIKELIHOODS[likelihood]}» deb taxmin qilindi va baho dastlabki. Bu qurilma xavfsiz degani emas."})
    base_likelihood = likelihood
    exposure_factor, exposure_steps = _exposure(subject, device, inputs, asset, _zone(policy, device), settings["exposureSteps"])
    factors.append(exposure_factor)
    if exposure_steps:
        likelihood = min(3, likelihood + exposure_steps)
        reasons.append("Operator qurilmani internetga ochiq deb belgilagan: ehtimol oshirildi.")
    unmitigated = MATRIX[likelihood][impact]
    mitigation_factor, mitigation_steps = _mitigation(record_id, inputs, at, settings["mitigationSteps"])
    factors.append(mitigation_factor)
    if mitigation_steps:
        likelihood = max(0, likelihood - mitigation_steps)
        reasons.append("Tasdiqlangan himoya chorasi amalda: ehtimol kamaytirildi (himoyasiz daraja: " + unmitigated + ").")
    elif mitigation_factor["state"] in {"expired", "revoked", "invalid", "not_started"}:
        reasons.append("Himoya chorasi hisobga olinmadi: " + mitigation_factor["text"])
    level = MATRIX[likelihood][impact]
    days = (policy.get("remediationDays") or {}).get(level) if isinstance(policy.get("remediationDays"), dict) else None
    return {"version": ALGORITHM, "level": level, "impact": impact + 1, "likelihood": likelihood + 1, "provisional": provisional,
            "reasons": reasons, "cvss": subject.get("cvss"), "priority": "P" + str(3 - LEVELS.index(level)),
            "recommendedDays": days if type(days) is int else DEFAULT_REMEDIATION_DAYS[level],
            "unmitigatedLevel": unmitigated, "mitigated": mitigation_steps > 0, "criticality": resolved, "baseLikelihood": base_likelihood + 1,
            "factors": factors}
