"""Review priority of CVE candidates from CVSS, KEV, EPSS and asset criticality, each factor explained (RISK-04, VUL-04..06).

A candidate is a version match that nobody has confirmed. KEV and EPSS only change how soon it deserves a look:
they raise the likelihood in the same matrix that findings use, and they never turn a candidate into a finding,
never set ``confirmed`` and never touch the finding counts. Every factor is reported with its state, value,
source and date; a dataset the package does not carry is *unknown*, an EPSS value older than 30 days is shown but
not used, and a CVE a loaded dataset does not list adds nothing. The scores themselves are the ones pinned into
the candidate when the audit started, so the result is the same whenever the snapshot is read.
"""
from __future__ import annotations

import math

from .cvss import RATING_LABELS, rating

NOTE = ("Bu CVE nomzodi: versiya mosligi ishlab chiqaruvchi va patch dalili bilan tasdiqlanmagan. KEV va EPSS faqat ko‘rib chiqish "
        "tartibini belgilaydi; ular nomzodni tasdiqlangan topilmaga aylantirmaydi.")
_LEVEL_OF_RATING = {"critical": "Kritik", "high": "Yuqori", "medium": "O‘rta", "low": "Past", "none": "Past"}


def _number(value, high) -> bool:
    """A real, finite number in 0..high (a bool, string, NaN or out-of-range value from a stored snapshot is not a score)."""
    return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= high


def _dated(row: dict) -> str:
    date = row.get("date") or row.get("modelDate")
    return f"{row.get('source', 'manba')}, {str(date)[:10]}" if date else str(row.get("source", "manba"))


def _cvss(scores):
    block = scores.get("cvss") if scores else None
    if not isinstance(block, dict) or block.get("state") not in {"scored", "absent"}:
        return {"id": "cvss", "label": "CVSS", "state": "unknown", "text": "Paketda CVSS ma’lumoti yo‘q; ball hisoblanmadi."}, None
    if block["state"] == "absent":
        return {"id": "cvss", "label": "CVSS", "state": "absent", "source": block.get("source"), "date": block.get("date"),
                "text": "CVSS yozuvi bu CVE uchun bazada yo‘q; ball noma’lum."}, None
    values = []
    parts = []
    invalid = False
    for key, name in (("v31", "CVSS 3.1"), ("v40", "CVSS 4.0")):
        item = block.get(key)
        if isinstance(item, dict) and "baseScore" in item:
            if _number(item["baseScore"], 10):
                values.append(item["baseScore"])
                parts.append(f"{name}: {item['baseScore']} ({RATING_LABELS[rating(item['baseScore'])]})")
            else:
                invalid = True
    if not values and invalid:
        return {"id": "cvss", "label": "CVSS", "state": "unknown", "source": block.get("source"), "date": block.get("date"),
                "text": "CVSS bali yaroqsiz (0–10 oralig‘ida emas); hisobga olinmadi."}, None
    if not values:
        return {"id": "cvss", "label": "CVSS", "state": "absent", "source": block.get("source"), "date": block.get("date"),
                "text": "CVSS 3.1 yoki 4.0 bali yo‘q."}, None
    top = max(values)
    stale = " Ma’lumot eskirgan." if block.get("stale") else ""
    return {"id": "cvss", "label": "CVSS", "state": "used", "value": top, "source": block.get("source"), "date": block.get("date"),
            "stale": bool(block.get("stale")), "text": "Texnik jiddiylik: " + "; ".join(parts) + f" [{_dated(block)}]." + stale}, rating(top)


def _kev(scores):
    block = scores.get("kev") if scores else None
    state = block.get("state") if isinstance(block, dict) else None
    if state == "listed":
        ransom = " Ransomware kampaniyalarida ishlatilgani ma’lum." if block.get("knownRansomwareCampaignUse") == "Known" else ""
        return {"id": "kev", "label": "CISA KEV", "state": "listed", "source": block.get("source"), "date": block.get("date"),
                "dateAdded": block.get("dateAdded"), "dueDate": block.get("dueDate"),
                "knownRansomwareCampaignUse": block.get("knownRansomwareCampaignUse"), "stale": bool(block.get("stale")),
                "text": f"KEV ro‘yxatida ({block.get('dateAdded')} da qo‘shilgan, muddat {block.get('dueDate')}).{ransom} [{_dated(block)}]"}, True
    if state == "not_listed":
        return {"id": "kev", "label": "CISA KEV", "state": "not_listed", "source": block.get("source"), "date": block.get("date"),
                "stale": bool(block.get("stale")),
                "text": f"KEV ro‘yxatida yo‘q [{_dated(block)}]. Bu ekspluatatsiya yo‘qligini bildirmaydi."}, False
    return {"id": "kev", "label": "CISA KEV", "state": "unknown", "text": "Paketda KEV ma’lumoti yo‘q."}, False


def _epss(scores, stale_days=30):
    """The explained EPSS factor. A value is stale when the package marked it so or when its model is older than ``stale_days`` (SET-13: the organisation's limit, 30 by default)."""
    block = scores.get("epss") if scores else None
    if isinstance(block, dict) and type(block.get("ageDays")) is int and stale_days != 30:
        block = {**block, "stale": block["ageDays"] > stale_days}
    state = block.get("state") if isinstance(block, dict) else None
    if state == "scored" and not (_number(block.get("score"), 1) and (block.get("percentile") is None or _number(block.get("percentile"), 1))):
        return {"id": "epss", "label": "EPSS", "state": "unknown", "source": block.get("source"), "date": block.get("modelDate"),
                "text": "EPSS qiymati yaroqsiz (0–1 oralig‘ida emas); hisobga olinmadi."}, None
    if state == "scored":
        base = {"id": "epss", "label": "EPSS", "score": block["score"], "percentile": block.get("percentile"), "source": block.get("source"),
                "date": block.get("modelDate"), "modelVersion": block.get("modelVersion"), "stale": bool(block.get("stale"))}
        shown = f"EPSS {block['score']} (foiz tartibi {block.get('percentile')}) [{block.get('source')}, {str(block.get('modelDate'))[:10]}]"
        if block.get("stale"):
            return {**base, "state": "stale", "text": shown + f". Model {block.get('ageDays')} kun oldingi; {stale_days} kundan eski bo‘lgani uchun hisobga olinmadi."}, None
        return {**base, "state": "used", "text": shown + "."}, block["score"]
    if state == "not_scored":
        return {"id": "epss", "label": "EPSS", "state": "not_scored", "source": block.get("source"), "date": block.get("modelDate"),
                "text": "Bu CVE uchun EPSS bahosi bazada yo‘q."}, None
    return {"id": "epss", "label": "EPSS", "state": "unknown", "text": "Paketda EPSS ma’lumoti yo‘q."}, None


explain_kev, explain_epss = _kev, _epss  # the explained KEV and EPSS factors of a pinned score block, shared with the finding risk (risk_model)


def technical_severity(candidate):
    """The technical severity name (Kritik..Past) of a candidate from its pinned CVSS score, or None when the base carries none (the label is never invented)."""
    scores = candidate.get("scores") if isinstance(candidate.get("scores"), dict) else None
    rated = _cvss(scores)[1]
    return _LEVEL_OF_RATING[rated] if rated else None


def candidate_risk(candidate, device, policy, risk_for, inputs=None, record_id=None):
    """The explained review priority of one candidate; ``risk_for`` is the matrix function findings use.

    ``inputs`` are the operator's records (device criticality, internet-facing flag, confirmed mitigations) and ``record_id`` the
    vulnerability record the candidate belongs to (a mitigation is recorded against a record); without them the result is exactly
    what the policy alone gives.
    """
    scores = candidate.get("scores") if isinstance(candidate.get("scores"), dict) else None
    cvss_factor, rated = _cvss(scores)
    kev_factor, kev = _kev(scores)
    from .risk_settings import effective as risk_settings_of
    epss_factor, epss = _epss(scores, risk_settings_of(policy)["epssStaleAfterDays"])
    severity = _LEVEL_OF_RATING[rated] if rated else None
    if severity is None and isinstance(candidate.get("severity"), str):
        severity = candidate["severity"]
        label = severity.strip().lower()
        if label == "info":
            severity = "Past"  # an informational template match (a version page, a technology marker) is not a technical severity
            cvss_factor["text"] += " Yozuvdagi jiddiylik ‘info’ (axborot): texnik jiddiylik Past deb olindi; u CVSS emas."
        elif label in {"critical", "high", "medium", "low", "kritik", "yuqori", "o‘rta", "past"}:
            cvss_factor["text"] += f" Paket yozuvidagi jiddiylik ({candidate['severity']}) ishlatildi; u CVSS emas."
        else:
            severity = None
            cvss_factor["text"] += " Yozuvdagi jiddiylik noma’lum; texnik jiddiylik dastlab O‘rta deb olindi."
    extra = {} if inputs is None and record_id is None else {"inputs": inputs, "record_id": record_id}
    risk = risk_for({"severity": severity or "O‘rta", "kev": kev, "epss": epss}, device, policy, **extra)
    resolved = risk.get("criticality") if isinstance(risk.get("criticality"), dict) else {}
    source = resolved.get("source")
    if source in {"device", "group"}:
        asset = next((item for item in risk["factors"] if item["id"] == "criticality"), None)
        asset = {key: asset[key] for key in ("id", "label", "state", "value", "source", "text")}
    else:
        asset = {"id": "criticality", "label": "Aktiv muhimligi", "state": "used" if source == "policy" else "unknown",
                 "text": "Aktivning tasdiqlangan biznes muhimligi hisobga olindi." if source == "policy"
                 else "Aktiv muhimligi: belgilanmagan. Ta’sir texnik jiddiylikdan olindi; muhimlik taxmin qilinmadi."}
        if source == "policy":
            asset["value"] = resolved["level"]
    factors = [cvss_factor, kev_factor, epss_factor, asset]
    # Exposure and mitigation appear only when the operator recorded something: a candidate without such a record keeps the four factors.
    for item in risk.get("factors") or []:
        if item["id"] == "exposure" and item["state"] in {"internet", "internal_declared"}:
            factors.append({key: item[key] for key in ("id", "label", "state", "weight", "source", "text")})
        elif item["id"] == "mitigation" and item["state"] != "none":
            factors.append({key: item[key] for key in ("id", "label", "state", "weight", "text") if key in item})
    reasons = list(risk["reasons"])
    ambiguity = candidate.get("ambiguity")
    if isinstance(ambiguity, dict) and isinstance(ambiguity.get("text"), str):
        # The priority is computed as for any candidate; the factor says out loud that the version match itself is unsettled.
        factors.append({"id": "match", "label": "Versiya mosligi", "state": "ambiguous", "reason": ambiguity.get("reason"),
                        "text": ambiguity["text"] + " Ustuvorlik moslik tasdiqlangan deb hisoblanmagan holda emas, faqat ko‘rib chiqish tartibi sifatida berildi."})
        reasons.append("Versiya mosligi noaniq: " + ambiguity["text"])
    return {"version": risk["version"], "kind": "candidate", "candidateOnly": True, "confirmed": False,
            "level": risk["level"], "priority": risk["priority"], "impact": risk["impact"], "likelihood": risk["likelihood"],
            "provisional": risk["provisional"], "unmitigatedLevel": risk.get("unmitigatedLevel", risk["level"]), "mitigated": bool(risk.get("mitigated")),
            "factors": factors,
            "reasons": reasons, "note": NOTE}


def summarize(candidates) -> dict:
    """Counts of candidate priorities, separate from the finding counts; each candidate is counted once."""
    counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    kev = epss_used = epss_stale = without_scores = undecided = 0
    total = 0
    for item in candidates:
        priority = item.get("candidateRisk") if isinstance(item, dict) else None
        if not isinstance(priority, dict):
            continue
        total += 1
        counts[priority["priority"]] += 1
        by_id = {factor["id"]: factor for factor in priority["factors"]}
        kev += by_id["kev"]["state"] == "listed"
        epss_used += by_id["epss"]["state"] == "used"
        epss_stale += by_id["epss"]["state"] == "stale"
        without_scores += by_id["cvss"]["state"] == "unknown" and by_id["kev"]["state"] == "unknown" and by_id["epss"]["state"] == "unknown"
        undecided += "match" in by_id
    return {"total": total, "byPriority": counts, "kevListed": kev, "epssUsed": epss_used, "epssStale": epss_stale,
            "withoutScoreData": without_scores, "versionUndecided": undecided, "confirmed": 0,
            "note": "CVE nomzodlari tasdiqlangan topilma emas; ular topilmalar hisobiga qo‘shilmaydi."}
