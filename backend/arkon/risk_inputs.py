"""RISK-03, RISK-05, RISK-06: the operator's records that feed the risk formula, and the checks they must pass.

* Device criticality (and a criticality for a whole group of devices, by category): chosen by a person, with a reason; stored in the
  workflow layer next to the finding workflow, never inside an audit snapshot. A device with no record is *belgilanmagan*; nothing is guessed.
  ``suggest_criticality`` only *proposes* a value from what the device announced about itself; it is never applied until a person confirms it.
* Internet-facing flag of a device (true, false or unknown). It is the operator's statement, not evidence, and it can only raise the likelihood.
* Confirmed mitigation (compensating control) of one vulnerability record: description, reference to the evidence, author, date and an
  expiry that is required and bounded. It lowers the likelihood one step only while valid; revoking it or letting it expire ends the effect.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

from .risk_model import CRITICALITY_NAMES, instant

CATEGORIES = ("server", "workstation", "network", "camera", "printer", "other")
CATEGORY_NAMES = {"server": "Serverlar", "workstation": "Ish stansiyalari", "network": "Tarmoq qurilmalari", "camera": "Kameralar va NVR",
                  "printer": "Printerlar va IT IoT", "other": "Boshqa / noma’lum"}
MAX_MITIGATION_DAYS = 366
NOT_SET = {None, "", "belgilanmagan", "unset"}


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _plain_text(value, label, low, high) -> str:
    text = " ".join(value.split()) if isinstance(value, str) else ""
    if not low <= len(text) <= high or not text.isprintable():
        raise ValueError(f"{label} {low}–{high} belgilik oddiy matn bo‘lishi kerak.")
    return text


def criticality_level(value):
    """1..4 from a number or its name; ``None`` for «belgilanmagan»; ValueError for anything else."""
    if isinstance(value, str) and value.strip().casefold() in NOT_SET or value is None:
        return None
    if type(value) is int and value in CRITICALITY_NAMES:
        return value
    if isinstance(value, str):
        for number, name in CRITICALITY_NAMES.items():
            if value.strip().casefold() == name.casefold():
                return number
    raise ValueError("Muhimlik Past, O‘rta, Yuqori, Kritik yoki «belgilanmagan» bo‘lishi kerak.")


def validate_asset_key(kind, key) -> str:
    if kind == "device":
        if not isinstance(key, str) or not 1 <= len(key) <= 80 or not all(char.isalnum() or char in "-_." for char in key):
            raise ValueError("Qurilma identifikatori noto‘g‘ri.")
        return key
    if kind == "group":
        if key not in CATEGORIES:
            raise ValueError("Guruh qurilma turlaridan biri bo‘lishi kerak: " + ", ".join(CATEGORIES) + ".")
        return key
    raise ValueError("Yozuv turi qurilma yoki guruh bo‘lishi kerak.")


def apply_asset_patch(old: dict | None, kind: str, key: str, patch: dict, actor: str, now: str) -> dict:
    """The new stored record of a device or group after a change by ``actor``; ValueError for an invalid change. ``old`` is never modified."""
    if not isinstance(patch, dict) or not patch or set(patch) - {"criticality", "reason", "internetFacing"}:
        raise ValueError("Faqat criticality, reason va internetFacing maydonlari o‘zgaradi.")
    if kind == "group" and "internetFacing" in patch:
        raise ValueError("Internetga ochiqlik belgisi guruhga emas, alohida qurilmaga qo‘yiladi.")
    record = {"kind": kind, "key": key, "criticality": None, "internetFacing": None, "history": [], **(old or {})}
    record["history"] = list(record.get("history") or [])
    changes, used_reason = {}, None
    if "criticality" in patch:
        level = criticality_level(patch["criticality"])
        if level is None:
            record["criticality"] = None
            changes["criticality"] = None
        else:
            reason = used_reason = _plain_text(patch.get("reason"), "Muhimlikni belgilash sababi", 5, 500)
            record["criticality"] = {"level": level, "name": CRITICALITY_NAMES[level], "reason": reason, "by": actor, "at": now}
            changes["criticality"] = level
    elif "reason" in patch and "internetFacing" not in patch:
        raise ValueError("Sabab faqat muhimlikni yoki ochiqlik belgisini o‘zgartirish bilan beriladi.")
    if "internetFacing" in patch:
        value = patch["internetFacing"]
        if value is None:
            record["internetFacing"] = None
            changes["internetFacing"] = None
        elif type(value) is bool:
            reason = used_reason = _plain_text(patch.get("reason"), "Ochiqlik belgisining sababi", 5, 500)
            record["internetFacing"] = {"value": value, "reason": reason, "by": actor, "at": now}
            changes["internetFacing"] = value
        else:
            raise ValueError("internetFacing true, false yoki null bo‘lishi kerak.")
    record["history"].append({"at": now, "by": actor, "changes": changes, **({"reason": used_reason} if used_reason else {})})
    record["history"] = record["history"][-100:]
    record["updatedAt"], record["updatedBy"] = now, actor
    return record


def validate_mitigation(payload, *, known_record, actor: str, now: str) -> dict:
    """A new mitigation record. ``known_record`` is the vulnerability record it is for (its id, asset and issue come from there, never from the caller)."""
    if not isinstance(payload, dict) or set(payload) - {"recordId", "description", "evidenceRef", "expiresAt"}:
        raise ValueError("Himoya chorasi maydonlari: recordId, description, evidenceRef, expiresAt.")
    if known_record is None:
        raise ValueError("Himoya chorasi uchun zaiflik yozuvi topilmadi.")
    description = _plain_text(payload.get("description"), "Himoya chorasi tavsifi", 10, 1000)
    evidence = _plain_text(payload.get("evidenceRef"), "Dalil havolasi", 3, 500)
    ends = instant(payload.get("expiresAt"))
    created = instant(now)
    if ends is None:
        raise ValueError("Amal qilish muddati sana sifatida berilishi kerak.")
    if ends <= created:
        raise ValueError("Amal qilish muddati kelajakda bo‘lishi kerak.")
    if ends > created + timedelta(days=MAX_MITIGATION_DAYS):
        raise ValueError(f"Himoya chorasi muddati {MAX_MITIGATION_DAYS} kundan uzoq bo‘lmasin: muddat tugagach chorani qayta tasdiqlang.")
    return {"recordId": known_record["id"], "assetId": known_record["assetId"], "issueId": str(known_record.get("issueId") or "")[:200],
            "title": str(known_record.get("title") or "")[:300], "description": description, "evidenceRef": evidence,
            "by": str(actor)[:128], "createdAt": now, "expiresAt": ends.isoformat(timespec="seconds").replace("+00:00", "Z"),
            "revokedAt": None, "revokedBy": None, "revokeReason": None}


def revoke_mitigation(record: dict, reason, actor: str, now: str) -> dict:
    if record.get("revokedAt"):
        raise ValueError("Himoya chorasi allaqachon bekor qilingan.")
    return {**record, "revokedAt": now, "revokedBy": str(actor)[:128], "revokeReason": _plain_text(reason, "Bekor qilish sababi", 5, 500)}


def mitigation_state(record: dict, at) -> str:
    """active, expired, revoked, not_started or invalid, judged at ``at`` (the same rule the formula applies).

    ``revokedAt`` is always written from the server clock (``revoke_mitigation``), so it is never in the future of the moment it was written. It can be later
    than ``at`` only when an assessment is judged at an earlier instant: the mitigation was then still in force, and it is reported ``active`` for that instant."""
    moment = instant(at) or datetime.now(timezone.utc)
    started, ends, revoked = instant(record.get("createdAt")), instant(record.get("expiresAt")), instant(record.get("revokedAt"))
    if started is None or ends is None or not all(isinstance(record.get(key), str) and record[key].strip() for key in ("evidenceRef", "by", "description")):
        return "invalid"
    if revoked is not None and revoked <= moment:
        return "revoked"
    if started > moment:
        return "not_started"
    return "expired" if ends <= moment else "active"


def build_inputs(assets: list, mitigations: list) -> dict:
    """The operator inputs of the formula from stored device/group records and mitigation records (no clock: ``at`` is set by the caller)."""
    devices, groups, exposure = {}, {}, {}
    for item in assets:
        if not isinstance(item, dict):
            continue
        criticality, flag = item.get("criticality"), item.get("internetFacing")
        if isinstance(criticality, dict) and type(criticality.get("level")) is int:
            entry = {"level": criticality["level"], "by": criticality.get("by"), "at": criticality.get("at"), "reason": criticality.get("reason")}
            (devices if item.get("kind") == "device" else groups)[item.get("key")] = entry
        if item.get("kind") == "device" and isinstance(flag, dict) and type(flag.get("value")) is bool:
            exposure[item.get("key")] = {"internetFacing": flag["value"], "by": flag.get("by"), "at": flag.get("at"), "reason": flag.get("reason")}
    return {"criticality": {"devices": devices, "groups": groups}, "exposure": exposure,
            "mitigations": sorted((dict(item) for item in mitigations if isinstance(item, dict)), key=lambda item: str(item.get("id")))}


def inputs_digest(inputs: dict) -> str:
    """A hash of the records themselves (not of the moment they are judged at)."""
    return hashlib.sha256(_canonical({key: inputs.get(key) for key in ("criticality", "exposure", "mitigations")})).hexdigest()


def policy_digest(policy) -> str:
    """A hash of the parts of the organisation policy the risk formula reads (so a changed policy is noticed even when its version number was not raised)."""
    policy = policy if isinstance(policy, dict) else {}
    segmentation = policy.get("segmentation") if isinstance(policy.get("segmentation"), dict) else {}
    relevant = {"assetCriticality": policy.get("assetCriticality") or {}, "remediationDays": policy.get("remediationDays") or {}, "zones": segmentation.get("zones") or []}
    from .risk_settings import effective, is_default
    if not is_default(policy):
        # SET-13: the risk engine settings that apply; an absent or all-default object adds nothing, so older digests are unchanged.
        relevant["riskSettings"] = effective(policy)
    return hashlib.sha256(_canonical(relevant)).hexdigest()[:24]


def basis(inputs: dict, *, policy_version, knowledge_sequence=None, policy=None) -> dict:
    """What an assessment stood on. Two assessments with an equal basis cannot differ, so a re-assessment with an unchanged basis is refused."""
    from .risk_model import ALGORITHM, fingerprint
    inputs = inputs if isinstance(inputs, dict) else {}
    at = inputs.get("at")
    active = sorted(str(item.get("id")) for item in inputs.get("mitigations") or [] if mitigation_state(item, at) == "active")
    return {"algorithm": ALGORITHM, "fingerprint": fingerprint(), "policyVersion": policy_version, "policy": policy_digest(policy), "knowledgeSequence": knowledge_sequence,
            "criticality": hashlib.sha256(_canonical(inputs.get("criticality") or {})).hexdigest()[:24],
            "exposure": hashlib.sha256(_canonical(inputs.get("exposure") or {})).hexdigest()[:24],
            "mitigations": hashlib.sha256(_canonical(active)).hexdigest()[:24], "activeMitigations": active}


# Only what the device announced about itself (a DC role read through CIM, the printer or camera it declared itself to be); never a guess from ports or names.
SUGGESTIONS = {
    "domain_controller": (4, "Qurilma domen kontrolleri ekani Windows CIM ma’lumotidan o‘qilgan (DomainRole 4 yoki 5)."),
    "printer": (1, "Qurilma o‘zini printer deb e’lon qilgan (SNMP)."),
    "camera": (2, "Qurilma o‘zini kamera deb e’lon qilgan (ONVIF)."),
    "recorder": (3, "Qurilma o‘zini NVR/DVR deb e’lon qilgan (ONVIF)."),
    "workstation": (2, "Qurilma ish stansiyasi ekani Windows CIM ma’lumotidan o‘qilgan."),
}


def suggest_criticality(device) -> dict | None:
    """A proposed criticality from the device's own declaration, following the TZ's initial table, or None. Never applied automatically."""
    if not isinstance(device, dict):
        return None
    from .windows_dc_read import domain_role
    role = domain_role(device.get("inventory"))
    if role in (4, 5):
        basis_key = "domain_controller"
    elif role in (0, 1):
        basis_key = "workstation"
    elif device.get("type") == "NVR / DVR":
        basis_key = "recorder"
    elif device.get("type") == "Kamera" and device.get("category") == "camera":
        basis_key = "camera"
    elif device.get("type") == "Printer" and device.get("category") == "printer":
        basis_key = "printer"
    else:
        return None
    level, text = SUGGESTIONS[basis_key]
    return {"level": level, "name": CRITICALITY_NAMES[level], "basis": basis_key, "text": text + " Bu faqat taklif: muhimlikni mas’ul shaxs tasdiqlaguncha hisobga olinmaydi."}
