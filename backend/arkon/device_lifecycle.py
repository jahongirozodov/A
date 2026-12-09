"""Firmware currency and end-of-support of network devices from signed lifecycle records (NET-02, NET-14).

A lifecycle record is published in a signed knowledge package (data schema 1.4) and names one device model by
its exact SNMP ``sysObjectID``. The audit has no other way to learn a model, so a device whose model is not in
the package is *unknown*, never current and never supported. The firmware version is read from the device's own
``sysDescr`` only after a literal marker the signed record gives (for example ``"Firmware "``) and only when it
is a plain dotted number followed by whitespace, a comma, a semicolon or the end of the text; every other shape,
and a text that names two different versions, leaves the firmware unknown. No lifecycle date is ever computed
or guessed: the dates come from the record.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
import re

from .network import check, evidence, finding
from .network_profiles import model_oid

_VERSION = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,5}")
_MAX_TEXT = 120


def _text(value, field, limit=_MAX_TEXT):
    if not isinstance(value, str) or not 1 <= len(value) <= limit or value != value.strip() or not value.isprintable():
        raise ValueError(f"Hayotiy sikl yozuvidagi {field} maydoni yaroqsiz.")
    return value


def compile_lifecycle(record):
    """Validate one signed record; returns the normalized row the catalogue keeps."""
    allowed = {"kind", "sysObjectId", "vendor", "model", "firmwareMarker", "minimumFirmware", "endOfSupport", "source",
               "onvifManufacturer", "onvifModel"}
    if set(record) - allowed:
        raise ValueError("Hayotiy sikl yozuvida noma’lum maydon bor.")
    # A camera or recorder record names its model by the exact text the device reports in ONVIF GetDeviceInformation
    # (CAM-04, CAM-21) instead of an SNMP sysObjectID; the firmware is then read from the device's own firmware field.
    onvif = "onvifManufacturer" in record or "onvifModel" in record
    row = {"sysObjectId": None if onvif else model_oid(record.get("sysObjectId")), "vendor": _text(record.get("vendor"), "vendor"),
           "model": _text(record.get("model"), "model"), "source": _text(record.get("source"), "source", 256)}
    if onvif:
        if "sysObjectId" in record or "firmwareMarker" in record:
            raise ValueError("ONVIF hayotiy sikl yozuvida sysObjectId va firmwareMarker bo‘lmaydi.")
        row["onvifManufacturer"] = _text(record.get("onvifManufacturer"), "onvifManufacturer")
        row["onvifModel"] = _text(record.get("onvifModel"), "onvifModel")
    elif row["sysObjectId"] is None:
        raise ValueError("Hayotiy sikl yozuvida yaroqli sysObjectId kerak.")
    minimum, marker, end = record.get("minimumFirmware"), record.get("firmwareMarker"), record.get("endOfSupport")
    if minimum is None and end is None:
        raise ValueError("Hayotiy sikl yozuvida minimumFirmware yoki endOfSupport bo‘lishi kerak.")
    if minimum is not None:
        if not isinstance(minimum, str) or not _VERSION.fullmatch(minimum) or (marker is None and not onvif):
            raise ValueError("minimumFirmware raqamli versiya va firmwareMarker bilan birga berilishi kerak.")
        row["minimumFirmware"] = minimum
    if marker is not None:
        # A marker is literal text and may end in a space ("Firmware "); it only has to be printable and not blank.
        if not isinstance(marker, str) or not 1 <= len(marker) <= 40 or not marker.strip() or not marker.isprintable():
            raise ValueError("Hayotiy sikl yozuvidagi firmwareMarker maydoni yaroqsiz.")
        row["firmwareMarker"] = marker
    if end is not None:
        if not isinstance(end, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", end):
            raise ValueError("endOfSupport YYYY-MM-DD sana bo‘lishi kerak.")
        try:
            date.fromisoformat(end)
        except ValueError:
            raise ValueError("endOfSupport haqiqiy sana bo‘lishi kerak.") from None
        row["endOfSupport"] = end
    return row


def onvif_model_key(manufacturer, model):
    """Catalogue key of a camera or recorder model: the exact device-reported text, compared case-insensitively."""
    return ("onvif", " ".join(str(manufacturer).split()).casefold(), " ".join(str(model).split()).casefold())


def _tuple(version):
    return tuple(int(part) for part in version.split("."))


def _order(installed, minimum):
    width = max(len(installed), len(minimum))
    left, right = installed + (0,) * (width - len(installed)), minimum + (0,) * (width - len(minimum))
    return (left > right) - (left < right)


def read_firmware(description, marker):
    """The one dotted version after ``marker`` in ``description``, or None when absent, ambiguous or malformed."""
    if not isinstance(description, str) or not marker or len(description) > 2048:
        return None
    pattern = re.compile(re.escape(marker) + r"[vV]?(" + _VERSION.pattern + r")(?=$|[\s,;])")
    versions = {match.group(1) for match in pattern.finditer(description)}
    return versions.pop() if len(versions) == 1 else None


def _system_values(checks):
    """sysObjectID and sysDescr from exactly one verified SNMP system observation, with its proof."""
    found = [item for item in checks if item.get("id") == "SNMP-SYSTEM"]
    if len(found) != 1 or found[0].get("outcome") != "observed":
        return None
    proof = found[0].get("evidence")
    if not isinstance(proof, dict) or proof.get("method") != "snmpv3_authpriv_get" or not isinstance(proof.get("details"), dict):
        return None
    values = proof["details"].get("values")
    if not isinstance(values, dict):
        return None
    oid = model_oid(values.get("sysObjectID")) if isinstance(values.get("sysObjectID"), str) else None
    description = values.get("sysDescr") if isinstance(values.get("sysDescr"), str) else None
    return (oid, description, proof) if oid else None


def lifecycle_checks(ip, checks, lookup, today=None):
    """NET-02 and NET-14 results for a device whose SNMP system data was read. ([], []) when it was not."""
    system = _system_values(checks)
    if system is None:
        return [], []
    titles = {"NET-02": "Eskirgan firmware", "NET-14": "Qo‘llab-quvvatlash muddati"}
    oid, description, snmp_proof = system

    def unknown(reason):
        return [check(identifier, title, "not_checked", reason=reason) for identifier, title in titles.items()], []

    if lookup is None:
        return unknown("Faol imzolangan oflayn bilim bazasi (1.4 sxema, hayotiy sikl yozuvlari) mavjud emas; model holati baholanmadi.")
    try:
        found = lookup(oid)
    except Exception:
        return [check(identifier, title, "error", reason="Bilim bazasini tekshirishda xato; model holati tasdiqlanmadi.")
                for identifier, title in titles.items()], []
    if not found:
        return unknown("Imzolangan bazada bu qurilma modeli (sysObjectID) uchun hayotiy sikl yozuvi yo‘q; firmware va qo‘llab-quvvatlash holati noma’lum.")
    record = found
    today = today or datetime.now(timezone.utc).date()
    marker, minimum = record.get("firmwareMarker"), record.get("minimumFirmware")
    firmware = read_firmware(description, marker) if marker else None
    details = {"sysObjectId": oid, "vendor": record["vendor"], "model": record["model"], "source": record["source"],
               "snmpEvidenceSha256": snmp_proof.get("sha256"), "knowledgeSequence": record.get("knowledgeSequence"),
               "knowledgeSha256": record.get("knowledgeSha256"), "evaluatedOn": today.isoformat()}
    results, findings = [], []

    # NET-02
    if minimum is None:
        results.append(check("NET-02", titles["NET-02"], "not_checked", reason="Imzolangan yozuvda bu model uchun minimal firmware versiyasi berilmagan."))
    elif firmware is None:
        results.append(check("NET-02", titles["NET-02"], "not_checked",
                             reason="Qurilma firmware versiyasi sysDescr matnidan aniq va yagona qiymat sifatida o‘qilmadi; yangiligi baholanmadi."))
    else:
        proof = evidence("offline_lifecycle_lookup", ip, {**details, "firmwareVersion": firmware, "minimumFirmware": minimum}, source="offline_knowledge")
        if _order(_tuple(firmware), _tuple(minimum)) < 0:
            reason = f"Qurilma firmware versiyasi {firmware}, imzolangan bazadagi minimal tavsiya etilgan versiya {minimum}."
            results.append(check("NET-02", titles["NET-02"], "finding", proof, reason))
            item = finding(ip, 0, "NET-02", "Qurilma firmware versiyasi minimal tavsiya etilganidan eski", "O‘rta", proof,
                           f"Firmware ni ishlab chiqaruvchi ko‘rsatmasi bo‘yicha {minimum} yoki yangisiga yangilashni rejalashtiring; yangilashdan oldin zaxira nusxa oling.")
            findings.append(item)
        else:
            results.append(check("NET-02", titles["NET-02"], "pass", proof,
                                 f"Firmware versiyasi {firmware} imzolangan bazadagi minimal tavsiya etilgan versiya {minimum} dan past emas. Bu zaifliklar yo‘qligini bildirmaydi."))

    # NET-14
    end = record.get("endOfSupport")
    if end is None:
        results.append(check("NET-14", titles["NET-14"], "not_checked", reason="Imzolangan yozuvda bu model uchun qo‘llab-quvvatlash tugash sanasi berilmagan."))
    else:
        proof = evidence("offline_lifecycle_lookup", ip, {**details, "endOfSupport": end}, source="offline_knowledge")
        if today > date.fromisoformat(end):
            results.append(check("NET-14", titles["NET-14"], "finding", proof, f"Ishlab chiqaruvchi qo‘llab-quvvatlashi {end} sanada tugagan (imzolangan baza yozuvi)."))
            findings.append(finding(ip, 0, "NET-14", "Qurilma ishlab chiqaruvchi qo‘llab-quvvatlashidan chiqqan", "Yuqori", proof,
                                    "Qurilmani qo‘llab-quvvatlanadigan modelga almashtirish yoki xavfni qoplovchi chora (ajratish, kuzatuv) rejasini tuzing."))
        else:
            results.append(check("NET-14", titles["NET-14"], "pass", proof, f"Imzolangan bazaga ko‘ra qo‘llab-quvvatlash muddati {end} gacha tugamagan."))
    return results, findings
