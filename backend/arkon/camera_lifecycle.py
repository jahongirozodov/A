"""CAM-04 (firmware version) and CAM-21 (end of support) of a camera or recorder, from signed lifecycle records.

The model is the manufacturer and model text the device reported in ONVIF ``GetDeviceInformation``; a signed
record (data schema 1.4, ``onvifManufacturer`` and ``onvifModel``) matches it exactly, ignoring case and
repeated spaces. The firmware is read from the device's own ``FirmwareVersion`` field and compared only when it is
one plain dotted number. A model without a record, a missing or unparsable version and a missing date stay
unknown: no lifecycle date or "latest version" is ever computed or guessed. The model and firmware are what the
device says about itself: a device that reports the exact model text of a signed record and a high firmware number
is judged on that text, and the result says so (it is not proof of what is installed).
"""
from __future__ import annotations

from datetime import date, datetime, timezone
import re

from .camera_controls import DERIVED_METHOD, read, unavailable
from .device_lifecycle import _order, _tuple, read_firmware
from .network import check, evidence, finding

TITLES = {"CAM-04": "Firmware versiyasi", "CAM-21": "Qo‘llab-quvvatlash muddati"}
_MARKER = "FIRMWARE "


_DOTTED = re.compile(r"(?<![0-9.])[0-9]{1,6}(?:\.[0-9]{1,6}){1,5}(?![0-9.])")


def _firmware(value):
    """The one dotted version a device reported, or None when it is absent, ambiguous or not a plain number.

    The version must open the text (an optional ``v`` first) and be followed by whitespace, a comma, a semicolon or the
    end; a text that contains two different dotted numbers has no single version and stays unknown.
    """
    if not isinstance(value, str) or not value.strip() or len(value) > 128 or len(set(_DOTTED.findall(value))) != 1:
        return None
    return read_firmware(_MARKER + value.strip(), _MARKER)


def camera_lifecycle_checks(ip: str, port: int, checks: list[dict], lookup, today=None) -> tuple[list[dict], list[dict]]:
    """CAM-04 and CAM-21. ([], []) for a device that was not read through ONVIF at all.

    Stored evidence of an unexpected shape (a tampered or damaged snapshot) leaves both controls without a verdict."""
    try:
        return _lifecycle(ip, port, checks, lookup, today)
    except (TypeError, AttributeError, KeyError, ValueError, IndexError, ArithmeticError):
        return ([check(identifier, title, "not_checked", reason="Saqlangan ONVIF dalilining shakli kutilganidan farq qiladi; xulosa chiqarilmadi.")
                 for identifier, title in TITLES.items()], [])


def _lifecycle(ip: str, port: int, checks: list[dict], lookup, today=None) -> tuple[list[dict], list[dict]]:
    if not any(str(item.get("id", "")).startswith("ONVIF-") for item in checks):
        return [], []
    info = read(checks, "ONVIF-DEVICE")
    if info is None:
        outcome, reason = unavailable(checks, "ONVIF-DEVICE", "ONVIF qurilma ma’lumoti")
        return [check(identifier, title, outcome, reason=reason) for identifier, title in TITLES.items()], []
    response, source = info
    vendor, model, version = (response.get(key) or "" for key in ("Manufacturer", "Model", "FirmwareVersion"))
    firmware = _firmware(version)
    digest = source["evidence"]["sha256"]
    base = {"manufacturer": vendor or None, "model": model or None, "reportedFirmware": version[:128] or None,
            "onvifEvidenceSha256": digest, "deviceReported": True}
    port = port if type(port) is int and 1 <= port <= 65535 else 0
    results, findings = [], []

    def derived(identifier, outcome, reason, details):
        proof = evidence(DERIVED_METHOD, f"{ip}:{port}", {"sources": [{"checkId": "ONVIF-DEVICE", "sha256": digest}], **details},
                         source="offline_knowledge" if "knowledgeSha256" in details else "network")
        item = check(identifier, TITLES[identifier], outcome, proof, reason)
        item["port"] = port
        return item

    record, problem, failed = None, None, False
    if not vendor or not model:
        problem = "Qurilma ishlab chiqaruvchi yoki modelini e’lon qilmadi; hayotiy sikl yozuvi qidirilmadi."
    elif lookup is None:
        problem = "Faol imzolangan oflayn bilim bazasi (1.4 sxema, hayotiy sikl yozuvlari) mavjud emas; yangilik va qo‘llab-quvvatlash baholanmadi."
    else:
        try:
            record = lookup(vendor, model)
        except Exception:
            problem, failed = "Bilim bazasini tekshirishda xato; model holati tasdiqlanmadi.", True
        else:
            if record is None:
                problem = ("Imzolangan bazada bu qurilma modeli (ONVIF ishlab chiqaruvchi va model matni) uchun hayotiy sikl yozuvi yo‘q; "
                           "yangilik va qo‘llab-quvvatlash holati noma’lum.")
    announced = version.strip()
    if not announced:
        results.append(check("CAM-04", TITLES["CAM-04"], "not_checked", reason="Qurilma firmware versiyasini e’lon qilmadi."))
    elif record is None:
        results.append(derived("CAM-04", "observed", f"Qurilma o‘zi e’lon qilgan firmware: {announced[:128]}. {problem}", {**base, "firmwareVersion": firmware}))
    if record is None:
        results.append(check("CAM-21", TITLES["CAM-21"], "error" if failed else "not_checked", reason=problem))
        return results, findings

    today = today or datetime.now(timezone.utc).date()
    details = {**base, "source": record["source"], "knowledgeSequence": record.get("knowledgeSequence"),
               "knowledgeSha256": record.get("knowledgeSha256"), "evaluatedOn": today.isoformat(), "recordVendor": record["vendor"], "recordModel": record["model"]}
    minimum, end = record.get("minimumFirmware"), record.get("endOfSupport")
    if announced:
        if minimum is None:
            results.append(derived("CAM-04", "observed", f"Qurilma o‘zi e’lon qilgan firmware: {version.strip()[:128]}. Imzolangan yozuvda minimal versiya berilmagan; yangilik baholanmadi.",
                                   {**details, "firmwareVersion": firmware}))
        elif firmware is None:
            results.append(derived("CAM-04", "observed", f"Qurilma o‘zi e’lon qilgan firmware: {version.strip()[:128]}. U oddiy nuqtali raqam sifatida aniq o‘qilmadi, shuning uchun minimal versiya bilan solishtirilmadi.",
                                   {**details, "firmwareVersion": None, "minimumFirmware": minimum}))
        elif _order(_tuple(firmware), _tuple(minimum)) < 0:
            item = derived("CAM-04", "finding", f"Qurilma e’lon qilgan firmware {firmware}, imzolangan bazadagi minimal tavsiya etilgan versiya {minimum}.",
                           {**details, "firmwareVersion": firmware, "minimumFirmware": minimum})
            results.append(item)
            record_finding = finding(ip, port, "CAM-04", "Kamera/NVR firmware versiyasi minimal tavsiya etilganidan eski", "O‘rta", item["evidence"],
                                     f"Firmware ni ishlab chiqaruvchi ko‘rsatmasi bo‘yicha {minimum} yoki yangisiga yangilashni rejalashtiring; oldin sozlama zaxirasini oling.")
            findings.append(record_finding)
        else:
            results.append(derived("CAM-04", "pass", f"Qurilma e’lon qilgan firmware {firmware} imzolangan bazadagi minimal tavsiya etilgan versiya {minimum} dan past emas. "
                                   "Versiya qurilmaning o‘z ma’lumoti; bu zaifliklar yo‘qligini bildirmaydi.", {**details, "firmwareVersion": firmware, "minimumFirmware": minimum}))
    if end is None:
        results.append(check("CAM-21", TITLES["CAM-21"], "not_checked", reason="Imzolangan yozuvda bu model uchun qo‘llab-quvvatlash tugash sanasi berilmagan."))
    elif today > date.fromisoformat(end):
        item = derived("CAM-21", "finding", f"Ishlab chiqaruvchi qo‘llab-quvvatlashi {end} sanada tugagan (imzolangan baza yozuvi; model qurilmaning o‘z ma’lumoti).", {**details, "endOfSupport": end})
        results.append(item)
        findings.append(finding(ip, port, "CAM-21", "Kamera/NVR ishlab chiqaruvchi qo‘llab-quvvatlashidan chiqqan", "Yuqori", item["evidence"],
                                "Qurilmani qo‘llab-quvvatlanadigan modelga almashtirish yoki xavfni qoplovchi chora (alohida tarmoq, kuzatuv) rejasini tuzing."))
    else:
        results.append(derived("CAM-21", "pass", f"Imzolangan bazaga ko‘ra qo‘llab-quvvatlash muddati {end} gacha tugamagan.", {**details, "endOfSupport": end}))
    return results, findings
