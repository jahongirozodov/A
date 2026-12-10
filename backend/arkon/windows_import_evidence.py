"""Offline Windows evidence for WIN-20, WIN-21, WIN-29 and WIN-30 (``windows.gpresultXml``, ``windows.auditPolicyCsv``, ``windows.laps``, ``windows.backup``).

The operator exports these on the machine with the Windows tools and the audit only reads the files; it never runs a tool and never contacts
the machine:

* ``gpresultXml``     the text of ``gpresult /x`` (XML). Only the names, identifiers and applied/denied flags of the GPOs are kept.
* ``auditPolicyCsv``  the text of ``auditpol /backup /file:...`` (CSV). Only the subcategory name, its GUID and the setting value are kept.
* ``laps``            ``{"passwordExpirationTimePresent": true|false, "expiresUtc": ..., "collectedAtUtc": ...}``: whether the computer object has the
                      ``msLAPS-PasswordExpirationTime`` attribute. A file that carries a password field is refused and nothing of it is kept.
* ``backup``          ``{"tool": ..., "lastSuccessfulBackupUtc": ..., "collectedAtUtc": ...}``: the last successful backup the operator saw.

XML is parsed only after a document type declaration or entity is refused (a billion-laughs or external-entity document is never given to the
parser), and every text field is length-limited. Nothing here is a verdict about the organisation: the evaluators return ``observed`` (or
``pass``/``finding`` where the file itself decides, as for LAPS) and ``windows_policy`` applies the organisation criteria afterwards.
"""
from __future__ import annotations

import csv
import io
import re
from xml.etree import ElementTree

from .windows_time import TICKS_PER_SECOND, timestamp_ticks

MAX_XML_CHARS = 2_000_000
MAX_CSV_CHARS = 262_144
MAX_GPOS = 500
MAX_AUDIT_ROWS = 300
_DECLARATION = re.compile(r"^\s*<\?xml\s[^>]*\?>")
_FORBIDDEN_XML = re.compile(r"<!\s*(?:doctype|entity|element|attlist)|<\?xml-stylesheet", re.IGNORECASE)
_GUID = re.compile(r"\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?")
AUDIT_SETTINGS = {0: "No Auditing", 1: "Success", 2: "Failure", 3: "Success and Failure"}
_SETTING_VALUES = {text.casefold(): value for value, text in AUDIT_SETTINGS.items()}
Assessment = tuple[str, str, str, dict, str]


def _local(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _child_text(element, name):
    for child in element:
        if _local(child.tag) == name:
            return (child.text or "").strip()
    return None


def _flag(text):
    return True if text == "true" else False if text == "false" else None


def _name(text, limit=256):
    return text if isinstance(text, str) and 0 < len(text) <= limit and text.isprintable() and "�" not in text else None


def parse_gpresult(text):
    """({scope: {applied, notApplied, count}} , truncated) of a ``gpresult /x`` document; None when it is not a usable document."""
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_XML_CHARS:
        return None
    body = _DECLARATION.sub("", text, count=1)
    if _FORBIDDEN_XML.search(body):
        return None
    try:
        root = ElementTree.fromstring(body)
    except (ElementTree.ParseError, ValueError, RecursionError):
        return None
    if _local(root.tag).casefold() != "rsop":
        return None
    scopes, truncated = {}, False
    for section in root:
        scope = {"computerresults": "computer", "userresults": "user"}.get(_local(section.tag).casefold())
        if scope is None:
            continue
        applied, other = [], []
        for gpo in section:
            if _local(gpo.tag) != "GPO":
                continue
            if len(applied) + len(other) >= MAX_GPOS:
                truncated = True
                break
            name = _name(_child_text(gpo, "Name"))
            enabled, denied, allowed = (_flag(_child_text(gpo, field)) for field in ("Enabled", "AccessDenied", "FilterAllowed"))
            valid = _flag(_child_text(gpo, "IsValid"))
            if name is None:
                continue
            guid = None
            for part in gpo:
                if _local(part.tag) == "Path":
                    found = _child_text(part, "Identifier")
                    guid = found if found and _GUID.fullmatch(found) else None
            row = {"name": name, "guid": guid}
            if enabled is True and denied is False and allowed is True and valid is not False:
                applied.append(row)
            else:
                row["reason"] = ("filtr" if allowed is False else "ruxsat rad etilgan" if denied is True else "o‘chirilgan" if enabled is False else "yaroqsiz" if valid is False else "noma’lum")
                other.append(row)
        scopes[scope] = {"applied": applied, "notApplied": other}
    return scopes, truncated


def evaluate_gpresult(value) -> Assessment:
    title = "Amalda qo‘llanilgan guruh siyosatlari (GPO)"
    parsed = parse_gpresult(value)
    if parsed is None or "computer" not in parsed[0] or not (parsed[0]["computer"]["applied"] or parsed[0]["computer"]["notApplied"]):
        return ("WIN-20", title, "not_checked", {}, "gpresult XML fayli o‘qilmadi: XML emas, DOCTYPE bor, juda katta yoki ComputerResults bo‘limida GPO topilmadi.")
    scopes, truncated = parsed
    computer, user = scopes["computer"], scopes.get("user", {"applied": [], "notApplied": []})
    details = {"origin": "gpresult", "applied": [row["name"] for row in computer["applied"]], "appliedCount": len(computer["applied"]),
               "notApplied": [{"name": row["name"], "reason": row["reason"]} for row in computer["notApplied"]],
               "userApplied": [row["name"] for row in user["applied"]], "listComplete": not truncated}
    return ("WIN-20", title, "observed", details,
            f"gpresult dalilida kompyuter uchun {len(computer['applied'])} ta GPO qo‘llangan, {len(computer['notApplied'])} tasi qo‘llanmagan"
            + (" (ro‘yxat chegara sababli kesilgan)" if truncated else "") + ". Tashkilot talab qilgan GPO ro‘yxati (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.")


def parse_audit_policy(text):
    """[{subcategory, guid, value}] of an ``auditpol /backup`` CSV; None when the text is not that file or a row is damaged."""
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_CSV_CHARS:
        return None
    try:
        reader = csv.DictReader(io.StringIO(text.lstrip("﻿")))
        names = {name.strip().casefold(): name for name in (reader.fieldnames or [])}
        needed = ("subcategory", "subcategory guid", "setting value")
        if any(name not in names for name in needed):
            return None
        rows, seen = [], set()
        for line in reader:
            if len(rows) >= MAX_AUDIT_ROWS:
                return None
            target = (line.get(names.get("policy target", "")) or "System").strip()
            if target.casefold() != "system":
                continue
            subcategory, guid = _name((line.get(names["subcategory"]) or "").strip(), 128), (line.get(names["subcategory guid"]) or "").strip()
            number = (line.get(names["setting value"]) or "").strip()
            if subcategory is None or not _GUID.fullmatch(guid) or number not in ("0", "1", "2", "3"):
                return None
            key = guid.strip("{}").casefold()
            if key in seen:
                return None
            seen.add(key)
            rows.append({"subcategory": subcategory, "guid": "{" + guid.strip("{}").lower() + "}", "value": int(number)})
        return rows
    except (csv.Error, ValueError):
        return None


def evaluate_audit_policy(value) -> Assessment:
    title = "Xavfsizlik hodisalari jurnali va audit siyosati"
    rows = parse_audit_policy(value)
    if not rows:
        return ("WIN-21", title, "not_checked", {}, "auditpol CSV fayli o‘qilmadi: shakl noto‘g‘ri, qator yaroqsiz yoki takrorlangan, yoki tizim siyosati qatorlari yo‘q.")
    settings = [{"subcategory": row["subcategory"], "guid": row["guid"], "setting": AUDIT_SETTINGS[row["value"]], "value": row["value"]} for row in rows]
    auditing = sum(1 for row in rows if row["value"])
    return ("WIN-21", title, "observed", {"origin": "auditpol", "auditPolicy": settings, "subcategoryCount": len(rows), "auditedCount": auditing},
            f"auditpol dalilida {len(rows)} ta kichik toifadan {auditing} tasida audit yoqilgan. Hodisalar mazmuni o‘qilmaydi. Tashkilot talab qilgan audit sozlamalari (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.")


def _moment(value):
    return timestamp_ticks(value) if isinstance(value, str) else None


def evaluate_laps(value) -> Assessment:
    title = "Windows LAPS holati"
    if not isinstance(value, dict):
        return ("WIN-29", title, "not_checked", {}, "LAPS bo‘limi obyekt emas.")
    if any("password" in str(key).casefold() and key != "passwordExpirationTimePresent" for key in value):
        return ("WIN-29", title, "not_checked", {}, "LAPS faylida parol maydoni bor; fayl o‘qilmadi va undan hech narsa saqlanmadi. Faqat msLAPS-PasswordExpirationTime atributining mavjudligi kerak.")
    present = value.get("passwordExpirationTimePresent")
    if type(present) is not bool:
        return ("WIN-29", title, "not_checked", {}, "passwordExpirationTimePresent belgisi (true yoki false) yo‘q yoki yaroqsiz.")
    # A time field that is given must be a real moment (ISO 8601 with Z or an offset): a damaged date makes the whole section unusable, it is never skipped.
    given = {name: value.get(name) for name in ("expiresUtc", "collectedAtUtc") if value.get(name) is not None}
    moments = {name: _moment(text) for name, text in given.items()}
    bad = [name for name, ticks in moments.items() if ticks is None]
    if bad:
        return ("WIN-29", title, "not_checked", {}, f"LAPS faylidagi vaqt maydoni yaroqsiz: {', '.join(bad)} (Z yoki siljish bilan ISO 8601 sana kerak). Fayl o‘qilmadi va undan hech narsa saqlanmadi.")
    expires, collected = moments.get("expiresUtc"), moments.get("collectedAtUtc")
    details = {"origin": "attribute", "attributeChecked": True, "passwordExpirationTimePresent": present, "passwordRead": False,
               "expiresUtc": given.get("expiresUtc"), "collectedAtUtc": given.get("collectedAtUtc"), "expiryCompared": False}
    if not present:
        return ("WIN-29", title, "finding", details, "Kompyuter obyektida msLAPS-PasswordExpirationTime atributi yo‘q: Windows LAPS parolni saqlamagan.")
    if expires is None or collected is None:
        # The attribute exists, but without both moments it is not known whether the stored password is still within its expiry: that is not a pass.
        return ("WIN-29", title, "observed", details, "Kompyuter obyektida msLAPS-PasswordExpirationTime atributi bor, lekin muddat (expiresUtc) yoki dalil olingan vaqt (collectedAtUtc) ko‘rsatilmagan: "
                "parol muddati o‘tmaganligi tasdiqlanmadi. O‘tdi deb belgilanmadi.")
    details["expiryCompared"] = True
    if expires < collected:
        details["overdueDays"] = (collected - expires) // (86400 * TICKS_PER_SECOND)
        return ("WIN-29", title, "finding", details, "msLAPS-PasswordExpirationTime atributi bor, lekin parol muddati dalil olingan paytdan oldin tugagan: parol almashtirilmagan.")
    return ("WIN-29", title, "pass", details, "Kompyuter obyektida msLAPS-PasswordExpirationTime atributi bor va parol muddati dalil olingan paytdan (collectedAtUtc) keyin tugaydi: Windows LAPS parol saqlagan. "
            "Parolning o‘zi o‘qilmadi.")


def evaluate_backup(value) -> Assessment:
    title = "Zaxira nusxalash holati"
    if not isinstance(value, dict):
        return ("WIN-30", title, "not_checked", {}, "Zaxira bo‘limi obyekt emas.")
    tool = value.get("tool")
    last, collected = _moment(value.get("lastSuccessfulBackupUtc")), _moment(value.get("collectedAtUtc"))
    if not isinstance(tool, str) or not 0 < len(tool) <= 64 or not tool.isprintable() or last is None or collected is None or last > collected or last <= 0:
        return ("WIN-30", title, "not_checked", {}, "Zaxira dalili yaroqsiz: tool, lastSuccessfulBackupUtc va collectedAtUtc (Z yoki siljish bilan) kerak va oxirgi zaxira dalil olinishidan keyin bo‘lmasligi kerak.")
    age = (collected - last) // (86400 * TICKS_PER_SECOND)
    return ("WIN-30", title, "observed", {"origin": "operator", "tool": tool, "lastSuccessfulBackupUtc": value["lastSuccessfulBackupUtc"], "collectedAtUtc": value["collectedAtUtc"], "ageDays": age},
            f"Operator dalilida ({tool}) oxirgi muvaffaqiyatli zaxira {age} kun oldin. Zaxirani tiklash sinovi tekshirilmagan. Tashkilot mezoni (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.")
