"""Signed Windows records of knowledge data schema 1.5: operating-system lifecycle, security updates, security products and risky services.

Every record is published by the issuer in a signed package; the audit never computes a date, a revision or a product
name itself. A device that has no matching record is *unknown*, never supported, never up to date and never protected.

``windows-lifecycle``  one Windows build line (``windowsBuild``, the three-part ``Win32_OperatingSystem.Version``) with the
                       date support ends. ``captionContains`` (optional) separates editions of one build whose dates
                       differ (for example Home/Pro and Enterprise); it is compared with the OS caption, ignoring case.
``windows-updates``    the security updates the issuer lists for one build line as of ``catalogueDate``. An update names its
                       KB and may name ``minimumRevision``: the lowest servicing revision (``UBR``) that contains it, which
                       is how a cumulative update that replaced an older one is recognised.
``security-product``   an antivirus or EDR product by the exact Windows service names and the exact Windows Security Center
                       names it announces.
``windows-service``    one unnecessary or dangerous Windows service by its exact service name, with the issuer's severity and a one-sentence
                       reason (WIN-23). A service the package does not name is never judged by the audit itself.
"""
from __future__ import annotations

from datetime import date
import re

_BUILD = re.compile(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}")
_KB = re.compile(r"KB[0-9]{6,8}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_ROLES = ("antivirus", "edr")
_CLASSES = ("dangerous", "unnecessary")
_SEVERITIES = ("Yuqori", "O‘rta", "Past")
MAX_UPDATES = 200


def _text(value, field, limit=120):
    if not isinstance(value, str) or not 1 <= len(value) <= limit or value != value.strip() or not value.isprintable():
        raise ValueError(f"Windows yozuvidagi {field} maydoni yaroqsiz.")
    return value


def _day(value, field):
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        raise ValueError(f"{field} YYYY-MM-DD sana bo‘lishi kerak.")
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ValueError(f"{field} haqiqiy sana bo‘lishi kerak.") from None


def _build(value):
    if not isinstance(value, str) or not _BUILD.fullmatch(value):
        raise ValueError("windowsBuild x.y.z shaklidagi aniq Windows versiyasi bo‘lishi kerak.")
    return value


def _allowed(record, fields):
    if set(record) - fields:
        raise ValueError("Windows yozuvida noma’lum maydon bor.")


def compile_windows_lifecycle(record):
    _allowed(record, {"kind", "windowsBuild", "captionContains", "product", "endOfSupport", "source"})
    row = {"windowsBuild": _build(record.get("windowsBuild")), "product": _text(record.get("product"), "product"),
           "endOfSupport": record.get("endOfSupport"), "source": _text(record.get("source"), "source", 256),
           "captionContains": None}
    _day(row["endOfSupport"], "endOfSupport")
    if record.get("captionContains") is not None:
        text = _text(record["captionContains"], "captionContains", 80)
        row["captionContains"] = " ".join(text.split()).casefold()
    return row


def compile_windows_updates(record):
    _allowed(record, {"kind", "windowsBuild", "catalogueDate", "source", "updates"})
    catalogue = _day(record.get("catalogueDate"), "catalogueDate")
    updates = record.get("updates")
    if not isinstance(updates, list) or not 1 <= len(updates) <= MAX_UPDATES:
        raise ValueError(f"Yangilanishlar ro‘yxati 1–{MAX_UPDATES} ta bo‘lishi kerak.")
    rows, seen = [], set()
    for update in updates:
        if not isinstance(update, dict) or set(update) - {"kb", "releasedOn", "minimumRevision"}:
            raise ValueError("Yangilanish yozuvida noma’lum maydon bor.")
        kb = update.get("kb")
        if not isinstance(kb, str) or not _KB.fullmatch(kb) or kb in seen:
            raise ValueError("Yangilanish KB raqami yaroqsiz yoki takrorlangan.")
        seen.add(kb)
        released = _day(update.get("releasedOn"), "releasedOn")
        if released > catalogue:
            raise ValueError("Yangilanish chiqarilgan sana katalog sanasidan keyin bo‘lishi mumkin emas.")
        revision = update.get("minimumRevision")
        if revision is not None and (type(revision) is not int or not 0 <= revision <= 999_999):
            raise ValueError("minimumRevision 0–999999 oralig‘idagi butun son bo‘lishi kerak.")
        rows.append({"kb": kb, "releasedOn": update["releasedOn"], "minimumRevision": revision})
    return {"windowsBuild": _build(record.get("windowsBuild")), "catalogueDate": record["catalogueDate"],
            "source": _text(record.get("source"), "source", 256), "updates": rows}


def compile_security_product(record):
    _allowed(record, {"kind", "role", "product", "vendor", "serviceNames", "securityCenterNames", "source"})
    if record.get("role") not in _ROLES:
        raise ValueError("role antivirus yoki edr bo‘lishi kerak.")
    names = {}
    for field in ("serviceNames", "securityCenterNames"):
        values = record.get(field, [])
        if not isinstance(values, list) or len(values) > 20:
            raise ValueError(f"{field} ko‘pi bilan 20 ta aniq nom ro‘yxati bo‘lishi kerak.")
        folded = [" ".join(_text(value, field, 128).split()).casefold() for value in values]
        if len(set(folded)) != len(folded):
            raise ValueError(f"{field} maydonida nom takrorlangan.")
        names[field] = tuple(folded)
    if not names["serviceNames"] and not names["securityCenterNames"]:
        raise ValueError("Mahsulot yozuvida kamida bitta xizmat nomi yoki Security Center nomi bo‘lishi kerak.")
    return {"role": record["role"], "product": _text(record.get("product"), "product"),
            "vendor": _text(record.get("vendor"), "vendor"), "source": _text(record.get("source"), "source", 256), **names}


def compile_windows_service(record):
    _allowed(record, {"kind", "serviceName", "classification", "severity", "rationale", "source"})
    if record.get("classification") not in _CLASSES:
        raise ValueError("classification dangerous yoki unnecessary bo‘lishi kerak.")
    if record.get("severity") not in _SEVERITIES:
        raise ValueError("severity Yuqori, O‘rta yoki Past bo‘lishi kerak.")
    name = " ".join(_text(record.get("serviceName"), "serviceName", 128).split()).casefold()
    return {"serviceName": name, "classification": record["classification"], "severity": record["severity"],
            "rationale": _text(record.get("rationale"), "rationale", 240), "source": _text(record.get("source"), "source", 256)}


class WindowsRecords:
    """The Windows records of one verified package, with the lookups the audit uses."""

    def __init__(self):
        self.lifecycle: dict[str, list[dict]] = {}
        self.updates: dict[str, dict] = {}
        self.products: list[dict] = []
        self.service_rules: dict[str, dict] = {}
        self._services: dict[str, int] = {}
        self._center: dict[str, int] = {}

    def __bool__(self):
        return bool(self.lifecycle or self.updates or self.products or self.service_rules)

    def add(self, record):
        kind = record.get("kind")
        if kind == "windows-lifecycle":
            row = compile_windows_lifecycle(record)
            rows = self.lifecycle.setdefault(row["windowsBuild"], [])
            if any(item["captionContains"] == row["captionContains"] for item in rows):
                raise ValueError("Windows hayotiy sikl yozuvi takrorlangan.")
            rows.append(row)
        elif kind == "windows-updates":
            row = compile_windows_updates(record)
            if row["windowsBuild"] in self.updates:
                raise ValueError("Windows yangilanishlar katalogi bu build uchun takrorlangan.")
            self.updates[row["windowsBuild"]] = row
        elif kind == "security-product":
            row = compile_security_product(record)
            if any(item["role"] == row["role"] and item["product"].casefold() == row["product"].casefold() for item in self.products):
                raise ValueError("Himoya mahsuloti yozuvi takrorlangan.")
            index = len(self.products)
            for table, field in ((self._services, "serviceNames"), (self._center, "securityCenterNames")):
                for name in row[field]:
                    if name in table:
                        raise ValueError("Bitta nom ikki himoya mahsulotiga berilgan.")
                    table[name] = index
            self.products.append(row)
        elif kind == "windows-service":
            row = compile_windows_service(record)
            if row["serviceName"] in self.service_rules:
                raise ValueError("Windows xizmat yozuvi takrorlangan.")
            self.service_rules[row["serviceName"]] = row
        else:
            raise ValueError("Windows yozuvi turi qo‘llanmaydi.")

    def lifecycle_for(self, build, caption):
        """The one record for ``build`` whose ``captionContains`` fits the caption (longest wins); None when absent or ambiguous."""
        rows = self.lifecycle.get(build) if isinstance(build, str) else None
        if not rows:
            return None
        text = " ".join(caption.split()).casefold() if isinstance(caption, str) else ""
        specific = [row for row in rows if row["captionContains"] and row["captionContains"] in text]
        if specific:
            longest = max(len(row["captionContains"]) for row in specific)
            best = [row for row in specific if len(row["captionContains"]) == longest]
            return best[0] if len(best) == 1 else None
        generic = [row for row in rows if row["captionContains"] is None]
        return generic[0] if len(generic) == 1 else None

    def updates_for(self, build):
        return self.updates.get(build) if isinstance(build, str) else None

    def product_for_service(self, name):
        index = self._services.get(" ".join(name.split()).casefold()) if isinstance(name, str) else None
        return None if index is None else self.products[index]

    def product_for_center(self, name):
        index = self._center.get(" ".join(name.split()).casefold()) if isinstance(name, str) else None
        return None if index is None else self.products[index]

    def service_for(self, name):
        """The signed rule for one exact Windows service name (case and spacing ignored); None when the package does not name it."""
        return self.service_rules.get(" ".join(name.split()).casefold()) if isinstance(name, str) else None
