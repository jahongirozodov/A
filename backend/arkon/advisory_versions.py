"""Validate and compare the version rules of signed advisory data schema 1.1."""
from __future__ import annotations

from dataclasses import dataclass
import re


# Inventory evidence an advisory can be bound to. ``web-banner`` is the product and version a web server
# announced about itself in a response header; ``camera-firmware`` is the manufacturer, model and firmware a camera
# or recorder reported about itself through ONVIF; ``printer-firmware`` and ``iot-firmware`` are the manufacturer, model and
# firmware a printer or an IT IoT device reported about itself through standard SNMP MIBs (ENTITY-MIB, Host Resources,
# Printer MIB). ``windows-software`` is the program name and version in a Windows Uninstall registry entry (WIN-05).
# All of them are only ever candidates that need manual validation.
EVIDENCE_KINDS = ("linux-package", "operating-system", "web-banner", "camera-firmware", "printer-firmware", "iot-firmware", "windows-software")
_CVE_IDENTIFIER = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_COMPONENT = r"(?:0|[1-9][0-9]{0,5})"
_NUMERIC_VERSION = re.compile(rf"{_COMPONENT}\.{_COMPONENT}\.{_COMPONENT}")
_MAX_EXACT_VERSIONS = 10_000
_MAX_RANGES = 64
_MAX_VERSION_LENGTH = 128
_NumericVersion = tuple[int, int, int]
_VersionRange = tuple[_NumericVersion, _NumericVersion]


def _numeric_version(value: object) -> _NumericVersion | None:
    if not isinstance(value, str) or _NUMERIC_VERSION.fullmatch(value) is None:
        return None
    major, minor, patch = value.split(".")
    return int(major), int(minor), int(patch)


def _literal_versions(record: dict, field: str) -> frozenset[str]:
    values = record.get(field, [])
    if not isinstance(values, list) or len(values) > _MAX_EXACT_VERSIONS:
        raise ValueError(f"{field} maydonida ko‘pi bilan {_MAX_EXACT_VERSIONS} ta versiya berilishi mumkin.")
    versions = set()
    for version in values:
        cleaned = version.strip() if isinstance(version, str) else ""
        if not cleaned or len(cleaned) > _MAX_VERSION_LENGTH or not cleaned.isprintable():
            raise ValueError(f"{field} maydonida yaroqli aniq versiya kerak.")
        if cleaned in versions:
            raise ValueError(f"{field} maydonida versiya takrorlangan.")
        versions.add(cleaned)
    return frozenset(versions)


def _ranges(record: dict) -> tuple[_VersionRange, ...]:
    values = record.get("affectedRanges", [])
    if not isinstance(values, list) or len(values) > _MAX_RANGES:
        raise ValueError(f"affectedRanges maydonida ko‘pi bilan {_MAX_RANGES} ta oraliq berilishi mumkin.")
    ranges: list[_VersionRange] = []
    seen: set[_VersionRange] = set()
    for bounds in values:
        if not isinstance(bounds, dict) or bounds.keys() != {"minInclusive", "maxExclusive"}:
            raise ValueError("Versiya oralig‘i uchun minInclusive va maxExclusive chegaralari kerak.")
        lower = _numeric_version(bounds["minInclusive"])
        upper = _numeric_version(bounds["maxExclusive"])
        if lower is None or upper is None or lower >= upper:
            raise ValueError("Oraliq chegaralari x.y.z shaklida bo‘lishi va quyi chegara yuqoridan kichik bo‘lishi kerak.")
        interval = lower, upper
        if interval in seen:
            raise ValueError("Versiya oralig‘i takrorlangan.")
        seen.add(interval)
        ranges.append(interval)
    return tuple(ranges)


@dataclass(frozen=True, slots=True)
class CompiledAdvisory:
    product: str
    evidence_kind: str
    versions: frozenset[str]
    ranges: tuple[_VersionRange, ...]
    excluded: frozenset[str]

    def match(self, version: object) -> tuple[str, dict[str, str] | None] | None:
        if not isinstance(version, str):
            return None
        literal = version.strip()
        if literal in self.excluded:
            return None
        if literal in self.versions:
            return "exact_product_version", None
        numeric = _numeric_version(literal)
        if numeric is not None:
            for lower, upper in self.ranges:
                if lower <= numeric < upper:
                    return "numeric_version_range", {"minInclusive": ".".join(map(str, lower)),
                                                     "maxExclusive": ".".join(map(str, upper))}
        return None


def compile_advisory(record: object) -> CompiledAdvisory:
    if not isinstance(record, dict):
        raise ValueError("Advisory yozuvi obyekt bo‘lishi kerak.")
    identifier = record.get("id")
    if not isinstance(identifier, str) or _CVE_IDENTIFIER.fullmatch(identifier) is None:
        raise ValueError("Advisory identifikatori CVE-YYYY-NNNN shaklida bo‘lishi kerak.")
    name = record.get("product")
    product = name.strip() if isinstance(name, str) else ""
    if not product or len(product) > 256 or not product.isprintable():
        raise ValueError("Advisory mahsulot nomi yaroqsiz.")
    evidence_kind = record.get("evidenceKind")
    if evidence_kind not in EVIDENCE_KINDS:
        raise ValueError("Advisory dalil turi linux-package, operating-system, web-banner, camera-firmware, printer-firmware yoki iot-firmware bo‘lishi kerak.")
    versions, ranges = _literal_versions(record, "versions"), _ranges(record)
    excluded = _literal_versions(record, "excludedVersions")
    if not versions and not ranges:
        raise ValueError("Advisory uchun kamida bitta aniq versiya yoki versiya oralig‘i kerak.")
    return CompiledAdvisory(product.casefold(), evidence_kind, versions, ranges, excluded)
