"""Typed, validated facts of a printer or an IT IoT device, read from the SNMP standard-MIB checks stored for it.

Nothing here opens a connection and nothing is asked of the device. ``snmp_device_mibs`` wrote these checks; the
controls read them back through this module so that one rule decides what a stored record may be used for.

* A table is used only when exactly one check with its id exists, it carries the expected evidence method, profile
  and table key, and its rows are a list of objects. A damaged, duplicated or contradictory record is unusable, never
  "fine". A table the reader could not finish (``not_checked`` with ``truncated``) is *partial*: its rows are real
  values the device returned, so a bad value in them may still be reported, but they never support a pass.
* A value is a plain, printable, bounded text or an integer in its documented range; anything else is "unknown".
* The role of a device (printer or IT IoT) is only what the device declared about itself in these tables. A port, a
  banner, a web page title or an address never decides it.
"""
from __future__ import annotations

from dataclasses import dataclass

from .camera_controls import single
from .snmp_device_mibs import ENT_CLASS_CHASSIS, HR_DEVICE_PRINTER, PROFILE, declared_printer

GETNEXT_METHOD = "snmpv3_authpriv_getnext"
GET_METHOD = "snmpv3_authpriv_get"
HR_STORAGE_FIXED_DISK = "1.3.6.1.2.1.25.2.1.4"
MAX_VALUE_TEXT = 128


@dataclass(frozen=True)
class Table:
    check: dict
    rows: list
    complete: bool


def text(value, limit: int = MAX_VALUE_TEXT) -> str | None:
    """A plain printable value of at most ``limit`` characters; None for anything else (a blank is not a value)."""
    if type(value) is not str:
        return None
    cleaned = " ".join(value.split())
    if not cleaned or len(cleaned) > limit or not cleaned.isprintable() or "�" in cleaned:
        return None
    return cleaned


def whole(value, low: int, high: int) -> int | None:
    return value if type(value) is int and low <= value <= high else None


def table(checks, check_id: str, key: str, *, partial: bool = False) -> Table | None:
    """The rows of one stored table, or None when the record cannot be used (see the module text)."""
    item = single(checks, check_id)
    proof = item.get("evidence") if item else None
    if item is None or not isinstance(proof, dict) or proof.get("method") != GETNEXT_METHOD or proof.get("source") != "network":
        return None
    details = proof.get("details")
    if (not isinstance(details, dict) or details.get("profile") != PROFILE or details.get("table") != key
            or not isinstance(details.get("rows"), list) or not all(isinstance(row, dict) for row in details["rows"])):
        return None
    outcome = item.get("outcome")
    if outcome == "observed":
        # The reader writes ``complete`` only for a finished read; a record that says otherwise contradicts itself.
        if details.get("complete") is not True or details.get("truncated") is not False:
            return None
        return Table(item, details["rows"], True)
    if partial and outcome == "not_checked" and details.get("truncated") is True:
        return Table(item, details["rows"], False)
    return None


def _device_rows(checks) -> dict:
    return {"devices": table(checks, "SNMP-HR-DEVICES", "hrDevices", partial=True),
            "printers": table(checks, "SNMP-HR-PRINTER", "hrPrinters", partial=True),
            "general": table(checks, "SNMP-PRT-GENERAL", "prtGeneral", partial=True)}


def ups_values(checks) -> dict | None:
    """What the device reported through the UPS-MIB identification group (text values only), or None."""
    item = single(checks, "SNMP-UPS-IDENT")
    proof = item.get("evidence") if item else None
    if item is None or item.get("outcome") != "observed" or not isinstance(proof, dict) or proof.get("method") != GET_METHOD or proof.get("source") != "network":
        return None
    details = proof.get("details")
    values = details.get("values") if isinstance(details, dict) and details.get("profile") == PROFILE else None
    if not isinstance(values, dict):
        return None
    allowed = ("manufacturer", "model", "upsSoftwareVersion", "agentSoftwareVersion")
    result = {name: text(values.get(name)) for name in allowed}
    return {name: value for name, value in result.items() if value} or None


def device_role(checks) -> str | None:
    """``printer`` or ``iot`` when the device declared exactly one of the two, otherwise None."""
    try:
        parts = _device_rows(checks)
        printer = declared_printer(*(parts[name].rows if parts[name] else [] for name in ("devices", "general", "printers")))
        ups = ups_values(checks) is not None
    except (TypeError, AttributeError, KeyError, ValueError, IndexError):
        return None  # stored evidence of an unexpected shape declares nothing
    if printer and ups:
        return None
    return "printer" if printer else "iot" if ups else None


def chassis(checks) -> dict | None:
    """The single chassis row of a completely read ENTITY-MIB table, with text values only; None when it is not unique."""
    rows = table(checks, "SNMP-ENTITY", "entPhysical")
    if rows is None:
        return None
    found = [row for row in rows.rows if row.get("class") == ENT_CLASS_CHASSIS]
    if len(found) != 1:
        return None
    row = found[0]
    return {"entity": rows.check, "manufacturer": text(row.get("mfgName")), "model": text(row.get("modelName")),
            "firmware": text(row.get("firmwareRev")), "software": text(row.get("softwareRev")), "name": text(row.get("name"))}


def printer_indexes(checks) -> list[int]:
    """hrDeviceIndex values the device itself declared as printers (a printer-type device row, a Printer-MIB general or a hrPrinter row)."""
    parts = _device_rows(checks)
    indexes = set()
    for row in (parts["devices"].rows if parts["devices"] else []):
        if row.get("type") == HR_DEVICE_PRINTER and whole(row.get("hrDeviceIndex"), 1, 2_147_483_647):
            indexes.add(row["hrDeviceIndex"])
    for name in ("general", "printers"):
        for row in (parts[name].rows if parts[name] else []):
            if whole(row.get("hrDeviceIndex"), 1, 2_147_483_647):
                indexes.add(row["hrDeviceIndex"])
    return sorted(indexes)


def firmware_observation(checks, role: str | None) -> tuple[str, str, str, dict] | None:
    """(product, version, kind, source check) of the manufacturer, model and firmware text a device reported about itself.

    ``product`` is ``<manufacturer> <model>``, the form a signed advisory is written in. A printer uses the ENTITY-MIB
    chassis row (firmware revision, else software revision). An IT IoT device (UPS) uses its UPS-MIB identification
    (manufacturer, model, UPS software version) when all three are present, otherwise the ENTITY-MIB chassis row; the
    two sources are never mixed, and the UPS agent (network card) version is another component and is never used.
    Everything must be plain text; otherwise None."""
    if role not in {"printer", "iot"}:
        return None
    kind = "printer-firmware" if role == "printer" else "iot-firmware"
    if role == "iot":
        ups = ups_values(checks)
        source = single(checks, "SNMP-UPS-IDENT")
        if ups and source is not None and all(ups.get(name) for name in ("manufacturer", "model", "upsSoftwareVersion")):
            return f"{ups['manufacturer']} {ups['model']}", ups["upsSoftwareVersion"], kind, source
    facts = chassis(checks)
    if facts is None:
        return None
    version = facts["firmware"] or facts["software"]
    if not facts["manufacturer"] or not facts["model"] or not version:
        return None
    return f"{facts['manufacturer']} {facts['model']}", version, kind, facts["entity"]
