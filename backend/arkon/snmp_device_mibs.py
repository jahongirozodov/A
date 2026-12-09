"""Read-only SNMPv3 reads of the standard MIBs a printer or an IT IoT device describes itself with.

Only fixed numeric OIDs of published standards are read, with GET and bounded GETNEXT walks:

* HOST-RESOURCES-MIB (RFC 2790): ``hrDeviceTable`` (what the device says its parts are) and ``hrPrinterTable``.
* HOST-RESOURCES-MIB ``hrStorageTable`` (type and description only): whether the printer says it has a fixed disk.
* Printer-MIB (RFC 3805): general name, marker supplies, alerts and print channels (type and state).
* ENTITY-MIB (RFC 6933): the chassis row (manufacturer, model, firmware and software revision).
* UPS-MIB (RFC 1628): the identification group.
* IP-MIB / IF-MIB: the interface index of the audited address and its physical address.

No SET, no community string, no job, document, user name or display text is read (the alert table's free-text
description and the job and console tables are deliberately left out), and nothing is printed. The reader runs
only for an SNMPv3 account whose ``deviceProfile`` was chosen by the administrator. A role (printer, IT IoT) is
only what the device itself declared through these tables; a port, banner or name never decides it.

Every cell is typed and bounded. A value of the wrong type, an index outside its range, an overlong string, a
non-advancing OID or a truncated walk makes the table incomplete, and an incomplete table never becomes a verdict.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .network import check, clean_text, evidence

PROFILE = "printer-iot"
_MAX_ROWS = 16
# On top of the system and interface budget: three bounded walks (a walk of at most 16 rows needs 17 GETNEXT PDUs because
# every column of a group travels in the same PDU) and three GETs (UPS identification, interface index, physical address).
MAX_DEVICE_REQUESTS = 3 * (_MAX_ROWS + 1) + 3
HR_DEVICE_PRINTER = "1.3.6.1.2.1.25.3.1.5"
ENT_CLASS_CHASSIS = 3
_INDEX = ((1, 2_147_483_647),)
_INDEX2 = ((1, 2_147_483_647), (1, 2_147_483_647))
_TEXT = 255


@dataclass(frozen=True)
class Column:
    name: str
    kind: str  # int, text, oid, bits
    low: int = 0
    high: int = 0


@dataclass(frozen=True)
class Table:
    check_id: str
    title: str
    key: str
    root: str
    columns: tuple[tuple[int, Column], ...]
    index_fields: tuple[str, ...]
    index_ranges: tuple[tuple[int, int], ...]
    limit: int = _MAX_ROWS
    empty_is_complete: bool = False  # an empty alert table means "no alerts"; for the others it means "not reported"
    printer_only: bool = False  # an empty table of a device that never declared itself a printer is "not applicable"


def _int(name, low, high):
    return Column(name, "int", low, high)


HR_DEVICES = Table("SNMP-HR-DEVICES", "HOST-RESOURCES qurilmalar jadvali", "hrDevices", "1.3.6.1.2.1.25.3.2.1",
                   ((2, Column("type", "oid")), (3, Column("descr", "text")), (5, _int("status", 1, 5))),
                   ("hrDeviceIndex",), _INDEX)
HR_PRINTERS = Table("SNMP-HR-PRINTER", "HOST-RESOURCES printer holati", "hrPrinters", "1.3.6.1.2.1.25.3.5.1",
                    ((1, _int("status", 1, 5)), (2, Column("errorState", "bits"))),
                    ("hrDeviceIndex",), _INDEX, printer_only=True)
PRT_GENERAL = Table("SNMP-PRT-GENERAL", "Printer-MIB umumiy ma’lumot", "prtGeneral", "1.3.6.1.2.1.43.5.1.1",
                    ((16, Column("printerName", "text")),), ("hrDeviceIndex",), _INDEX, printer_only=True)
PRT_SUPPLIES = Table("SNMP-PRT-SUPPLIES", "Printer-MIB sarf materiallari", "prtSupplies", "1.3.6.1.2.1.43.11.1.1",
                     ((4, _int("class", 1, 99)), (5, _int("type", 1, 99)), (6, Column("description", "text")),
                      (7, _int("unit", 1, 99)), (8, _int("maxCapacity", -3, 2_147_483_647)),
                      (9, _int("level", -3, 2_147_483_647))),
                     ("hrDeviceIndex", "suppliesIndex"), _INDEX2)
PRT_ALERTS = Table("SNMP-PRT-ALERTS", "Printer-MIB ogohlantirishlar", "prtAlerts", "1.3.6.1.2.1.43.18.1.1",
                   ((2, _int("severity", 1, 99)), (4, _int("group", 1, 99)), (7, _int("code", 1, 2_147_483_647))),
                   ("hrDeviceIndex", "alertIndex"), _INDEX2, empty_is_complete=True)
PRT_CHANNELS = Table("SNMP-PRT-CHANNELS", "Printer-MIB chop etish kanallari", "prtChannels", "1.3.6.1.2.1.43.14.1.1",
                     ((2, _int("type", 1, 999)), (6, _int("state", 1, 99))), ("hrDeviceIndex", "channelIndex"), _INDEX2)
HR_STORAGE = Table("SNMP-HR-STORAGE", "HOST-RESOURCES xotira turlari", "hrStorage", "1.3.6.1.2.1.25.2.3.1",
                   ((2, Column("type", "oid")), (3, Column("descr", "text"))), ("hrStorageIndex",), _INDEX, printer_only=True)
ENTITY = Table("SNMP-ENTITY", "ENTITY-MIB jismoniy qurilmalar", "entPhysical", "1.3.6.1.2.1.47.1.1.1.1",
               ((5, _int("class", 1, 99)), (7, Column("name", "text")), (9, Column("firmwareRev", "text")),
                (10, Column("softwareRev", "text")), (12, Column("mfgName", "text")), (13, Column("modelName", "text"))),
               ("entPhysicalIndex",), _INDEX)
# What the agent returned for the chassis row only is used; other rows are listed for transparency.
GROUP_A = (HR_DEVICES, HR_PRINTERS, PRT_GENERAL)
GROUP_B = (PRT_SUPPLIES, PRT_ALERTS, PRT_CHANNELS, HR_STORAGE)
GROUP_C = (ENTITY,)

UPS_IDENT = {"1.3.6.1.2.1.33.1.1.1.0": "manufacturer", "1.3.6.1.2.1.33.1.1.2.0": "model",
             "1.3.6.1.2.1.33.1.1.3.0": "upsSoftwareVersion", "1.3.6.1.2.1.33.1.1.4.0": "agentSoftwareVersion"}
_IF_INDEX_ROOT = "1.3.6.1.2.1.4.20.1.2."
_IF_PHYS_ROOT = "1.3.6.1.2.1.2.2.1.6."


def _text(raw, limit=_TEXT):
    from pyasn1.type import univ
    if not isinstance(raw, univ.OctetString) or raw.tagSet != univ.OctetString.tagSet:
        return None
    data = raw.asOctets()
    if len(data) > limit:
        return None
    text = clean_text(data.decode("utf-8", errors="replace"), limit)
    return None if "�" in text else text


def parse_cell(column: Column, raw):
    """One typed, bounded cell; None when the agent's value is not what the column allows."""
    from pyasn1.type import univ
    if column.kind == "int":
        if isinstance(raw, univ.Integer) and raw.tagSet == univ.Integer.tagSet:
            value = int(raw)
            return value if column.low <= value <= column.high else None
        return None
    if column.kind == "text":
        return _text(raw)
    if column.kind == "oid":
        if isinstance(raw, univ.ObjectIdentifier):
            return ".".join(str(part) for part in raw.asTuple())
        return None
    if column.kind == "bits":
        if isinstance(raw, univ.OctetString) and raw.tagSet == univ.OctetString.tagSet and len(raw.asOctets()) <= 4:
            return raw.asOctets().hex()
        return None
    return None


def _walk_for(core, table: Table):
    columns = {f"{table.root}.{number}": column.name for number, column in table.columns}
    by_name = {column.name: column for _number, column in table.columns}

    def parser(name, raw):
        return parse_cell(by_name[name], raw)

    return core._Walk(columns, table.index_fields, table.limit, table.index_ranges, parser=parser)


def _outcome(table: Table, walk, printer: bool) -> tuple[str, str]:
    rows = walk.rows
    if walk.issue:
        return ("permission_denied" if walk.denied and not rows else "not_checked"), walk.issue
    if rows or table.empty_is_complete:
        return "observed", ""
    if table.printer_only and not printer:
        return "not_applicable", "Qurilma o‘zini printer sifatida e’lon qilmadi; printer jadvali kerak emas."
    return "not_checked", "SNMP agenti bu jadvalning qatorlarini qaytarmadi (qurilma jadvalni qo‘llamasligi mumkin)."


def _table_check(table: Table, walk, target: str, count: int, limit: int, printer: bool) -> dict:
    rows = walk.entries()
    outcome, reason = _outcome(table, walk, printer)
    complete = outcome == "observed" and not walk.issue
    details = {"profile": PROFILE, "table": table.key, "columns": [column.name for _n, column in table.columns],
               "rows": rows, "rowLimit": table.limit, "complete": complete, "truncated": bool(walk.issue),
               "emptyIsComplete": table.empty_is_complete, "requestCount": count, "requestLimit": limit,
               "scopeExpanded": False}
    return check(table.check_id, table.title, outcome, evidence("snmpv3_authpriv_getnext", target, details), reason)


def declared_printer(devices: list, general: list, printers: list = ()) -> bool:
    """True when the device itself declared a printer: a hrDeviceTable row of type printer, or any Printer-MIB general or
    hrPrinterTable row. Those rows are the device's own statement; a port, banner or name never decides."""
    return any(isinstance(row, dict) and row.get("type") == HR_DEVICE_PRINTER for row in devices) or bool(general) or bool(printers)


def _chassis(rows):
    chassis = [row for row in rows if row.get("class") == ENT_CLASS_CHASSIS]
    return chassis[0] if len(chassis) == 1 else None


def _mac(raw) -> str | None:
    from pyasn1.type import univ
    if not isinstance(raw, univ.OctetString) or raw.tagSet != univ.OctetString.tagSet:
        return None
    data = raw.asOctets()
    # An interface's own address is unicast: a set group bit (also true for broadcast) or all zeros is not a device MAC.
    if len(data) != 6 or data == bytes(6) or data[0] & 1:
        return None
    return ":".join(f"{byte:02x}" for byte in data)


async def _read_address(api, request, ip: str, target: str) -> dict:
    """The physical address the device reports for the interface that carries the audited IPv4 address."""
    from pyasn1.type import univ
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return check("SNMP-IP-MAC", "SNMP orqali IP va MAC", "not_checked", reason="Manzil IP sifatida o‘qilmadi.")
    if address.version != 4:
        return check("SNMP-IP-MAC", "SNMP orqali IP va MAC", "not_checked",
                     reason="IP-MIB manzil jadvali faqat IPv4 uchun o‘qiladi; IPv6 manzilning MAC qiymati SNMP orqali olinmadi.")
    try:
        first = await request(api.get_cmd, [_IF_INDEX_ROOT + ip])
        raw = first[0][1] if first else None
        index = int(raw) if isinstance(raw, univ.Integer) and raw.tagSet == univ.Integer.tagSet else None
        if index is None or not 1 <= index <= 2_147_483_647:
            return check("SNMP-IP-MAC", "SNMP orqali IP va MAC", "not_checked",
                         evidence("snmpv3_authpriv_get", target, {"profile": PROFILE, "address": ip, "interfaceIndex": None}),
                         "Qurilma bu IP manzilni o‘z interfeysi sifatida ko‘rsatmadi (NAT yoki boshqa manzil bo‘lishi mumkin); MAC aniqlanmadi.")
        second = await request(api.get_cmd, [_IF_PHYS_ROOT + str(index)])
        mac = _mac(second[0][1]) if second else None
    except PermissionError:
        return check("SNMP-IP-MAC", "SNMP orqali IP va MAC", "permission_denied", reason="SNMP agenti IP/IF jadvalini o‘qishni rad etdi.")
    except (TimeoutError, RuntimeError) as error:
        return check("SNMP-IP-MAC", "SNMP orqali IP va MAC", "not_checked", reason=clean_text(error, 200))
    proof = evidence("snmpv3_authpriv_get", target, {"profile": PROFILE, "address": ip, "interfaceIndex": index, "mac": mac})
    if mac is None:
        return check("SNMP-IP-MAC", "SNMP orqali IP va MAC", "not_checked", proof,
                     "Interfeysning jismoniy manzili 6 baytli yaroqli qiymat sifatida qaytarilmadi.")
    return check("SNMP-IP-MAC", "SNMP orqali IP va MAC", "observed", proof,
                 "MAC qurilmaning o‘zi e’lon qilgan IF-MIB qiymati; boshqa dalil bilan solishtirilmaguncha tasdiq emas.")


async def _read_ups(api, request, target: str) -> tuple[dict, dict]:
    values = {}
    try:
        bindings = await request(api.get_cmd, list(UPS_IDENT))
    except PermissionError:
        return {}, check("SNMP-UPS-IDENT", "UPS-MIB identifikatsiya", "permission_denied", reason="SNMP agenti UPS-MIB ni o‘qishni rad etdi.")
    except (TimeoutError, RuntimeError) as error:
        return {}, check("SNMP-UPS-IDENT", "UPS-MIB identifikatsiya", "not_checked", reason=clean_text(error, 200))
    from .snmp import _oid_tuple
    for oid, raw in bindings:
        name = UPS_IDENT.get(".".join(map(str, _oid_tuple(oid))))
        text = _text(raw, 63) if name else None
        if text:
            values[name] = text
    if not values:
        from pysnmp.proto import rfc1905
        absent = all(isinstance(raw, (rfc1905.NoSuchInstance, rfc1905.NoSuchObject, rfc1905.EndOfMibView))
                     for _oid, raw in bindings)
        if absent:
            return {}, check("SNMP-UPS-IDENT", "UPS-MIB identifikatsiya", "not_applicable",
                             reason="Qurilma UPS-MIB identifikatsiya guruhini e’lon qilmadi.")
        return {}, check("SNMP-UPS-IDENT", "UPS-MIB identifikatsiya", "not_checked",
                         reason="Qurilma UPS-MIB qiymatlarini kutilgan turda bermadi; qiymatlar qabul qilinmadi.")
    proof = evidence("snmpv3_authpriv_get", target, {"profile": PROFILE, "oids": list(UPS_IDENT), "values": values})
    return values, check("SNMP-UPS-IDENT", "UPS-MIB identifikatsiya", "observed", proof,
                         "Qurilma o‘zini UPS sifatida UPS-MIB orqali e’lon qildi.")


async def read_device_mibs(request, api, ip: str, target: str, count_reader, limit: int) -> dict:
    """Run the profile. ``request(command, oids)`` is the bounded, gated request of the SNMP collector."""
    from . import snmp as core
    result = {"checks": [], "inventory": {}, "limitations": []}
    walks = {}

    async def run(group):
        group_walks = [(table, _walk_for(core, table)) for table in group]
        await core._walk_tables(lambda oids: request(api.next_cmd, oids), [walk for _t, walk in group_walks])
        for table, walk in group_walks:
            walks[table.key] = walk
        return group_walks

    def emit(group_walks, printer):
        for table, walk in group_walks:
            result["checks"].append(_table_check(table, walk, target, count_reader(), limit, printer))

    first = await run(GROUP_A)
    printer = declared_printer(walks["hrDevices"].entries(), walks["prtGeneral"].entries(), walks["hrPrinters"].entries())
    emit(first, printer)
    ups, ups_check = await _read_ups(api, request, target)
    result["checks"].append(ups_check)
    role = "printer" if printer else "iot" if ups else None
    if printer and ups:
        role = None  # two different self-declarations: no role is chosen
        result["limitations"].append("Qurilma ham printer, ham UPS sifatida e’lon qilindi; tur tanlanmadi.")
    result["checks"].append(await _read_address(api, request, ip, target))
    if printer:
        emit(await run(GROUP_B), True)
    if printer or ups:
        emit(await run(GROUP_C), printer)
    if role:
        result["inventory"]["deviceRole"] = role
        result["inventory"]["category"] = "printer"  # the UI group "Printer / IoT"
        result["inventory"]["deviceType"] = "Printer" if role == "printer" else "IT IoT"
        if role == "iot":
            result["inventory"]["iotClass"] = "ups"
        chassis = _chassis(walks["entPhysical"].entries()) if "entPhysical" in walks and not walks["entPhysical"].issue else None
        if chassis and chassis.get("mfgName"):
            result["inventory"]["vendor"] = chassis["mfgName"]
    result["limitations"].append(
        "SNMPv3 standart MIB (HOST-RESOURCES, Printer, ENTITY, UPS, IP/IF) faqat o‘qildi. Qurilma turi uning o‘z e’lonidan olingan; hujjat, ish, foydalanuvchi va ekran matni o‘qilmaydi, test chop etilmaydi.")
    return result
