"""Standard-MIB cells a loopback SNMPv3 agent returns for a printer or a UPS (test-only, nothing real).

``printer_cells`` and ``ups_cells`` return ``{oid tuple: pysnmp value}`` for ``snmp_agent(extra_records=...)``.
"""
from __future__ import annotations


def _oid(text):
    return tuple(int(part) for part in text.split("."))


def printer_cells(*, address="127.0.0.1", status=3, error_state=b"\x00\x00", device_status=2, alerts=(), channels=((11, 3), (44, 3)),
                  storage=((4, "Fixed disk"),),
                  supplies=((3, 3, "Black toner", 19, 100, 60),), firmware="4.2.1", software="", manufacturer="Loopback Imaging",
                  model="LP-200", name="Loopback LP-200", mac="02:00:00:00:00:aa", chassis=True, entity=True, printer=True):
    from pysnmp.proto import rfc1902
    cells = {}

    def put(root, *index, value):
        cells[_oid(root) + tuple(index)] = value

    text, number, oid = rfc1902.OctetString, rfc1902.Integer32, rfc1902.ObjectIdentifier
    put("1.3.6.1.2.1.25.3.2.1.2", 1, value=oid("1.3.6.1.2.1.25.3.1.3"))
    put("1.3.6.1.2.1.25.3.2.1.3", 1, value=text("CPU"))
    put("1.3.6.1.2.1.25.3.2.1.5", 1, value=number(2))
    if printer:
        put("1.3.6.1.2.1.25.3.2.1.2", 2, value=oid("1.3.6.1.2.1.25.3.1.5"))
        put("1.3.6.1.2.1.25.3.2.1.3", 2, value=text(name))
        put("1.3.6.1.2.1.25.3.2.1.5", 2, value=number(device_status))
        put("1.3.6.1.2.1.25.3.5.1.1", 2, value=number(status))
        put("1.3.6.1.2.1.25.3.5.1.2", 2, value=text(error_state))
        put("1.3.6.1.2.1.43.5.1.1.16", 2, value=text(name))
        for index, (klass, kind, description, unit, maximum, level) in enumerate(supplies, 1):
            put("1.3.6.1.2.1.43.11.1.1.4", 2, index, value=number(klass))
            put("1.3.6.1.2.1.43.11.1.1.5", 2, index, value=number(kind))
            put("1.3.6.1.2.1.43.11.1.1.6", 2, index, value=text(description))
            put("1.3.6.1.2.1.43.11.1.1.7", 2, index, value=number(unit))
            put("1.3.6.1.2.1.43.11.1.1.8", 2, index, value=number(maximum))
            put("1.3.6.1.2.1.43.11.1.1.9", 2, index, value=number(level))
        for index, (severity, group, code) in enumerate(alerts, 1):
            put("1.3.6.1.2.1.43.18.1.1.2", 2, index, value=number(severity))
            put("1.3.6.1.2.1.43.18.1.1.4", 2, index, value=number(group))
            put("1.3.6.1.2.1.43.18.1.1.7", 2, index, value=number(code))
            # Free text a real printer shows on its display; the reader must never ask for it.
            put("1.3.6.1.2.1.43.18.1.1.8", 2, index, value=text("DISPLAY-TEXT-DO-NOT-READ"))
        for index, (kind, state) in enumerate(channels, 1):
            put("1.3.6.1.2.1.43.14.1.1.2", 2, index, value=number(kind))
            put("1.3.6.1.2.1.43.14.1.1.6", 2, index, value=number(state))
        for index, (kind, description) in enumerate(storage, 1):
            # hrStorageType is an OBJECT IDENTIFIER under 1.3.6.1.2.1.25.2.1 (fixed disk is .4, RAM is .2).
            put("1.3.6.1.2.1.25.2.3.1.2", index, value=oid(f"1.3.6.1.2.1.25.2.1.{kind}"))
            put("1.3.6.1.2.1.25.2.3.1.3", index, value=text(description))
    if entity:
        if chassis:
            put("1.3.6.1.2.1.47.1.1.1.1.5", 1, value=number(3))
            put("1.3.6.1.2.1.47.1.1.1.1.7", 1, value=text("chassis"))
            put("1.3.6.1.2.1.47.1.1.1.1.9", 1, value=text(firmware))
            put("1.3.6.1.2.1.47.1.1.1.1.10", 1, value=text(software))
            put("1.3.6.1.2.1.47.1.1.1.1.12", 1, value=text(manufacturer))
            put("1.3.6.1.2.1.47.1.1.1.1.13", 1, value=text(model))
        put("1.3.6.1.2.1.47.1.1.1.1.5", 2, value=number(9))
        put("1.3.6.1.2.1.47.1.1.1.1.7", 2, value=text("module"))
    if mac:
        put("1.3.6.1.2.1.4.20.1.2." + address, value=number(1))
        put("1.3.6.1.2.1.2.2.1.6", 1, value=text(bytes.fromhex(mac.replace(":", ""))))
    return cells


def ups_cells(*, manufacturer="Loopback Power", model="UPS-1000", software="1.2.3", agent="9.8.7"):
    from pysnmp.proto import rfc1902
    base = _oid("1.3.6.1.2.1.33.1.1")
    cells = {}
    for number, value in ((1, manufacturer), (2, model), (3, software), (4, agent)):
        if value is not None:
            cells[base + (number, 0)] = rfc1902.OctetString(value)
    return cells
