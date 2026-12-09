"""Stored checks of a printer / IT IoT device for the control tests: the SNMP standard-MIB checks come from the real
collector talking to a loopback SNMPv3 agent (cached per scenario); the TCP/web checks are written the way the network
and web analysis write them. Test-only; nothing here touches anything but 127.0.0.1."""
from __future__ import annotations

from copy import deepcopy
from functools import lru_cache

from backend.arkon.network import check, evidence
from backend.arkon.snmp import collect_snmp
from backend.tests.device_fixtures import printer_cells, ups_cells
from backend.tests.test_snmp import credential, snmp_agent

PROFILE = {"deviceProfile": "printer-iot"}
HR_PRINTER_TYPE = "1.3.6.1.2.1.25.3.1.5"
HR_CPU_TYPE = "1.3.6.1.2.1.25.3.1.3"
UPS_DEFAULTS = {"ups_manufacturer": "Loopback Power", "ups_model": "UPS-1000", "ups_software": "1.2.3", "ups_agent": "9.8.7"}
UPS_ENTITY_DEFAULTS = {"manufacturer": "Loopback Power", "model": "UPS-1000 card", "name": "Loopback UPS", "mac": "02:00:00:00:00:bb"}
PRINTER_DEFAULTS = {"address": "127.0.0.1", "status": 3, "error_state": b"\x00\x00", "device_status": 2, "alerts": (), "channels": ((11, 3), (44, 3)),
                    "storage": ((4, "Fixed disk"),), "supplies": ((3, 3, "Black toner", 19, 100, 60),), "firmware": "4.2.1", "software": "",
                    "manufacturer": "Loopback Imaging", "model": "LP-200", "name": "Loopback LP-200", "mac": "02:00:00:00:00:aa", "chassis": True, "entity": True}


def _split(kind: str, options: dict):
    """(printer_cells keyword arguments, ups_cells keyword arguments or None) of a scenario."""
    options = dict(options)
    ups = {name[4:]: options.pop(name) for name in list(options) if name.startswith("ups_")}
    if kind == "printer":
        return {**options}, None
    base = {**UPS_ENTITY_DEFAULTS, **options} if kind == "ups" else dict(options)
    defaults = {name[4:]: value for name, value in UPS_DEFAULTS.items()}
    return {**base, "printer": kind == "both"}, {**defaults, **ups}


@lru_cache(maxsize=64)
def _collect(kind: str, key: tuple):
    printer_options, ups_options = _split(kind, dict(key))
    cells = printer_cells(**printer_options)
    if ups_options is not None:
        cells = {**cells, **ups_cells(**ups_options)}
    with snmp_agent(extra_records=cells) as state:
        return collect_snmp("127.0.0.1", credential(state["port"], scope="127.0.0.1/32", **PROFILE), timeout=15)


def real(kind: str, **options):
    """(checks, inventory) the real SNMPv3 collector stored for a scenario read from a loopback agent (needs pysnmp)."""
    result = _collect(kind, tuple(sorted(options.items())))
    return deepcopy(result["checks"]), deepcopy(result["inventory"])


def _table(identifier, title, key, columns, rows, *, complete=True, empty_is_complete=False, printer=True, limit=16):
    outcome = "observed" if rows or empty_is_complete else ("not_checked" if printer else "not_applicable")
    details = {"profile": "printer-iot", "table": key, "columns": columns, "rows": rows, "rowLimit": limit, "complete": outcome == "observed",
               "truncated": False, "emptyIsComplete": empty_is_complete, "requestCount": 0, "requestLimit": 0, "scopeExpanded": False}
    return check(identifier, title, outcome, evidence("snmpv3_authpriv_getnext", "127.0.0.1:161", details), "fixture")


def synthetic(kind: str, **options):
    """(checks, inventory) written exactly as the collector writes them, without an agent (see ContractTests for the equivalence)."""
    printer_options, ups_options = _split(kind, options)
    o = {**PRINTER_DEFAULTS, **printer_options}
    printer = o.get("printer", True)
    name = o["name"]
    cpu = {"hrDeviceIndex": 1, "type": HR_CPU_TYPE, "descr": "CPU", "status": 2}
    devices = [cpu] + ([{"hrDeviceIndex": 2, "type": HR_PRINTER_TYPE, "descr": name, "status": o["device_status"]}] if printer else [])
    checks = [check("SNMP-SYSTEM", "SNMP system inventari", "observed", evidence("snmpv3_authpriv_get", "127.0.0.1:161", {
        "securityLevel": "authPriv", "authProtocol": "SHA256", "privProtocol": "AES128", "oids": [], "values": {"sysName": "loopback-agent"}}))]
    checks.append(_table("SNMP-HR-DEVICES", "HOST-RESOURCES qurilmalar jadvali", "hrDevices", ["type", "descr", "status"], devices))
    checks.append(_table("SNMP-HR-PRINTER", "HOST-RESOURCES printer holati", "hrPrinters", ["status", "errorState"],
                         [{"hrDeviceIndex": 2, "status": o["status"], "errorState": o["error_state"].hex()}] if printer else [], printer=printer))
    checks.append(_table("SNMP-PRT-GENERAL", "Printer-MIB umumiy ma’lumot", "prtGeneral", ["printerName"],
                         [{"hrDeviceIndex": 2, "printerName": name}] if printer else [], printer=printer))
    if ups_options is not None:
        values = {"manufacturer": ups_options["manufacturer"], "model": ups_options["model"], "upsSoftwareVersion": ups_options["software"],
                  "agentSoftwareVersion": ups_options["agent"]}
        values = {key: value for key, value in values.items() if value}
        checks.append(check("SNMP-UPS-IDENT", "UPS-MIB identifikatsiya", "observed", evidence("snmpv3_authpriv_get", "127.0.0.1:161", {
            "profile": "printer-iot", "oids": [], "values": values})))
    else:
        checks.append(check("SNMP-UPS-IDENT", "UPS-MIB identifikatsiya", "not_applicable", reason="Qurilma UPS-MIB identifikatsiya guruhini e’lon qilmadi."))
    if o["mac"]:
        proof = {"profile": "printer-iot", "address": o["address"], "interfaceIndex": 1, "mac": o["mac"]}
        checks.append(check("SNMP-IP-MAC", "SNMP orqali IP va MAC", "observed", evidence("snmpv3_authpriv_get", "127.0.0.1:161", proof)))
    else:
        checks.append(check("SNMP-IP-MAC", "SNMP orqali IP va MAC", "not_checked", evidence("snmpv3_authpriv_get", "127.0.0.1:161", {
            "profile": "printer-iot", "address": o["address"], "interfaceIndex": None}), "fixture"))
    if printer:
        checks.append(_table("SNMP-PRT-SUPPLIES", "Printer-MIB sarf materiallari", "prtSupplies", ["class", "type", "description", "unit", "maxCapacity", "level"], [
            {"hrDeviceIndex": 2, "suppliesIndex": index, "class": klass, "type": kind_, "description": description, "unit": unit, "maxCapacity": maximum, "level": level}
            for index, (klass, kind_, description, unit, maximum, level) in enumerate(o["supplies"], 1)]))
        checks.append(_table("SNMP-PRT-ALERTS", "Printer-MIB ogohlantirishlar", "prtAlerts", ["severity", "group", "code"], [
            {"hrDeviceIndex": 2, "alertIndex": index, "severity": severity, "group": group, "code": code}
            for index, (severity, group, code) in enumerate(o["alerts"], 1)], empty_is_complete=True))
        checks.append(_table("SNMP-PRT-CHANNELS", "Printer-MIB chop etish kanallari", "prtChannels", ["type", "state"], [
            {"hrDeviceIndex": 2, "channelIndex": index, "type": channel, "state": state} for index, (channel, state) in enumerate(o["channels"], 1)]))
        checks.append(_table("SNMP-HR-STORAGE", "HOST-RESOURCES xotira turlari", "hrStorage", ["type", "descr"], [
            {"hrStorageIndex": index, "type": f"1.3.6.1.2.1.25.2.1.{storage}", "descr": description} for index, (storage, description) in enumerate(o["storage"], 1)]))
    entity = []
    if o["entity"]:
        if o["chassis"]:
            entity.append({"entPhysicalIndex": 1, "class": 3, "name": "chassis", "firmwareRev": o["firmware"], "softwareRev": o["software"],
                           "mfgName": o["manufacturer"], "modelName": o["model"]})
        entity.append({"entPhysicalIndex": 2, "class": 9, "name": "module"})
    if printer or ups_options is not None:
        checks.append(_table("SNMP-ENTITY", "ENTITY-MIB jismoniy qurilmalar", "entPhysical", ["class", "name", "firmwareRev", "softwareRev", "mfgName", "modelName"],
                             entity, printer=printer))
    role = "printer" if printer else "iot" if ups_options is not None else None
    if printer and ups_options is not None:
        role = None
    inventory = {}
    if role:
        inventory = {"deviceRole": role, "category": "printer", "deviceType": "Printer" if role == "printer" else "IT IoT"}
        if role == "iot":
            inventory["iotClass"] = "ups"
        if o["entity"] and o["chassis"] and o["manufacturer"]:
            inventory["vendor"] = o["manufacturer"]
    return checks, inventory


def printer(**options):
    """(checks, inventory) stored for a printer; the caller may change the copies."""
    return synthetic("printer", **options)


def ups(**options):
    return synthetic("ups", **options)


def both(**options):
    """A device that declares itself both a printer and a UPS (a contradiction; no role is derived)."""
    return synthetic("both", **options)


def tcp(port):
    return check(f"TCP-{port}", f"TCP/{port}", "observed", evidence("tcp_connect", f"127.0.0.1:{port}", {"port": port, "state": "open", "latencyMs": 1.0}))


def network(opened=(), refused=(), timed_out=()):
    summary = evidence("tcp_connect_summary", "127.0.0.1", {
        "attemptedPorts": sorted({*opened, *refused, *timed_out}), "openPorts": list(opened), "refusedPorts": list(refused),
        "timedOutPorts": list(timed_out), "errors": [], "responded": True, "requestedPorts": sorted({*opened, *refused, *timed_out})})
    return [check("NET-REACHABILITY", "Belgilangan TCP portlari", "observed", summary)] + [tcp(port) for port in opened]


def web_discovery(*services):
    """WEB-01 for rows (port, scheme, status, authentication requested); a row with status None was not read."""
    rows = [{"port": port, "scheme": scheme, "confirmed": status is not None, **({"statusCode": status, "authenticationRequested": asked} if status is not None else {})}
            for port, scheme, status, asked in services]
    return check("WEB-01", "Veb-xizmatni aniqlash", "observed", evidence("web_service_discovery", "127.0.0.1", {"services": rows, "portHintIsProof": False}), "fixture")


def web_check(identifier, outcome, port, scheme, **details):
    body = {"sourceEvidenceSha256": "0" * 64, "response": {"scheme": scheme, "port": port, "statusCode": details.pop("status", 200)}, **details}
    item = check(identifier, identifier, outcome, evidence("web_response_analysis", f"127.0.0.1:{port}", body), "fixture")
    item["port"] = port
    return item


def web_port(scheme, port, **outcomes):
    """WEB-05/09/12 (and WEB-06 for HTTP) as the web analysis writes them for one port, plus WEB-07."""
    ids = ["WEB-05", "WEB-09", "WEB-12"] + (["WEB-06"] if scheme == "http" else [])
    rows = [web_check(name, outcomes.get(name, "pass"), port, scheme) for name in ids]
    rows.append(web_check("WEB-07", "observed", port, scheme, indicators=[{"kind": "path", "value": "/admin"}], reachabilityAssessed=False))
    return rows


def certificate(port, outcome="pass", reason="fixture"):
    item = check("WEB-03", "TLS sertifikati", outcome, evidence("tls_handshake", f"127.0.0.1:{port}", {"port": port}), reason)
    item["port"] = port
    return item


def protocol_matrix(port, outcome="pass"):
    item = check("WEB-04", "TLS versiyalari", outcome, evidence("tls_version_matrix", f"127.0.0.1:{port}", {"port": port}), "fixture")
    item["port"] = port
    return item


def by_id(rows):
    return {item["id"]: item for item in rows}


def replace(checks, identifier, **changes):
    """Copy of ``checks`` where the single check ``identifier`` carries ``changes`` (outcome, evidence, ...)."""
    copy = deepcopy(checks)
    next(item for item in copy if item["id"] == identifier).update(changes)
    return copy


def mutate_details(checks, identifier, **changes):
    copy = deepcopy(checks)
    next(item for item in copy if item["id"] == identifier)["evidence"]["details"].update(changes)
    return copy


def without(checks, *identifiers):
    return [item for item in checks if item["id"] not in identifiers]
