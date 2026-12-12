"""SNMPv3 authPriv-only, read-only inventory using bounded numeric OIDs.

No SET operation, community string, network discovery, MIB download or recursive
walk is exposed. PySNMP engines are created per worker/event loop.
"""
from __future__ import annotations

import asyncio
import ipaddress
import time
from dataclasses import dataclass, field
from typing import Callable

from . import netsource
from .network import check, clean_text, evidence
from .network_profiles import DEVICE_PROFILES, SNMP_EQUIPMENT_PROFILES, model_oid, single_target_ip
from .scope import address_in_scope
from .snmp_device_mibs import MAX_DEVICE_REQUESTS, read_device_mibs
from .snmp_equipment import EQUIPMENT_TABLES

SYSTEM_OIDS = {
    "1.3.6.1.2.1.1.1.0": "sysDescr", "1.3.6.1.2.1.1.2.0": "sysObjectID",
    "1.3.6.1.2.1.1.3.0": "sysUpTime", "1.3.6.1.2.1.1.5.0": "sysName",
    "1.3.6.1.2.1.1.7.0": "sysServices",  # LAN-05: the layers the device itself says it works at (RFC 3418); a classification hint, never a verdict
    "1.3.6.1.2.1.2.1.0": "ifNumber",
}
INTERFACE_COLUMNS = {
    "1.3.6.1.2.1.31.1.1.1.1": "ifName",
    "1.3.6.1.2.1.31.1.1.1.15": "ifHighSpeedMbps",
    "1.3.6.1.2.1.31.1.1.1.17": "ifConnectorPresent",
    "1.3.6.1.2.1.31.1.1.1.18": "ifAlias",
}
MAX_REQUESTS = 33  # One GET and at most 32 bounded GETNEXT PDUs.
MAX_INTERFACES = 32
MAX_EQUIPMENT_ROWS = 32
_SYSTEM_OBJECT_ID = "1.3.6.1.2.1.1.2.0"


def _empty(reason: str, outcome="not_checked") -> dict:
    return {"checks": [check("SNMP-CONNECT", "SNMPv3 authPriv", outcome, reason=reason)],
            "findings": [], "inventory": {}, "limitations": [reason]}


def _oid_tuple(value) -> tuple[int, ...]:
    if hasattr(value, "getOid"):
        value = value.getOid()
    if hasattr(value, "asTuple"):
        return tuple(int(part) for part in value.asTuple())
    return tuple(int(part) for part in str(value).strip(".").split("."))


def _value(value):
    from pysnmp.proto import rfc1902, rfc1905
    if isinstance(value, (rfc1905.NoSuchInstance, rfc1905.NoSuchObject, rfc1905.EndOfMibView)):
        return None
    if isinstance(value, (rfc1902.Integer, rfc1902.Integer32, rfc1902.Unsigned32, rfc1902.Counter32,
                          rfc1902.Counter64, rfc1902.TimeTicks, rfc1902.Gauge32)):
        return int(value)
    return clean_text(value.prettyPrint() if hasattr(value, "prettyPrint") else value, 2048)


def _normalize_protocol(value: str) -> str:
    return str(value).replace("-", "").replace("_", "").upper()


@dataclass
class _Walk:
    columns: dict[str, str]
    index_fields: tuple[str, ...]
    limit: int
    index_ranges: tuple[tuple[int, int], ...] = ()
    rows: dict[tuple[int, ...], dict] = field(default_factory=dict)
    issue: str = ""
    # ``parser(column, raw)`` types and bounds one cell; None means the value is not what the column allows.
    parser: Callable | None = None
    # True when the agent itself refused the read (access denied), as opposed to a timeout or malformed answer.
    denied: bool = False

    def stop(self, reason: str) -> None:
        if not self.issue:
            self.issue = reason

    def index_valid(self, index: tuple[int, ...]) -> bool:
        return len(index) == len(self.index_fields) and all(
            minimum <= value <= maximum for value, (minimum, maximum) in zip(index, self.index_ranges)
        )

    def entries(self) -> list[dict]:
        return [self.rows[index] for index in sorted(self.rows)]


def _equipment_value(column: str, raw):
    from pyasn1.type import univ

    if column == "rowStatus":
        if isinstance(raw, univ.Integer) and raw.tagSet == univ.Integer.tagSet:
            value = int(raw)
            return value if 1 <= value <= 3 else None
    elif isinstance(raw, univ.OctetString) and raw.tagSet == univ.OctetString.tagSet:
        limit = 32 if column == "name" else 255
        return clean_text(raw.asOctets()[:limit].decode("utf-8", errors="replace"), limit)
    return None


async def _walk_tables(request_next, walks: list[_Walk]) -> None:
    from pysnmp.proto import rfc1905

    columns = {tuple(map(int, oid.split("."))): (walk, name)
               for walk in walks for oid, name in walk.columns.items()}
    cursors = {root: root for root in columns}
    while cursors:
        roots = list(cursors)
        try:
            bindings = await request_next([".".join(map(str, cursors[root])) for root in roots])
        except (TimeoutError, RuntimeError, PermissionError) as error:
            for root in roots:
                columns[root][0].stop(clean_text(error, 200))
                if isinstance(error, PermissionError):
                    columns[root][0].denied = True
            break
        if len(bindings) != len(roots):
            for root in roots:
                columns[root][0].stop("SNMP agentining GETNEXT javobi kutilgan uzunlikda emas.")
            break
        for root, (oid, raw_value) in zip(roots, bindings):
            walk, column = columns[root]
            if isinstance(raw_value, (rfc1905.NoSuchInstance, rfc1905.NoSuchObject, rfc1905.EndOfMibView)):
                cursors.pop(root)
                continue
            try:
                current = _oid_tuple(oid)
            except (TypeError, ValueError, AttributeError):
                walk.stop("SNMP javobida yaroqsiz OID qaytarildi.")
                cursors.pop(root)
                continue
            if current <= cursors[root]:
                walk.stop("SNMP javobidagi OID oldinga siljimadi.")
                cursors.pop(root)
                continue
            if current[:len(root)] != root:
                cursors.pop(root)
                continue
            index = current[len(root):]
            if not walk.index_valid(index):
                walk.stop("SNMP jadvalida yaroqsiz indeks qaytarildi.")
                cursors.pop(root)
                continue
            cursors[root] = current
            if walk.parser is not None:
                value = walk.parser(column, raw_value)
            else:
                value = _equipment_value(column, raw_value) if walk.index_ranges else _value(raw_value)
            if value is None:
                walk.stop("SNMP jadvalida kutilgan turga mos kelmaydigan qiymat qaytarildi.")
                continue
            if index not in walk.rows and len(walk.rows) >= walk.limit:
                walk.stop(f"SNMP jadvalining {walk.limit} ta qator chegarasiga yetildi.")
                cursors.pop(root)
                continue
            walk.rows.setdefault(index, dict(zip(walk.index_fields, index)))[column] = value


async def _collect(api, ip: str, credential: dict, timeout: float, gate: Callable[[], bool],
                   profile: str | None = None, expected_model: str | None = None,
                   device_profile: str | None = None) -> dict:
    from pyasn1.type import univ

    engine = None
    result = {"checks": [], "findings": [], "inventory": {}, "limitations": []}
    deadline = time.monotonic() + timeout
    count = 0
    request_limit = MAX_REQUESTS + (MAX_DEVICE_REQUESTS if device_profile else 0)
    auth_name = _normalize_protocol(credential.get("authProtocol") or "SHA256")
    priv_name = _normalize_protocol(credential.get("privProtocol") or "AES128")
    auth_protocols = {
        "SHA": api.USM_AUTH_HMAC96_SHA, "SHA1": api.USM_AUTH_HMAC96_SHA,
        "SHA224": api.USM_AUTH_HMAC128_SHA224, "SHA256": api.USM_AUTH_HMAC192_SHA256,
        "SHA384": api.USM_AUTH_HMAC256_SHA384, "SHA512": api.USM_AUTH_HMAC384_SHA512,
    }
    if auth_name not in auth_protocols or priv_name not in {"AES", "AES128"}:
        return _empty("SNMPv3 uchun SHA/SHA-2 va AES128 talab qilinadi; MD5, DES yoki shifrlanmagan rejim qo‘llanmaydi.")
    try:
        engine = api.SnmpEngine()
        auth = api.UsmUserData(str(credential["username"]), authKey=str(credential["authKey"]),
            privKey=str(credential["privKey"]), authProtocol=auth_protocols[auth_name],
            privProtocol=api.USM_PRIV_CFB128_AES)
        request_timeout = max(.2, min(1.5, timeout / 3))
        transport_class = api.Udp6TransportTarget if ipaddress.ip_address(ip).version == 6 else api.UdpTransportTarget
        transport = await asyncio.wait_for(transport_class.create((ip, int(credential.get("port") or 161)),
            timeout=request_timeout, retries=0), timeout=min(3, timeout))
        source = netsource.source_for(ip)  # SET-03: the operator's chosen source address (none = the OS route)
        if source is not None:
            transport.set_local_address(source)
        context = api.ContextData(contextName=str(credential.get("contextName") or ""))

        async def request(command, oids):
            nonlocal count
            if count >= request_limit or not gate():
                raise TimeoutError("SNMP audit vaqti yoki so‘rov chegarasi tugadi.")
            remaining = min(request_timeout + .5, deadline - time.monotonic())
            if remaining <= 0:
                raise TimeoutError("SNMP audit vaqti tugadi.")
            count += 1
            response = await asyncio.wait_for(command(engine, auth, transport, context,
                *(api.ObjectType(api.ObjectIdentity(oid)) for oid in oids), lookupMib=False), timeout=remaining)
            indication, status, _index, bindings = response
            if indication:
                # These protocol error strings contain no credential material.
                raise RuntimeError(clean_text(indication, 200))
            if status:
                raise PermissionError("SNMP agenti read so‘rovini rad etdi.")
            return bindings

        target = f"{ip}:{credential.get('port') or 161}"
        bindings = await request(api.get_cmd, list(SYSTEM_OIDS))
        system = {}
        reported_models = []
        for oid, raw_value in bindings:
            key = ".".join(map(str, _oid_tuple(oid)))
            if key in SYSTEM_OIDS:
                value = _value(raw_value)
                if value is not None:
                    system[SYSTEM_OIDS[key]] = value
                if key == _SYSTEM_OBJECT_ID and profile:
                    reported_models.append(model_oid(value) if isinstance(raw_value, univ.ObjectIdentifier) else None)
        proof = evidence("snmpv3_authpriv_get", target,
            {"securityLevel": "authPriv", "authProtocol": auth_name, "privProtocol": "AES128",
             "oids": list(SYSTEM_OIDS), "values": system})
        result["checks"].append(check("SNMP-SYSTEM", "SNMP system inventari", "observed" if system else "not_checked", proof,
            "System OID qiymatlari berilmadi." if not system else ""))
        result["inventory"]["snmpSystem"] = system
        if isinstance(system.get("sysName"), str) and system["sysName"]:
            result["inventory"]["hostname"] = system["sysName"]
        # SNMP availability and sysDescr are evidence, not an OS/device-category
        # verdict. A printer, server or router may expose the same system MIB.
        equipment = []
        matched = False
        if profile:
            actual_model = reported_models[0] if len(reported_models) == 1 else None
            matched = actual_model is not None and actual_model == expected_model
            model_details = {"equipmentProfile": profile, "expectedSysObjectId": expected_model,
                             "actualSysObjectId": actual_model, "matched": matched}
            result["checks"].append(check(
                "SNMP-MODEL", "SNMP qurilma modelining mosligi", "observed" if matched else "not_checked",
                evidence("snmpv3_authpriv_get", target, model_details),
                "Qurilma yuborgan model OID hisobdagi qiymatga mos." if matched else
                "Qurilma yuborgan model OID yetishmaydi yoki hisobdagi qiymatga mos kelmadi.",
            ))
            equipment = [(table, _Walk(table.columns, table.index_fields, MAX_EQUIPMENT_ROWS, table.index_ranges))
                         for table in EQUIPMENT_TABLES[profile]]

        interface_walk = _Walk(INTERFACE_COLUMNS, ("ifIndex",), MAX_INTERFACES)
        walks = [interface_walk] + ([walk for _table, walk in equipment] if matched else [])
        await _walk_tables(lambda oids: request(api.next_cmd, oids), walks)
        interfaces = interface_walk.entries()
        proof = evidence("snmpv3_authpriv_getnext", target,
            {"columns": list(INTERFACE_COLUMNS), "interfaces": interfaces, "truncated": bool(interface_walk.issue),
             "requestCount": count, "requestLimit": MAX_REQUESTS, "interfaceLimit": MAX_INTERFACES,
             "scopeExpanded": False})
        result["checks"].append(check("SNMP-INTERFACES", "ifXTable interfeys inventari",
            "observed" if interfaces else "not_checked", proof,
            interface_walk.issue or ("ifXTable qiymatlari berilmadi." if not interfaces else "")))
        result["inventory"]["snmpInterfaces"] = interfaces
        if interface_walk.issue:
            result["checks"].append(check("SNMP-WALK-COVERAGE", "ifXTable to‘liqligi", "not_checked", reason=interface_walk.issue))
        for table, walk in equipment:
            rows = walk.entries()
            details = {"equipmentProfile": profile, "columns": list(walk.columns), "rows": rows,
                       "complete": bool(rows and not walk.issue), "truncated": bool(walk.issue), "rowLimit": walk.limit,
                       "requestCount": count, "requestLimit": MAX_REQUESTS, "scopeExpanded": False}
            proof = evidence("snmpv3_authpriv_getnext", target, details) if matched else None
            reason = walk.issue or ("SNMP agenti jadval qiymatlarini qaytarmadi." if not rows else "")
            if not matched:
                reason = "Model OID mosligi tasdiqlanmagani uchun bu jadval o‘qilmadi."
            outcome = "observed" if details["complete"] else "not_checked"
            result["checks"].append(check(table.check_id, table.title, outcome, proof, reason))
            if rows:
                result["inventory"][table.inventory_key] = rows
        if device_profile:
            # Standard printer / IT IoT MIBs; each table reports its own outcome and an unreadable one never stops the rest.
            try:
                extra = await read_device_mibs(request, api, ip, target, lambda: count, request_limit)
            except Exception as error:
                # An unexpected failure of this optional stage must not replace the SNMP system and interface results read above.
                # Only the exception type is stored: library payloads can carry key material.
                result["checks"].append(check("SNMP-DEVICE-PROFILE", "SNMP printer / IT IoT standart MIB", "not_checked",
                    reason=f"Printer / IT IoT standart MIB o‘qilishi kutilmagan xato bilan to‘xtadi ({type(error).__name__}); bu qurilma uchun PRN/IOT nazoratlari baholanmadi. SNMP system va interfeys natijalari saqlandi."))
            else:
                result["checks"].extend(extra["checks"])
                result["inventory"].update(extra["inventory"])
                result["limitations"].extend(extra["limitations"])
        if matched:
            result["limitations"].append("Statik VLAN va qo‘shni yozuvlari tanlangan qurilma javobidan olindi. ACL, segmentatsiya va fizik ulanish uchun alohida dalil kerak.")
        else:
            result["limitations"].append("SNMPv3 system va chegaralangan ifXTable inventarini o‘qidi. VLAN, ACL va fizik ulanish uchun alohida dalil kerak.")
        return result
    except PermissionError:
        return _empty("SNMP read ruxsati rad etildi.", "permission_denied")
    except (TimeoutError, asyncio.TimeoutError):
        return _empty("SNMPv3 javobi belgilangan vaqtda olinmadi.", "unreachable")
    except Exception as error:
        # Do not serialize library exception payloads: ASN.1 errors can contain
        # key material in alternate encodings that simple redaction misses.
        return _empty(f"SNMPv3 ulanishi tasdiqlanmadi ({type(error).__name__}). Hisob, auth/priv protokoli va agent ruxsatini tekshiring.", "error")
    finally:
        if engine is not None:
            engine.close_dispatcher()


def collect_snmp(ip: str, credential: dict, timeout: float = 15.0,
                 gate: Callable[[], bool] = lambda: True) -> dict:
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return _empty("SNMP target aniq IP bo‘lishi kerak.")
    scope = credential.get("scope") or credential.get("scopes") or []
    profile = credential.get("equipmentProfile")
    expected_model = None
    if profile not in (None, "") or credential.get("expectedSysObjectId") not in (None, ""):
        if not isinstance(profile, str) or profile not in SNMP_EQUIPMENT_PROFILES:
            return _empty("SNMP uskuna profili yaroqsiz.")
        expected_model = model_oid(credential.get("expectedSysObjectId"))
        if expected_model is None:
            return _empty("SNMP uskuna profili uchun yaroqli model OID qiymati kerak.")
        if single_target_ip(scope) != ip:
            return _empty("SNMP uskuna profili faqat hisobda ko‘rsatilgan bitta raqamli IP manzilga tegishli.", "not_applicable")
    if not address_in_scope(ip, scope):
        return _empty("SNMP hisobi target scope uchun ruxsat bermaydi.", "not_applicable")
    if credential.get("domainAdmin"):
        return _empty("Domain Admin hisobi SNMP uchun ishlatilmaydi.", "not_applicable")
    if credential.get("community") or credential.get("securityLevel", "authPriv") != "authPriv":
        return _empty("Faqat SNMPv3 authPriv qo‘llanadi; community/noAuth rejimi ruxsat etilmaydi.")
    if any(not isinstance(credential.get(name), str) or not credential[name] for name in ("username", "authKey", "privKey")):
        return _empty("SNMPv3 username, authKey va privKey talab qilinadi.")
    if any(not 8 <= len(credential[name].encode("utf-8")) <= 64 for name in ("authKey", "privKey")):
        return _empty("SNMP auth/priv passphrase 8–64 bayt bo‘lishi kerak.")
    device_profile = credential.get("deviceProfile")
    if device_profile not in (None, "") and (not isinstance(device_profile, str) or device_profile not in DEVICE_PROFILES):
        return _empty("SNMP qurilma profili (deviceProfile) yaroqsiz.")
    port = credential.get("port") or 161
    try:
        if isinstance(port, bool) or not 1 <= int(port) <= 65535:
            raise ValueError
    except (ValueError, TypeError):
        return _empty("SNMP port noto‘g‘ri.")
    if not gate():
        return _empty("Audit to‘xtatilgan.")
    try:
        from pysnmp.hlapi.v3arch import asyncio as api
    except ImportError:
        return _empty("pysnmp 7.1 va cryptography o‘rnatilmagan; SNMPv3 tekshiruvi bajarilmadi.")
    return asyncio.run(_collect(api, ip, credential, max(.2, min(60, float(timeout))), gate, profile, expected_model,
                                device_profile or None))
