"""SNMPv3 authPriv-only, read-only inventory using bounded numeric OIDs.

No SET operation, community string, network discovery, MIB download or recursive
walk is exposed. PySNMP engines are created per worker/event loop.
"""
from __future__ import annotations

import asyncio
import ipaddress
import time
from typing import Callable

from .network import check, clean_text, evidence
from .scope import address_in_scope

SYSTEM_OIDS = {
    "1.3.6.1.2.1.1.1.0": "sysDescr", "1.3.6.1.2.1.1.2.0": "sysObjectID",
    "1.3.6.1.2.1.1.3.0": "sysUpTime", "1.3.6.1.2.1.1.5.0": "sysName",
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


async def _collect(api, ip: str, credential: dict, timeout: float, gate: Callable[[], bool]) -> dict:
    engine = None
    result = {"checks": [], "findings": [], "inventory": {}, "limitations": []}
    deadline = time.monotonic() + timeout
    count = 0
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
        context = api.ContextData(contextName=str(credential.get("contextName") or ""))

        async def request(command, oids):
            nonlocal count
            if count >= MAX_REQUESTS or not gate() or time.monotonic() >= deadline:
                raise TimeoutError("SNMP audit vaqti yoki so‘rov chegarasi tugadi.")
            count += 1
            remaining = max(.01, min(request_timeout + .5, deadline - time.monotonic()))
            response = await asyncio.wait_for(command(engine, auth, transport, context,
                *(api.ObjectType(api.ObjectIdentity(oid)) for oid in oids), lookupMib=False), timeout=remaining)
            indication, status, _index, bindings = response
            if indication:
                # These protocol error strings contain no credential material.
                raise RuntimeError(clean_text(indication, 200))
            if status:
                raise PermissionError("SNMP agenti read so‘rovini rad etdi.")
            return bindings

        bindings = await request(api.get_cmd, list(SYSTEM_OIDS))
        system = {}
        for oid, raw_value in bindings:
            key = ".".join(map(str, _oid_tuple(oid)))
            if key in SYSTEM_OIDS:
                value = _value(raw_value)
                if value is not None:
                    system[SYSTEM_OIDS[key]] = value
        proof = evidence("snmpv3_authpriv_get", f"{ip}:{credential.get('port') or 161}",
            {"securityLevel": "authPriv", "authProtocol": auth_name, "privProtocol": "AES128",
             "oids": list(SYSTEM_OIDS), "values": system})
        result["checks"].append(check("SNMP-SYSTEM", "SNMP system inventari", "observed" if system else "not_checked", proof,
            "System OID qiymatlari berilmadi." if not system else ""))
        result["inventory"]["snmpSystem"] = system
        if isinstance(system.get("sysName"), str) and system["sysName"]:
            result["inventory"]["hostname"] = system["sysName"]
        # SNMP availability and sysDescr are evidence, not an OS/device-category
        # verdict. A printer, server or router may expose the same system MIB.
        roots = {tuple(map(int, oid.split("."))): name for oid, name in INTERFACE_COLUMNS.items()}
        cursors = {root: root for root in roots}
        rows: dict[int, dict] = {}
        walk_error = None
        while cursors and len(rows) <= MAX_INTERFACES and count < MAX_REQUESTS:
            if not gate() or time.monotonic() >= deadline:
                walk_error = "Interfeys yurishi to‘xtatildi yoki vaqt chegarasiga yetdi."
                break
            current_roots = list(cursors)
            try:
                bindings = await request(api.next_cmd, [".".join(map(str, cursors[root])) for root in current_roots])
            except (TimeoutError, RuntimeError, PermissionError) as error:
                walk_error = clean_text(error, 200)
                break
            if len(bindings) != len(current_roots):
                walk_error = "SNMP agentining GETNEXT javobi kutilgan uzunlikda emas."
                break
            for root, (oid, raw_value) in zip(current_roots, bindings):
                current = _oid_tuple(oid)
                value = _value(raw_value)
                if value is None or current[:len(root)] != root or current <= cursors[root] or len(current) != len(root) + 1:
                    cursors.pop(root, None)
                    continue
                index = current[-1]
                if index not in rows and len(rows) >= MAX_INTERFACES:
                    cursors.pop(root, None)
                    walk_error = f"Faqat dastlabki {MAX_INTERFACES} interfeys olindi."
                    continue
                rows.setdefault(index, {"ifIndex": index})[roots[root]] = value
                cursors[root] = current
        truncated = bool(cursors) or walk_error is not None
        interfaces = [rows[key] for key in sorted(rows)]
        proof = evidence("snmpv3_authpriv_getnext", f"{ip}:{credential.get('port') or 161}",
            {"columns": list(INTERFACE_COLUMNS), "interfaces": interfaces, "truncated": truncated,
             "requestCount": count, "requestLimit": MAX_REQUESTS, "interfaceLimit": MAX_INTERFACES,
             "scopeExpanded": False})
        result["checks"].append(check("SNMP-INTERFACES", "ifXTable interfeys inventari",
            "observed" if interfaces else "not_checked", proof, walk_error or ("ifXTable qiymatlari berilmadi." if not interfaces else "")))
        result["inventory"]["snmpInterfaces"] = interfaces
        if truncated:
            result["checks"].append(check("SNMP-WALK-COVERAGE", "ifXTable to‘liqligi", "not_checked", reason=walk_error or "So‘rov chegarasiga yetildi; yurish qisman bajarildi."))
        result["limitations"].append("SNMPv3 faqat system va chegaralangan ifXTable inventarini o‘qiydi; ACL/VLAN/firmware CVE va real fizik topologiya to‘liq tekshirilmaydi.")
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
    if not address_in_scope(ip, credential.get("scope") or credential.get("scopes") or []):
        return _empty("SNMP hisobi target scope uchun ruxsat bermaydi.", "not_applicable")
    if credential.get("domainAdmin"):
        return _empty("Domain Admin hisobi SNMP uchun ishlatilmaydi.", "not_applicable")
    if credential.get("community") or credential.get("securityLevel", "authPriv") != "authPriv":
        return _empty("Faqat SNMPv3 authPriv qo‘llanadi; community/noAuth rejimi ruxsat etilmaydi.")
    if any(not isinstance(credential.get(name), str) or not credential[name] for name in ("username", "authKey", "privKey")):
        return _empty("SNMPv3 username, authKey va privKey talab qilinadi.")
    if any(not 8 <= len(credential[name].encode("utf-8")) <= 64 for name in ("authKey", "privKey")):
        return _empty("SNMP auth/priv passphrase 8–64 bayt bo‘lishi kerak.")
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
    return asyncio.run(_collect(api, ip, credential, max(.2, min(60, float(timeout))), gate))
