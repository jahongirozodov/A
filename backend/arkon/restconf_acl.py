"""Read RFC 8348 model identity and bounded RFC 8519 ACL metadata over pinned HTTPS."""
from __future__ import annotations

import base64
import http.client
import io
import json
import math
import re
import socket
import ssl
import time
from typing import Callable

from . import netsource
from .network import check, evidence
from .network_profiles import certificate_name, expected_model, local_ca_path, single_target_ip


_HARDWARE = "/restconf/data/ietf-hardware:hardware"
_ACLS = "/restconf/data/ietf-access-control-list:acls"
_MEDIA_TYPE = "application/yang-data+json"
_MAX_BODY = 256 * 1024
_MAX_HEADERS = 32 * 1024
_MAX_COMPONENTS = 256
_MAX_ACLS = 64
_MAX_ACES = 256
_MAX_INTERFACES = 128
_MAX_ATTACHMENTS = 256
_HARDWARE_CHECK = ("RESTCONF-HARDWARE", "RESTCONF shassi modeli")
_ACL_CHECK = ("RESTCONF-ACLS", "RESTCONF ACL metama’lumotlari")
_ACL_MODULE = "ietf-access-control-list"
_ACL_TYPES = frozenset({"eth-acl-type", "ipv4-acl-type", "ipv6-acl-type", "mixed-eth-ipv4-acl-type",
                        "mixed-eth-ipv6-acl-type", "mixed-eth-ipv4-ipv6-acl-type"})
_ACTIONS = frozenset({"accept", "drop", "reject"})
_LABEL = re.compile(r"[A-Za-z0-9_.:/-]+")
_LIMITATION = ("ACL nomlari, turlari, ACE tartibi va javobda ko‘rsatilgan ulanish yo‘nalishlari qayd etiladi. "
               "Paketga moslash shartlari, qoidalar samarasi va muvofiqlik baholanmaydi.")


class _ReadFailure(Exception):
    def __init__(self, reason: str, outcome: str = "not_checked"):
        super().__init__(reason)
        self.outcome = outcome


def _remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds


class _DeadlineReader(io.RawIOBase):
    def __init__(self, connection: ssl.SSLSocket, deadline: float):
        self.connection = connection
        self.deadline = deadline
        self.received = 0

    def readable(self):
        return True

    def readinto(self, buffer):
        self.connection.settimeout(_remaining(self.deadline))
        size = self.connection.recv_into(buffer)
        self.received += size
        if self.received > _MAX_BODY + _MAX_HEADERS:
            raise _ReadFailure("RESTCONF javobi ruxsat etilgan hajmdan katta.")
        return size


class _ResponseSocket:
    def __init__(self, connection: ssl.SSLSocket, deadline: float):
        self.connection = connection
        self.deadline = deadline

    def makefile(self, *_args, **_kwargs):
        return io.BufferedReader(_DeadlineReader(self.connection, self.deadline))


def _strict_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError
        result[name] = value
    return result


def _invalid_constant(_value):
    raise ValueError


def _read_document(response: http.client.HTTPResponse):
    if sum(len(name) + len(value) for name, value in response.getheaders()) > _MAX_HEADERS:
        raise _ReadFailure("RESTCONF javob sarlavhasi ruxsat etilgan hajmdan katta.")
    if response.status in {401, 403}:
        raise _ReadFailure("RESTCONF manbasi hisobga o‘qish ruxsatini bermadi.", "permission_denied")
    if response.status != 200:
        raise _ReadFailure("RESTCONF manbasi o‘qish uchun yaroqli javob qaytarmadi.")
    if response.headers.get_content_type() != _MEDIA_TYPE or response.getheader("Content-Encoding", "identity").strip().lower() != "identity":
        raise _ReadFailure("RESTCONF manbasi YANG JSON javobini qaytarmadi.")
    lengths = response.headers.get_all("Content-Length", [])
    declared = response.length
    if (lengths and (len(lengths) != 1 or response.chunked or declared is None) or
            (response.getheader("Transfer-Encoding") and not response.chunked)):
        raise _ReadFailure("RESTCONF javobi uzunligini aniqlab bo‘lmadi.")
    if declared is not None and declared > _MAX_BODY:
        raise _ReadFailure("RESTCONF javobi ruxsat etilgan hajmdan katta.")
    payload = response.read(_MAX_BODY + 1)
    if len(payload) > _MAX_BODY:
        raise _ReadFailure("RESTCONF javobi ruxsat etilgan hajmdan katta.")
    if declared is not None and len(payload) != declared:
        raise _ReadFailure("RESTCONF javobi to‘liq olinmadi.")
    try:
        return json.loads(payload.decode("utf-8"), object_pairs_hook=_strict_object, parse_constant=_invalid_constant)
    except (ValueError, RecursionError) as exc:
        raise _ReadFailure("RESTCONF javobidagi JSON yaroqsiz.") from exc


def _get(ip: str, port: int, identity: str, path: str, authorization: str,
         context: ssl.SSLContext, deadline: float, gate: Callable[[], bool]):
    if path not in {_HARDWARE, _ACLS} or not gate():
        raise _ReadFailure("RESTCONF o‘qish amali bajarilmadi.")
    host = f"[{identity}]" if ":" in identity else identity
    if port != 443:
        host = f"{host}:{port}"
    request = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: {_MEDIA_TYPE}\r\n"
               f"Accept-Encoding: identity\r\nAuthorization: Basic {authorization}\r\nConnection: close\r\n\r\n").encode("ascii")
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as raw:
            raw.settimeout(_remaining(deadline))
            source = netsource.source_for(ip)  # SET-03: the operator's chosen source address, if any
            if source is not None:
                raw.bind(source)
            raw.connect((ip, port))
            raw.settimeout(_remaining(deadline))
            with context.wrap_socket(raw, server_hostname=identity) as connection:
                if not gate():
                    raise _ReadFailure("RESTCONF o‘qish amali to‘xtatildi.")
                connection.settimeout(_remaining(deadline))
                connection.sendall(request)
                with http.client.HTTPResponse(_ResponseSocket(connection, deadline)) as response:
                    response.begin()
                    return _read_document(response)
    except ssl.SSLError as exc:
        raise _ReadFailure("RESTCONF TLS ulanishi yoki sertifikati tasdiqlanmadi.", "error") from exc
    except (TimeoutError, OSError) as exc:
        raise _ReadFailure("RESTCONF xizmatidan javob olinmadi.", "unreachable") from exc
    except (http.client.HTTPException, ValueError) as exc:
        raise _ReadFailure("RESTCONF HTTP javobi yaroqsiz.") from exc


def _child(container, name):
    return container.get(name) if isinstance(container, dict) else None


def _matching_chassis(document, model):
    components = _child(_child(document, "ietf-hardware:hardware"), "component")
    if (not isinstance(components, list) or len(components) > _MAX_COMPONENTS or
            any(not isinstance(_child(item, "class"), str) for item in components)):
        return False
    chassis = [item for item in components if item["class"] == "iana-hardware:chassis"]
    return len(chassis) == 1 and chassis[0].get("model-name") == model


def _identity(value, supported):
    if not isinstance(value, str) or len(value) > 80:
        return None
    name = value.removeprefix(_ACL_MODULE + ":")
    return name if name in supported else None


def _label(value, limit, confidential):
    if not isinstance(value, str) or not 1 <= len(value) <= limit or not _LABEL.fullmatch(value):
        return None
    username, password, authorization = confidential
    if value == username or password in value or authorization in value:
        return None
    return value


def _bounded_list(value, limit):
    if not isinstance(value, list):
        return [], True
    return value[:limit], len(value) > limit


def _acl_entries(acl, remaining, confidential):
    rows, partial = _bounded_list(_child(_child(acl, "aces"), "ace"), remaining)
    entries, names = [], set()
    for row in rows:
        name = _label(_child(row, "name"), 64, confidential)
        action = _identity(_child(_child(row, "actions"), "forwarding"), _ACTIONS)
        if not name or not action or name in names:
            partial = True
            continue
        names.add(name)
        entries.append({"name": name, "action": action})
    return entries, partial, len(rows)


def _attachments(points, names, confidential):
    if points is None:
        return [], "not_checked", False
    interfaces, partial = _bounded_list(_child(points, "interface"), _MAX_INTERFACES)
    attachments, interfaces_seen = [], set()
    remaining = _MAX_ATTACHMENTS
    for row in interfaces:
        interface = _label(_child(row, "interface-id"), 96, confidential)
        if not interface or interface in interfaces_seen:
            partial = True
            continue
        interfaces_seen.add(interface)
        for direction in ("ingress", "egress"):
            if direction not in row:
                continue
            sets, truncated = _bounded_list(_child(_child(row[direction], "acl-sets"), "acl-set"), remaining)
            remaining -= len(sets)
            partial |= truncated
            applied = set()
            for item in sets:
                name = _label(_child(item, "name"), 64, confidential)
                if name not in names or name in applied:
                    partial = True
                    continue
                applied.add(name)
                attachments.append({"interface": interface, "direction": direction, "acl": name})
    return attachments, "not_checked" if partial else "observed", partial


def _acl_details(document, confidential):
    container = _child(document, "ietf-access-control-list:acls")
    rows, partial = _bounded_list(_child(container, "acl"), _MAX_ACLS)
    acls, names = [], set()
    remaining = _MAX_ACES
    for row in rows:
        name = _label(_child(row, "name"), 64, confidential)
        acl_type = _identity(_child(row, "type"), _ACL_TYPES)
        if not name or not acl_type or name in names:
            partial = True
            continue
        names.add(name)
        entries, incomplete, consumed = _acl_entries(row, remaining, confidential)
        remaining -= consumed
        partial |= incomplete
        acls.append({"name": name, "type": acl_type, "aces": entries})
    attachments, attachments_status, incomplete = _attachments(_child(container, "attachment-points"), names, confidential)
    return {"acls": acls, "attachments": attachments, "attachmentsStatus": attachments_status,
            "partial": partial or incomplete}


def _blocked(reason, outcome="not_checked"):
    return {"checks": [check(*_HARDWARE_CHECK, outcome, reason=reason),
                       check(*_ACL_CHECK, "not_checked", reason="Tasdiqlangan shassi modeli olinmadi.")],
            "findings": [], "inventory": {}, "limitations": [reason, _LIMITATION]}


def collect_restconf(ip: str, credential: dict, timeout: float = 15.0,
                     gate: Callable[[], bool] = lambda: True) -> dict:
    """Collect only configured, scope-pinned ACL metadata after exact model confirmation."""
    target = single_target_ip(ip) if isinstance(ip, str) else None
    scope = single_target_ip(credential.get("scope") or credential.get("scopes"))
    if not target or target != scope or credential.get("kind") != "restconf" or credential.get("domainAdmin"):
        return _blocked("RESTCONF hisobi bitta aniq IP manziliga bog‘lanishi kerak.")
    if credential.get("transport", "https") != "https":
        return _blocked("RESTCONF uchun tekshirilgan HTTPS talab qilinadi.")
    model = expected_model(credential.get("expectedModel"))
    name = credential.get("expectedHostname")
    identity = target if name in (None, "") else certificate_name(name)
    ca = credential.get("caCertPath")
    ca_path = None if ca in (None, "") else local_ca_path(ca)
    port = credential.get("port")
    port = 443 if port is None else port
    if not model or not identity or (ca not in (None, "") and not ca_path) or type(port) is not int or not 1 <= port <= 65535:
        return _blocked("RESTCONF modeli, TLS nomi, mahalliy CA fayli yoki porti yaroqsiz.")
    username, password = credential.get("username"), credential.get("password")
    if (not isinstance(username, str) or not 1 <= len(username) <= 256 or not username.isprintable() or ":" in username or
            not isinstance(password, str) or not 1 <= len(password) <= 4096 or not password.isprintable() or
            password in model or username == model):
        return _blocked("RESTCONF hisobining foydalanuvchi nomi yoki paroli yaroqsiz.")
    try:
        duration = float(timeout)
        if not math.isfinite(duration) or duration <= 0:
            raise ValueError
        if not gate():
            return _blocked("RESTCONF tekshiruvi boshlanishidan oldin to‘xtatildi.")
        context = ssl.create_default_context(cafile=ca_path)
    except (TypeError, ValueError, OSError):
        return _blocked("RESTCONF kutish vaqti yoki TLS ishonchli CA fayli yaroqsiz.")
    authorization = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    deadline = time.monotonic() + min(duration, 60)
    try:
        hardware = _get(target, port, identity, _HARDWARE, authorization, context, deadline, gate)
        if not _matching_chassis(hardware, model):
            return _blocked("Javobdagi yagona shassi modeli hisobda ko‘rsatilgan model bilan tasdiqlanmadi.")
    except _ReadFailure as exc:
        return _blocked(str(exc), exc.outcome)
    model_proof = evidence("restconf_hardware", target, {"model": model})
    result = {"checks": [check(*_HARDWARE_CHECK, "observed", model_proof)], "findings": [],
              "inventory": {"model": model}, "limitations": [_LIMITATION]}
    try:
        document = _get(target, port, identity, _ACLS, authorization, context, deadline, gate)
        details = _acl_details(document, (username, password, authorization))
        if not details["acls"]:
            raise _ReadFailure("RESTCONF javobida yaroqli ACL yozuvi olinmadi.")
        proof = evidence("restconf_acl", target, details)
        partial = details["partial"]
        reason = "ACL metama’lumotlarining faqat yaroqli qismi qayd etildi." if partial else ""
        result["checks"].append(check(*_ACL_CHECK, "not_checked" if partial else "observed", proof, reason))
        if details["attachmentsStatus"] == "not_checked":
            result["limitations"].append("ACL bog‘lanish yo‘nalishlari to‘liq tasdiqlanmadi.")
    except _ReadFailure as exc:
        result["checks"].append(check(*_ACL_CHECK, exc.outcome, reason=str(exc)))
        result["limitations"].append(str(exc))
    return result
