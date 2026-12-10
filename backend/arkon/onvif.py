"""Read-only ONVIF over verified, IP-pinned HTTPS.

The base read is five Device Management Get operations. ``extended=True`` adds the read-only service queries of
``onvif_services`` (accounts without passwords, services, media profiles and stream addresses, recording and
receiver state). No discovery broadcasts, XAddr to another host, video, PTZ, configuration, Basic auth or
TLS-validation bypass: a reported service address is used only as a path on the already approved endpoint, and
only when it names the audited host.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import io
import ipaddress
import os
import re
import socket
import ssl
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Callable
from urllib.request import parse_http_list, parse_keqv_list

from .network import check, clean_text, evidence, finding
from .onvif_services import (BY_NAME, TDS, TOKEN, TT, SERVICE_NAMESPACES, capability_endpoints,  # TT, TDS: namespaces other modules read from here
                             children_of as _children, safe_url as _safe_url, text_of as _text)
from .scope import address_in_scope
from . import netsource

SOAP = "http://www.w3.org/2003/05/soap-envelope"
WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
WSU = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
PASSWORD_DIGEST = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
BASE64_BINARY = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary"
OPERATIONS = (
    ("GetDeviceInformation", "ONVIF-DEVICE", "ONVIF qurilma inventari"),
    ("GetSystemDateAndTime", "ONVIF-TIME", "ONVIF tizim vaqti"),
    ("GetNetworkProtocols", "ONVIF-PROTOCOLS", "ONVIF tarmoq protokollari"),
    ("GetNTP", "ONVIF-NTP", "ONVIF NTP sozlamasi"),
    ("GetCapabilities", "ONVIF-CAPABILITIES", "ONVIF imkoniyatlari"),
)
MAX_RESPONSE = 256 * 1024


class ProtocolError(ValueError):
    """A controlled explanation that contains no untrusted response payload."""


class UnsupportedOperation(ProtocolError):
    """The device answered with a SOAP fault that says it does not implement the operation."""


class HttpDenied(PermissionError):
    """The HTTP layer refused the credentials (401/403), not a SOAP NotAuthorized fault about one operation."""


class RequestBudget(RuntimeError):
    """The per-device request limit was reached; nothing more is sent."""


MAX_REQUESTS = 80
_ENDPOINT_PATH = re.compile(r"/onvif/[A-Za-z0-9/_\-.]{1,150}", re.IGNORECASE)


def _empty(reason: str, outcome="not_checked") -> dict:
    return {"checks": [check("ONVIF-CONNECT", "ONVIF HTTPS", outcome, reason=reason)],
            "findings": [], "inventory": {}, "limitations": [reason]}


def _envelope(operation: str, username: str, password: str, params: dict | None = None) -> bytes:
    extended = BY_NAME.get(operation)
    if operation not in {item[0] for item in OPERATIONS} and extended is None:
        raise ProtocolError("ONVIF operation allowlist rad etdi.")
    for value in (params or {}).values():
        if not isinstance(value, str) or not TOKEN.fullmatch(value):
            raise ProtocolError("ONVIF so‘rov belgisi yaroqsiz.")
    envelope = ET.Element(f"{{{SOAP}}}Envelope")
    header = ET.SubElement(envelope, f"{{{SOAP}}}Header")
    security = ET.SubElement(header, f"{{{WSSE}}}Security", {f"{{{SOAP}}}mustUnderstand": "true"})
    token = ET.SubElement(security, f"{{{WSSE}}}UsernameToken")
    ET.SubElement(token, f"{{{WSSE}}}Username").text = username
    nonce = os.urandom(16)
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # ONVIF/WS-UsernameToken requires this SHA-1 digest construction. Transport
    # is separately protected by verified TLS; no plaintext password is sent.
    digest = base64.b64encode(hashlib.sha1(nonce + created.encode() + password.encode("utf-8")).digest()).decode()
    ET.SubElement(token, f"{{{WSSE}}}Password", {"Type": PASSWORD_DIGEST}).text = digest
    ET.SubElement(token, f"{{{WSSE}}}Nonce", {"EncodingType": BASE64_BINARY}).text = base64.b64encode(nonce).decode()
    ET.SubElement(token, f"{{{WSU}}}Created").text = created
    body = ET.SubElement(envelope, f"{{{SOAP}}}Body")
    namespace = SERVICE_NAMESPACES[extended.service] if extended else TDS
    action = ET.SubElement(body, f"{{{namespace}}}{operation}")
    if operation == "GetCapabilities":
        ET.SubElement(action, f"{{{TDS}}}Category").text = "All"
    elif extended is not None and extended.request is not None:
        extended.request(action, params or {})
    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


def _namespace(operation: str) -> str:
    extended = BY_NAME.get(operation)
    return SERVICE_NAMESPACES[extended.service] if extended else TDS


class _DeadlineReader(io.RawIOBase):
    def __init__(self, connection: socket.socket, deadline: float):
        self.connection, self.deadline = connection, deadline

    def readable(self):
        return True

    def readinto(self, buffer):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("ONVIF javob vaqti tugadi.")
        self.connection.settimeout(remaining)
        return self.connection.recv_into(buffer)


class _ResponseSocket:
    def __init__(self, connection: socket.socket, deadline: float):
        self.connection, self.deadline = connection, deadline

    def makefile(self, *_args, **_kwargs):
        return io.BufferedReader(_DeadlineReader(self.connection, self.deadline), buffer_size=8192)


def _post(ip: str, port: int, identity: str, path: str, operation: str, body: bytes,
          context: ssl.SSLContext, timeout: float, authorization: str | None = None):
    """One HTTPS POST. DNS, redirects and application-defined URLs are unused.

    Returns the status, the authentication challenges, the body and what the verified handshake showed
    (protocol, cipher and the certificate the server presented)."""
    deadline = time.monotonic() + timeout
    host = f"[{identity}]" if ":" in identity else identity
    if port != 443:
        host += f":{port}"
    headers = [f"POST {path} HTTP/1.1", f"Host: {host}", "User-Agent: ARKON-Audit/2.0",
        f'Content-Type: application/soap+xml; charset=utf-8; action="{_namespace(operation)}/{operation}"',
        "Accept: application/soap+xml, text/xml", "Accept-Encoding: identity", "Connection: close",
        f"Content-Length: {len(body)}"]
    if authorization:
        headers.append("Authorization: " + authorization)
    request = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body
    with netsource.create_connection((ip, port), timeout=timeout) as raw:
        raw.settimeout(max(.01, deadline - time.monotonic()))
        with context.wrap_socket(raw, server_hostname=identity) as connection:
            connection.settimeout(max(.01, deadline - time.monotonic()))
            handshake = {"protocol": connection.version(), "cipher": (connection.cipher() or (None,))[0],
                         "certificate": connection.getpeercert(binary_form=True)}
            connection.sendall(request)  # Sent only after certificate/name validation.
            response = http.client.HTTPResponse(_ResponseSocket(connection, deadline))
            try:
                response.begin()
                headers = response.getheaders()
                if sum(len(name) + len(value) for name, value in headers) > 32768:
                    raise ProtocolError("ONVIF HTTP sarlavhasi 32 KiB chegarasidan oshdi.")
                if response.length is not None and response.length > MAX_RESPONSE:
                    raise ProtocolError("ONVIF javobi 256 KiB chegarasidan oshdi.")
                response_body = response.read(MAX_RESPONSE + 1)
                if len(response_body) > MAX_RESPONSE:
                    raise ProtocolError("ONVIF javobi 256 KiB chegarasidan oshdi.")
                challenges = [value for name, value in headers if name.lower() == "www-authenticate"]
                return response.status, challenges, response_body, handshake
            finally:
                response.close()


def _digest_header(challenges: list[str], username: str, password: str, path: str) -> str | None:
    challenge = next((item[7:] for item in challenges if item.lower().startswith("digest ")), None)
    if challenge is None:
        return None
    values = {key.lower(): value for key, value in parse_keqv_list(parse_http_list(challenge)).items()}
    nonce, realm = values.get("nonce"), values.get("realm")
    algorithm = values.get("algorithm", "MD5").upper()
    qops = [item.strip() for item in values.get("qop", "").split(",") if item.strip()]
    if not nonce or realm is None or (qops and "auth" not in qops) or algorithm not in {"MD5", "MD5-SESS", "SHA-256", "SHA-256-SESS"}:
        return None
    digest_algorithm = "sha256" if algorithm.startswith("SHA-256") else "md5"
    def digest(value):
        return hashlib.new(digest_algorithm, value.encode("utf-8")).hexdigest()
    def quoted(value):
        if len(value) > 2048 or any(ord(char) < 32 or ord(char) > 126 for char in value):
            raise ProtocolError("HTTP Digest maydoni qo‘llanmaydi.")
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    cnonce, nc = os.urandom(16).hex(), "00000001"
    a1 = digest(f"{username}:{realm}:{password}")
    if algorithm.endswith("-SESS"):
        a1 = digest(f"{a1}:{nonce}:{cnonce}")
    a2 = digest(f"POST:{path}")
    response = digest(f"{a1}:{nonce}:{nc}:{cnonce}:auth:{a2}" if qops else f"{a1}:{nonce}:{a2}")
    parts = [f"username={quoted(username)}", f"realm={quoted(realm)}", f"nonce={quoted(nonce)}",
             f"uri={quoted(path)}", f"response={quoted(response)}", f"algorithm={algorithm}"]
    if qops:
        parts += ["qop=auth", f"nc={nc}", f"cnonce={quoted(cnonce)}"]
    elif algorithm.endswith("-SESS"):
        parts += [f"cnonce={quoted(cnonce)}"]
    if values.get("opaque"):
        parts += [f"opaque={quoted(values['opaque'])}"]
    return "Digest " + ", ".join(parts)


def _parse_response(blob: bytes, operation: str, namespace: str = TDS):
    text = blob.decode("utf-8-sig", errors="strict")
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ProtocolError("ONVIF javobida DTD/entity taqiqlangan.")
    root = ET.fromstring(text)
    if sum(1 for _node in root.iter()) > 5000:
        raise ProtocolError("ONVIF XML tugunlari chegaradan oshdi.")
    fault = root.find(f".//{{{SOAP}}}Fault")
    if fault is not None:
        codes = [element.text or "" for element in fault.iter() if element.tag.rsplit("}", 1)[-1] == "Value"]
        if any("NotAuthorized" in value for value in codes):
            raise PermissionError("ONVIF autentifikatsiyasi/ruxsati rad etildi; qurilma vaqtini ham tekshiring.")
        if any("ActionNotSupported" in value for value in codes):
            raise UnsupportedOperation("Qurilma bu ONVIF amalini qo‘llamasligini bildirdi (ActionNotSupported).")
        raise ProtocolError("ONVIF SOAP Fault qaytardi; operation qo‘llanmasligi mumkin.")
    result = root.find(f".//{{{namespace}}}{operation}Response")
    if result is None:
        raise ProtocolError("Kutilgan ONVIF response elementi topilmadi.")
    return result


def _extract(operation: str, response, context: dict | None = None) -> dict:
    if operation == "GetDeviceInformation":
        return {key: _text(response, key) for key in ("Manufacturer", "Model", "FirmwareVersion", "SerialNumber", "HardwareId")}
    if operation == "GetSystemDateAndTime":
        result = {"DateTimeType": _text(response, "DateTimeType"), "DaylightSavings": _text(response, "DaylightSavings")}
        dates = _children(response, "UTCDateTime")
        if dates:
            fields = {name: int(_text(dates[0], name)) for name in ("Year", "Month", "Day", "Hour", "Minute", "Second")}
            timestamp = datetime(fields["Year"], fields["Month"], fields["Day"], fields["Hour"], fields["Minute"], fields["Second"], tzinfo=timezone.utc)
            result["UTCDateTime"] = timestamp.isoformat()
            result["differenceFromAuditHostSeconds"] = round((datetime.now(timezone.utc) - timestamp).total_seconds())
        return result
    if operation == "GetNetworkProtocols":
        rows = _children(response, "NetworkProtocols")
        protocols = []
        for item in rows[:32]:
            enabled = _text(item, "Enabled").strip().lower()
            # ``enabledReadable`` tells "the device said it is off" from "the value is missing or not a boolean".
            protocols.append({"name": _text(item, "Name"), "enabled": enabled in {"true", "1"}, "enabledReadable": enabled in {"true", "1", "false", "0"},
                              "ports": [int(child.text) for child in _children(item, "Port") if child.text and child.text.isdigit()][:16]})
        return {"protocols": protocols, "protocolCount": len(rows), "truncated": len(rows) > 32}
    if operation == "GetNTP":
        hosts = []
        for kind in ("NTPFromDHCP", "NTPManual"):
            for item in _children(response, kind)[:16]:
                hosts.append({"source": kind, "type": _text(item, "Type"),
                    "value": _text(item, "IPv4Address") or _text(item, "IPv6Address") or _text(item, "DNSname")})
        return {"fromDHCP": _text(response, "FromDHCP").lower() in {"true", "1"}, "servers": hosts, "serversContacted": False}
    if operation == "GetCapabilities":
        caps = _children(response, "Capabilities")
        return {"categories": [child.tag.rsplit("}", 1)[-1] for item in caps for child in item][:32],
                "reportedXAddrs": [_safe_url(child.text or "") for child in _children(response, "XAddr")][:32],
                "services": capability_endpoints(response), "xAddrsFollowed": False}
    extended = BY_NAME.get(operation)
    if extended is not None:
        return extended.extract(response, context or {})
    raise ProtocolError("Operation ruxsat etilmagan.")


class _Reader:
    """Runs allowlisted read operations at one approved endpoint, counting every request that leaves."""

    def __init__(self, ip, port, identity, context, username, password, gate, deadline):
        self.ip, self.port, self.identity, self.context = ip, port, identity, context
        self._username, self._password = username, password
        self.gate, self.deadline = gate, deadline
        self.requests = 0
        self.handshake: dict | None = None

    def run(self, operation: str, path: str, params: dict | None = None) -> tuple[dict, str]:
        body = _envelope(operation, self._username, self._password, params)
        namespace = _namespace(operation)
        authentication = "WSSE PasswordDigest"
        status, challenges, blob = self._send(operation, path, body, None)
        if status == 401:
            authorization = _digest_header(challenges, self._username, self._password, path)
            if not authorization:
                raise HttpDenied("ONVIF serveri qo‘llanadigan HTTP Digest/WSSE autentifikatsiyasini qabul qilmadi.")
            if not self.gate() or time.monotonic() >= self.deadline:
                raise TimeoutError
            status, _challenges, blob = self._send(operation, path, body, authorization)
            authentication = "HTTP Digest + WSSE PasswordDigest"
        if status in (401, 403):
            raise HttpDenied("ONVIF autentifikatsiyasi yoki read ruxsati rad etildi.")
        if 300 <= status < 400:
            raise ProtocolError("ONVIF redirect kuzatilmadi; target scope o‘zgartirilmadi.")
        if status not in (200, 500):
            raise ProtocolError(f"ONVIF HTTP {status}; operation bajarilmadi.")
        response = _parse_response(blob, operation, namespace)
        return _extract(operation, response, {"audited": {self.ip, self.identity}, **(params or {})}), authentication

    def _send(self, operation, path, body, authorization):
        if self.requests >= MAX_REQUESTS:
            raise RequestBudget("ONVIF so‘rovlari soni chegarasiga yetildi.")
        self.requests += 1
        timeout = min(4.0, max(.01, self.deadline - time.monotonic()))
        status, challenges, blob, handshake = _post(self.ip, self.port, self.identity, path, operation, body, self.context, timeout, authorization)
        if self.handshake is None:
            self.handshake = handshake
        return status, challenges, blob


def _prepare(ip, credential):
    """Validate the target and the approved endpoint. Returns (error result, None) or (None, parameters)."""
    try:
        ip = str(ipaddress.ip_address(ip))
        port = int(credential.get("port") or 443)
        if not 1 <= port <= 65535 or isinstance(credential.get("port"), bool):
            raise ValueError
    except (ValueError, TypeError):
        return _empty("ONVIF target IP yoki HTTPS port noto‘g‘ri."), None
    if not address_in_scope(ip, credential.get("scope") or credential.get("scopes") or []):
        return _empty("ONVIF hisobi target scope uchun ruxsat bermaydi.", "not_applicable"), None
    if credential.get("domainAdmin"):
        return _empty("Domain Admin hisobi ONVIF endpoint uchun ishlatilmaydi.", "not_applicable"), None
    if not credential.get("username") or not credential.get("password"):
        return _empty("ONVIF username va password talab qilinadi."), None
    if credential.get("transport", "https").lower() not in {"https", "tls"}:
        return _empty("ONVIF hisobi faqat tekshirilgan HTTPS orqali ishlatiladi."), None
    identity = str(credential.get("expectedHostname") or ip)
    if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", identity) or any(value in identity for value in ("..", "--")):
        return _empty("TLS expectedHostname noto‘g‘ri."), None
    path = str(credential.get("deviceServicePath") or "/onvif/device_service")
    if not re.fullmatch(r"/[A-Za-z0-9/_\-.]{1,200}", path) or ".." in path or path.startswith("//"):
        return _empty("ONVIF deviceServicePath lokal absolute path bo‘lishi kerak; URL/query mumkin emas."), None
    try:
        context = ssl.create_default_context(cafile=credential.get("caFile") or credential.get("caCertPath") or None)
    except (OSError, ssl.SSLError):
        return _empty("ONVIF ishonchli CA fayli o‘qilmadi.", "error"), None
    return None, (ip, port, identity, path, context)


def _outcome(error: BaseException) -> tuple[str, str]:
    """The outcome and a controlled reason for a failed read. Payloads, nonces and headers are never included."""
    if isinstance(error, ssl.SSLCertVerificationError):
        return "error", "ONVIF TLS sertifikati/nomi tasdiqlanmadi. Hisob ma’lumoti yuborilmadi; ishonchli CA va expectedHostname ni tekshiring."
    if isinstance(error, PermissionError):
        return "permission_denied", clean_text(error)
    if isinstance(error, (OSError, TimeoutError)):
        return "unreachable", "ONVIF HTTPS ulanishi yoki javob vaqti cheklangan."
    return "error", clean_text(error) if isinstance(error, ProtocolError) else "ONVIF javobini xavfsiz tahlil qilish imkonsiz."


def collect_onvif(ip: str, credential: dict, timeout: float = 15.0,
                  gate: Callable[[], bool] = lambda: True, extended: bool = False) -> dict:
    failure, prepared = _prepare(ip, credential)
    if failure is not None:
        return failure
    ip, port, identity, path, context = prepared
    result = {"checks": [], "findings": [], "inventory": {"onvif": {}}, "limitations": []}
    started = time.monotonic()
    deadline = started + max(.2, min(60, float(timeout)))
    reader = _Reader(ip, port, identity, context, str(credential["username"]), str(credential["password"]), gate, deadline)
    blocked = None
    for operation, identifier, title in OPERATIONS:
        if blocked or not gate() or time.monotonic() >= deadline:
            result["checks"].append(check(identifier, title, "not_checked", reason=blocked or "Audit to‘xtatilgan yoki collector vaqti tugagan."))
            continue
        try:
            data, authentication = reader.run(operation, path)
            proof = evidence("onvif_https_read_only", f"{ip}:{port}{path}",
                {"operation": operation, "tlsVerified": True, "expectedIdentity": identity,
                 "authentication": authentication, "response": data, "redirectFollowed": False})
            result["checks"].append(check(identifier, title, "observed", proof))
            result["inventory"]["onvif"][operation] = data
            if operation == "GetDeviceInformation":
                result["inventory"]["vendor"] = data.get("Manufacturer") or None
                result["inventory"]["model"] = data.get("Model") or None
                result["inventory"]["firmwareVersion"] = data.get("FirmwareVersion") or None
            if operation == "GetNetworkProtocols" and any(item["name"].upper() == "HTTP" and item["enabled"] for item in data["protocols"]):
                result["findings"].append(finding(ip, port, "ONVIF-HTTP-ENABLED", "ONVIF konfiguratsiyasida HTTP xizmati yoqilgan", "Past", proof,
                    "HTTP xizmatiga ehtiyojni va boshqaruv trafikining HTTPS orqali ishlatilishini tekshiring. Ushbu collector HTTP kanalida hisob yubormaydi."))
            if operation == "GetSystemDateAndTime" and abs(data.get("differenceFromAuditHostSeconds", 0)) > 300:
                result["findings"].append(finding(ip, port, "ONVIF-TIME-DIFFERENCE", "ONVIF qurilma va audit kompyuteri vaqti 5 daqiqadan ko‘p farq qiladi", "Past", proof,
                    "Qurilma va audit kompyuterining vaqt manbalarini tekshiring; qaysi manba xato ekani bu kuzatuvdan aniqlanmaydi."))
        except (ssl.SSLCertVerificationError, PermissionError, OSError, TimeoutError) as error:
            outcome, blocked = _outcome(error)
            result["checks"].append(check(identifier, title, outcome, reason=blocked))
        except (ValueError, ET.ParseError, http.client.HTTPException) as error:
            # Only our controlled explanations are returned; XML payloads,
            # challenge nonces and WSSE headers are never persisted.
            result["checks"].append(check(identifier, title, "error", reason=_outcome(error)[1]))
    if extended:
        from .onvif_extended import collect_extended
        collect_extended(reader, result, ip=ip, port=port, identity=identity, path=path, gate=gate,
                         deadline=started + max(.2, min(60, float(timeout) * 3)), blocked=blocked)
        result["limitations"].append(
            "Faqat o‘qish uchun Get amallari bajariladi (qurilma, vaqt, protokol, NTP, imkoniyat, xizmat, hisob ro‘yxati parolsiz, "
            "media profil va oqim manzili, yozuv va qabul qilgich holati); video/audio oqimi ochilmaydi, PTZ, sozlamani o‘zgartirish, "
            "qayta yuklash va vendor API bajarilmaydi, qurilma qaytargan manzillarga faqat tekshirilayotgan manzil bo‘lsa va o‘sha endpointda murojaat qilinadi.")
    else:
        result["limitations"].append("Faqat beshta Device Management Get amali bajariladi; video/PTZ, vendor API, firmware CVE yoki qaytarilgan XAddr manzillariga ulanish bajarilmaydi.")
    return result
