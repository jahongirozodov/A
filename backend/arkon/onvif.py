"""Read-only ONVIF Device Management over verified, IP-pinned HTTPS.

Only five Get operations are allowed. No discovery broadcasts, returned XAddr
requests, video, PTZ, configuration, Basic auth or TLS-validation bypass.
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
from urllib.parse import urlsplit, urlunsplit
from urllib.request import parse_http_list, parse_keqv_list

from .network import check, clean_text, evidence, finding
from .scope import address_in_scope

SOAP = "http://www.w3.org/2003/05/soap-envelope"
TDS = "http://www.onvif.org/ver10/device/wsdl"
TT = "http://www.onvif.org/ver10/schema"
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


def _empty(reason: str, outcome="not_checked") -> dict:
    return {"checks": [check("ONVIF-CONNECT", "ONVIF HTTPS", outcome, reason=reason)],
            "findings": [], "inventory": {}, "limitations": [reason]}


def _envelope(operation: str, username: str, password: str) -> bytes:
    if operation not in {item[0] for item in OPERATIONS}:
        raise ProtocolError("ONVIF operation allowlist rad etdi.")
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
    action = ET.SubElement(body, f"{{{TDS}}}{operation}")
    if operation == "GetCapabilities":
        ET.SubElement(action, f"{{{TDS}}}Category").text = "All"
    return ET.tostring(envelope, encoding="utf-8", xml_declaration=True)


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
    """One HTTPS POST. DNS, redirects and application-defined URLs are unused."""
    deadline = time.monotonic() + timeout
    host = f"[{identity}]" if ":" in identity else identity
    if port != 443:
        host += f":{port}"
    headers = [f"POST {path} HTTP/1.1", f"Host: {host}", "User-Agent: ARKON-Audit/2.0",
        f'Content-Type: application/soap+xml; charset=utf-8; action="{TDS}/{operation}"',
        "Accept: application/soap+xml, text/xml", "Accept-Encoding: identity", "Connection: close",
        f"Content-Length: {len(body)}"]
    if authorization:
        headers.append("Authorization: " + authorization)
    request = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body
    with socket.create_connection((ip, port), timeout=timeout) as raw:
        raw.settimeout(max(.01, deadline - time.monotonic()))
        with context.wrap_socket(raw, server_hostname=identity) as connection:
            connection.settimeout(max(.01, deadline - time.monotonic()))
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
                return response.status, challenges, response_body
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


def _parse_response(blob: bytes, operation: str):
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
        raise ProtocolError("ONVIF SOAP Fault qaytardi; operation qo‘llanmasligi mumkin.")
    result = root.find(f".//{{{TDS}}}{operation}Response")
    if result is None:
        raise ProtocolError("Kutilgan ONVIF response elementi topilmadi.")
    return result


def _text(element, name: str, default="") -> str:
    for child in element.iter():
        if child.tag.rsplit("}", 1)[-1] == name:
            return clean_text(child.text or "", 2048)
    return default


def _children(element, name: str):
    return [child for child in element.iter() if child.tag.rsplit("}", 1)[-1] == name]


def _safe_url(value: str) -> str:
    try:
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return "[XAddr saqlanmadi]"
        host = parts.hostname
        if ":" in host:
            host = f"[{host}]"
        if parts.port:
            host += f":{parts.port}"
        return clean_text(urlunsplit((parts.scheme, host, parts.path, "", "")))
    except ValueError:
        return "[XAddr saqlanmadi]"


def _extract(operation: str, response) -> dict:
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
        return {"protocols": [{"name": _text(item, "Name"), "enabled": _text(item, "Enabled").lower() in {"true", "1"},
                 "ports": [int(child.text) for child in _children(item, "Port") if child.text and child.text.isdigit()][:16]}
                for item in _children(response, "NetworkProtocols")[:32]]}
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
                "xAddrsFollowed": False}
    raise ProtocolError("Operation ruxsat etilmagan.")


def collect_onvif(ip: str, credential: dict, timeout: float = 15.0,
                  gate: Callable[[], bool] = lambda: True) -> dict:
    try:
        ip = str(ipaddress.ip_address(ip))
        port = int(credential.get("port") or 443)
        if not 1 <= port <= 65535 or isinstance(credential.get("port"), bool):
            raise ValueError
    except (ValueError, TypeError):
        return _empty("ONVIF target IP yoki HTTPS port noto‘g‘ri.")
    if not address_in_scope(ip, credential.get("scope") or credential.get("scopes") or []):
        return _empty("ONVIF hisobi target scope uchun ruxsat bermaydi.", "not_applicable")
    if credential.get("domainAdmin"):
        return _empty("Domain Admin hisobi ONVIF endpoint uchun ishlatilmaydi.", "not_applicable")
    if not credential.get("username") or not credential.get("password"):
        return _empty("ONVIF username va password talab qilinadi.")
    if credential.get("transport", "https").lower() not in {"https", "tls"}:
        return _empty("ONVIF hisobi faqat tekshirilgan HTTPS orqali ishlatiladi.")
    identity = str(credential.get("expectedHostname") or ip)
    if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", identity) or any(value in identity for value in ("..", "--")):
        return _empty("TLS expectedHostname noto‘g‘ri.")
    path = str(credential.get("deviceServicePath") or "/onvif/device_service")
    if not re.fullmatch(r"/[A-Za-z0-9/_\-.]{1,200}", path) or ".." in path or path.startswith("//"):
        return _empty("ONVIF deviceServicePath lokal absolute path bo‘lishi kerak; URL/query mumkin emas.")
    try:
        context = ssl.create_default_context(cafile=credential.get("caFile") or credential.get("caCertPath") or None)
    except (OSError, ssl.SSLError):
        return _empty("ONVIF ishonchli CA fayli o‘qilmadi.", "error")
    result = {"checks": [], "findings": [], "inventory": {"onvif": {}}, "limitations": []}
    deadline = time.monotonic() + max(.2, min(60, float(timeout)))
    blocked = None
    for operation, identifier, title in OPERATIONS:
        if blocked or not gate() or time.monotonic() >= deadline:
            result["checks"].append(check(identifier, title, "not_checked", reason=blocked or "Audit to‘xtatilgan yoki collector vaqti tugagan."))
            continue
        try:
            body = _envelope(operation, str(credential["username"]), str(credential["password"]))
            request_timeout = min(4.0, max(.01, deadline - time.monotonic()))
            status, challenges, blob = _post(ip, port, identity, path, operation, body, context, request_timeout)
            authentication = "WSSE PasswordDigest"
            if status == 401:
                authorization = _digest_header(challenges, str(credential["username"]), str(credential["password"]), path)
                if not authorization:
                    raise PermissionError("ONVIF serveri qo‘llanadigan HTTP Digest/WSSE autentifikatsiyasini qabul qilmadi.")
                if not gate() or time.monotonic() >= deadline:
                    raise TimeoutError
                status, _challenges, blob = _post(ip, port, identity, path, operation, body, context,
                    min(4.0, max(.01, deadline - time.monotonic())), authorization)
                authentication = "HTTP Digest + WSSE PasswordDigest"
            if status in (401, 403):
                raise PermissionError("ONVIF autentifikatsiyasi yoki read ruxsati rad etildi.")
            if 300 <= status < 400:
                raise ProtocolError("ONVIF redirect kuzatilmadi; target scope o‘zgartirilmadi.")
            if status not in (200, 500):
                raise ProtocolError(f"ONVIF HTTP {status}; operation bajarilmadi.")
            response = _parse_response(blob, operation)
            data = _extract(operation, response)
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
        except ssl.SSLCertVerificationError:
            blocked = "ONVIF TLS sertifikati/nomi tasdiqlanmadi. Hisob ma’lumoti yuborilmadi; ishonchli CA va expectedHostname ni tekshiring."
            result["checks"].append(check(identifier, title, "error", reason=blocked))
        except PermissionError as error:
            blocked = clean_text(error)
            result["checks"].append(check(identifier, title, "permission_denied", reason=blocked))
        except (OSError, TimeoutError):
            blocked = "ONVIF HTTPS ulanishi yoki javob vaqti cheklangan."
            result["checks"].append(check(identifier, title, "unreachable", reason=blocked))
        except (ValueError, ET.ParseError, http.client.HTTPException) as error:
            # Only our controlled explanations are returned; XML payloads,
            # challenge nonces and WSSE headers are never persisted.
            reason = clean_text(error) if isinstance(error, ProtocolError) else "ONVIF javobini xavfsiz tahlil qilish imkonsiz."
            result["checks"].append(check(identifier, title, "error", reason=reason))
    result["limitations"].append("Faqat beshta Device Management Get amali bajariladi; video/PTZ, vendor API, firmware CVE yoki qaytarilgan XAddr manzillariga ulanish bajarilmaydi.")
    return result
