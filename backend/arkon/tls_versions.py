"""Read-only SSL/TLS protocol version matrix for one explicit, already-open IP:port.

One bounded connection per protocol version. The legacy versions (SSLv2, SSLv3, TLS 1.0
and 1.1) are probed with a minimal hand-built ClientHello, so the result does not depend on
what the audit host's OpenSSL still supports; the reply is read and the connection is
closed. TLS 1.2 and 1.3 are probed with the standard library and serve as the control that
proves the server speaks TLS. No application data, credential or certificate decision is
involved, and nothing here ever turns an unknown answer into a refusal.
"""
from __future__ import annotations

import os
import re
import socket
import ssl
import struct
import time
from typing import Callable

from . import netsource

ACCEPTED, REFUSED, NOT_TLS, UNKNOWN, UNTESTABLE = "accepted", "refused", "not_tls", "unknown", "untestable"
LEGACY = ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")
MODERN = ("TLSv1.2", "TLSv1.3")
PROTOCOLS = LEGACY + MODERN
_WIRE = {"SSLv3": 0x0300, "TLSv1.0": 0x0301, "TLSv1.1": 0x0302}
_NAMES = {0x0002: "SSLv2", 0x0300: "SSLv3", 0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}
# Fatal alerts a server sends when it will not speak the offered version or has no common suite.
_REFUSAL_ALERTS = {40: "handshake_failure", 70: "protocol_version", 71: "insufficient_security", 86: "inappropriate_fallback"}
_ALERT_REASONS = {"TLSV1_ALERT_PROTOCOL_VERSION", "TLSV1_ALERT_INSUFFICIENT_SECURITY", "SSLV3_ALERT_HANDSHAKE_FAILURE",
                  "TLSV1_ALERT_INAPPROPRIATE_FALLBACK", "UNSUPPORTED_PROTOCOL", "WRONG_VERSION_NUMBER_ALERT"}
_LOCAL_REASONS = {"NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE", "NO_SUITABLE_SIGNATURE_ALGORITHM", "INVALID_SSL_VERSION"}
_MAX_REPLY = 4096
# Common legacy suites (RSA, DHE and ECDHE key exchange; AES, 3DES, RC4, CBC): wide enough that a
# legacy-enabled server almost always finds one it supports.
_SUITES = (0xC014, 0xC013, 0xC00A, 0xC009, 0xC012, 0xC008, 0x0039, 0x0038, 0x0033, 0x0032, 0x0016, 0x0013,
           0x0035, 0x002F, 0x000A, 0x0005, 0x0004, 0x0088, 0x0084, 0x0045, 0x0041, 0x0096, 0x00FF)
_SSLV2_SPECS = (b"\x01\x00\x80", b"\x02\x00\x80", b"\x03\x00\x80", b"\x04\x00\x80", b"\x05\x00\x80",
                b"\x06\x00\x40", b"\x07\x00\xc0")


def _result(state: str, detail: str = "", **extra) -> dict:
    return {"result": state, "detail": detail[:120], **extra}


_HOST_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")


def _dns_name(server_name: str | None) -> bytes | None:
    """SNI is sent only for a plain DNS name; never for an address and never for anything else."""
    if not isinstance(server_name, str) or not 0 < len(server_name) <= 253 or not server_name.isascii():
        return None
    labels = server_name.rstrip(".").split(".")
    if not all(_HOST_LABEL.fullmatch(label) for label in labels):
        return None
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in server_name else socket.AF_INET, server_name)
        return None
    except (OSError, ValueError):
        pass
    if all(label.isdigit() for label in labels):
        return None  # a dotted number is an address, not a name
    return server_name.rstrip(".").encode("ascii")


def client_hello(version: int, server_name: str | None = None, *, random: bytes | None = None) -> bytes:
    """A minimal TLS/SSL 3.x ClientHello offering exactly one maximum version."""
    body = struct.pack(">H", version) + (random or os.urandom(32)) + b"\x00"
    body += struct.pack(">H", 2 * len(_SUITES)) + b"".join(struct.pack(">H", suite) for suite in _SUITES) + b"\x01\x00"
    if version > 0x0300:
        extensions = b""
        name = _dns_name(server_name)
        if name:
            entry = b"\x00" + struct.pack(">H", len(name)) + name
            extensions += struct.pack(">HH", 0x0000, len(entry) + 2) + struct.pack(">H", len(entry)) + entry
        groups = struct.pack(">HHH", 23, 24, 25)
        extensions += struct.pack(">HH", 0x000A, len(groups) + 2) + struct.pack(">H", len(groups)) + groups
        extensions += struct.pack(">HH", 0x000B, 2) + b"\x01\x00"
        extensions += struct.pack(">HH", 0xFF01, 1) + b"\x00"
        body += struct.pack(">H", len(extensions)) + extensions
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16" + struct.pack(">H", 0x0300 if version == 0x0300 else 0x0301) + struct.pack(">H", len(handshake)) + handshake


def sslv2_hello(*, challenge: bytes | None = None) -> bytes:
    specs = b"".join(_SSLV2_SPECS)
    challenge = challenge or os.urandom(16)
    message = b"\x01" + struct.pack(">HHHH", 0x0002, len(specs), 0, len(challenge)) + specs + challenge
    return struct.pack(">H", 0x8000 | len(message)) + message


def classify_reply(protocol: str, data: bytes, *, closed: bool, timed_out: bool = False) -> dict:
    """Interpret the first bytes a server returned to a hand-built hello. Pure function.

    A connection closed without any answer is counted as a refusal, as common TLS scanners do, but it is
    marked ``silent``: no alert or lower-version hello proves it, and a firewall can close the connection
    just the same. The verdict only passes together with a working modern control handshake and says so.
    """
    if not data:
        if timed_out:
            return _result(UNKNOWN, "javob vaqti tugadi")
        return _result(REFUSED, "server ulanishni javobsiz yopdi", silent=True) if closed else _result(UNKNOWN, "javob olinmadi")
    if data[:5] == b"HTTP/" or 0x20 <= data[0] < 0x80 or data[0] in (0x09, 0x0A, 0x0D):
        return _result(NOT_TLS, "javob TLS protokoli emas")
    if protocol == "SSLv2":
        if data[0] & 0x80 and len(data) >= 3:
            return (_result(ACCEPTED, "SSLv2 ServerHello olindi") if data[2] == 4
                    else _result(REFUSED, "SSLv2 xato xabari") if data[2] == 0
                    else _result(UNKNOWN, f"SSLv2 xabar turi {data[2]}"))
        if data[0] == 0x15 and len(data) >= 7 and data[1] == 3:
            description = data[6]
            if description in _REFUSAL_ALERTS:
                return _result(REFUSED, "server " + _REFUSAL_ALERTS[description] + " ogohlantirishi bilan rad etdi", tlsAlert=description)
            return _result(UNKNOWN, f"ogohlantirish kodi {description}", tlsAlert=description)
        return _result(UNKNOWN, "SSLv2 javobi noaniq")
    if data[0] == 0x15:
        if len(data) < 7 or data[1] != 3:
            return _result(UNKNOWN, "ogohlantirish yozuvi to‘liq emas")
        description = data[6]
        if description in _REFUSAL_ALERTS:
            return _result(REFUSED, "server " + _REFUSAL_ALERTS[description] + " ogohlantirishi bilan rad etdi", tlsAlert=description)
        return _result(UNKNOWN, f"ogohlantirish kodi {description}", tlsAlert=description)
    if data[0] == 0x16:
        if len(data) < 11 or data[1] != 3 or data[5] != 2:
            return _result(UNKNOWN, "ServerHello to‘liq emas")
        version = struct.unpack(">H", data[9:11])[0]
        requested = _WIRE[protocol]
        if version == requested:
            return _result(ACCEPTED, protocol + " ServerHello olindi", negotiated=protocol)
        if version < requested and version in _NAMES:
            return _result(REFUSED, "server " + _NAMES[version] + " bilan javob berdi", negotiated=_NAMES[version])
        return _result(UNKNOWN, f"kutilmagan server versiyasi 0x{version:04x}")
    return _result(UNKNOWN, "javob noaniq")


def _read_reply(connection: socket.socket, deadline: float) -> tuple[bytes, bool, bool]:
    data, closed, timed_out = bytearray(), False, False
    while len(data) < _MAX_REPLY:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        connection.settimeout(remaining)
        try:
            chunk = connection.recv(_MAX_REPLY - len(data))
        except (socket.timeout, TimeoutError):
            timed_out = True
            break
        except OSError:
            closed = True
            break
        if not chunk:
            closed = True
            break
        data.extend(chunk)
        if data[:1] == b"\x15" and len(data) >= 7:
            break
        if data[:1] == b"\x16" and len(data) >= 11:
            break
        if data[:1] and data[0] & 0x80 and len(data) >= 3:
            break
        if data[:1] and data[0] not in (0x15, 0x16) and not data[0] & 0x80:
            break
    return bytes(data), closed, timed_out


def _raw_probe(ip: str, port: int, protocol: str, timeout: float, server_name: str | None) -> dict:
    hello = sslv2_hello() if protocol == "SSLv2" else client_hello(_WIRE[protocol], server_name)
    try:
        with netsource.create_connection((ip, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            connection.sendall(hello)
            data, closed, timed_out = _read_reply(connection, time.monotonic() + timeout)
    except (socket.timeout, TimeoutError):
        return _result(UNKNOWN, "ulanish vaqti tugadi")
    except ConnectionRefusedError:
        return _result(UNKNOWN, "port ulanishni rad etdi")
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return _result(REFUSED, "server ulanishni uzdi", silent=True)
    except OSError as error:
        return _result(UNKNOWN, "ulanish xatosi: " + str(error.errno))
    return classify_reply(protocol, data, closed=closed, timed_out=timed_out)


def _modern_probe(ip: str, port: int, protocol: str, timeout: float, server_name: str | None) -> dict:
    supported = {"TLSv1.2": getattr(ssl, "HAS_TLSv1_2", False), "TLSv1.3": getattr(ssl, "HAS_TLSv1_3", False)}[protocol]
    if not supported:
        return _result(UNTESTABLE, "audit kompyuteridagi OpenSSL bu versiyani qo‘llamaydi")
    version = {"TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3}[protocol]
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = context.maximum_version = version
    except (ValueError, ssl.SSLError):
        return _result(UNTESTABLE, "audit kompyuteri bu versiyani sozlay olmadi")
    name = _dns_name(server_name)
    sni = name.decode("ascii") if name else None
    try:
        with netsource.create_connection((ip, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=sni) as secure:
                cipher = secure.cipher()
                return _result(ACCEPTED, protocol + " qo‘l siqish yakunlandi", negotiated=secure.version(),
                               cipher=cipher[0] if cipher else None)
    except ssl.SSLError as error:
        reason = str(getattr(error, "reason", "") or "").upper()
        text = str(error).upper()
        if reason in _LOCAL_REASONS:
            return _result(UNTESTABLE, "audit kompyuteridagi OpenSSL sinovni bajara olmadi")
        if isinstance(error, ssl.SSLEOFError) or "EOF" in text:
            return _result(REFUSED, "server qo‘l siqishni uzdi")
        if reason in _ALERT_REASONS or reason.endswith("ALERT_PROTOCOL_VERSION") or "ALERT_HANDSHAKE_FAILURE" in reason:
            return _result(REFUSED, "server " + protocol + " ni rad etdi")
        if reason in {"WRONG_VERSION_NUMBER", "RECORD_LAYER_FAILURE", "HTTP_REQUEST", "HTTPS_PROXY_REQUEST"}:
            return _result(NOT_TLS, "javob TLS protokoli emas")
        return _result(UNKNOWN, "qo‘l siqish xatosi: " + (reason or "noma’lum")[:60])
    except (socket.timeout, TimeoutError):
        return _result(UNKNOWN, "ulanish vaqti tugadi")
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return _result(REFUSED, "server ulanishni uzdi")
    except OSError as error:
        return _result(UNKNOWN, "ulanish xatosi: " + str(error.errno))


def probe_protocols(ip: str, port: int, timeout: float, gate: Callable[[], bool] | None = None,
                    server_name: str | None = None) -> dict:
    """Probe every protocol once. Stops cleanly (``complete`` false) when the audit is stopped."""
    gate = gate or (lambda: True)
    versions, complete = {}, True
    for protocol in (*MODERN[::-1], *LEGACY[::-1]):
        if not gate():
            complete = False
            break
        probe = _modern_probe if protocol in MODERN else _raw_probe
        versions[protocol] = probe(ip, port, protocol, timeout, server_name)
    for protocol in PROTOCOLS:
        versions.setdefault(protocol, _result(UNKNOWN, "audit to‘xtatilgani sababli sinalmadi"))
    spoke = any(item["result"] == ACCEPTED or (item["result"] == REFUSED and ("tlsAlert" in item or "negotiated" in item))
                for item in versions.values())
    return {"versions": {name: versions[name] for name in PROTOCOLS}, "tlsDetected": spoke, "complete": complete,
            "method": "tls_version_matrix", "applicationDataSent": False,
            "legacyProbe": "ClientHello", "modernProbe": "standart ssl moduli"}


def verdict(matrix: dict) -> dict:
    """Deterministic outcome for the matrix: finding, pass, not_applicable or not_checked."""
    versions = matrix.get("versions") if isinstance(matrix, dict) else None
    if not isinstance(versions, dict) or set(versions) != set(PROTOCOLS) or any(
            not isinstance(item, dict) or item.get("result") not in {ACCEPTED, REFUSED, NOT_TLS, UNKNOWN, UNTESTABLE}
            for item in versions.values()):
        return {"outcome": "not_checked", "legacyAccepted": [], "reason": "Protokol jadvali to‘liq emas yoki yaroqsiz."}
    accepted = [name for name in LEGACY if versions[name]["result"] == ACCEPTED]
    if accepted:
        return {"outcome": "finding", "legacyAccepted": accepted, "reason": "Server eskirgan " + ", ".join(accepted) + " qo‘l siqishini qabul qildi."}
    if all(item["result"] == NOT_TLS for item in versions.values()):
        return {"outcome": "not_applicable", "legacyAccepted": [], "reason": "Port TLS protokoli bilan javob bermadi."}
    unsettled = [name for name in LEGACY if versions[name]["result"] != REFUSED]
    control = [name for name in MODERN if versions[name]["result"] == ACCEPTED]
    if unsettled or not control or not matrix.get("tlsDetected") or matrix.get("complete") is not True:
        parts = []
        if unsettled:
            parts.append("aniq rad etilmagan versiyalar: " + ", ".join(
                f"{name} ({'sinab bo‘lmadi' if versions[name]['result'] == UNTESTABLE else 'javob noaniq'})" for name in unsettled))
        if not control:
            parts.append("TLS 1.2/1.3 nazorat qo‘l siqishi bajarilmadi")
        if matrix.get("complete") is not True:
            parts.append("sinov to‘liq bajarilmadi")
        return {"outcome": "not_checked", "legacyAccepted": [], "reason": "Eskirgan versiyalar rad etilgani isbotlanmadi: " + "; ".join(parts) + "."}
    reason = "SSLv2, SSLv3, TLS 1.0 va TLS 1.1 rad etildi; " + ", ".join(control) + " qabul qilindi."
    silent = [name for name in LEGACY if versions[name].get("silent") is True]
    if silent:
        reason += (" " + ", ".join(silent) + " uchun server ogohlantirishsiz ulanishni yopdi; bu rad etish deb hisoblandi, "
                   "ammo xavfsizlik devori ham shunday qilishi mumkin.")
    return {"outcome": "pass", "legacyAccepted": [], "reason": reason}
