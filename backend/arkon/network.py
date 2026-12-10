"""Read-only, bounded network observations. Port hints are never OS/CVE proof."""
from __future__ import annotations

import errno
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urlsplit, urlunsplit

from .tls_versions import probe_protocols
from .web_http import INVALID_REDIRECT, https_redirect_state, parse_head
from . import netsource

DEFAULT_PORTS = [22, 80, 443, 445, 3389, 5986, 8080, 8443]
PORT_HINTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS/TCP",
              80: "HTTP", 110: "POP3", 135: "MS RPC", 139: "NetBIOS", 143: "IMAP",
              389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 636: "LDAPS",
              993: "IMAPS", 995: "POP3S", 1433: "MS SQL", 3306: "MySQL",
              3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM HTTP",
              5986: "WinRM HTTPS", 8080: "HTTP", 8443: "HTTPS",
              # Printer service names are labels only: no print, IPP or LPD data is ever sent, the connection is opened and closed.
              515: "LPD", 631: "IPP", 9100: "RAW/JetDirect"}
# Only ports whose conventional service is HTTP receive an HTTP request. A raw print or
# control port is never sent HTTP, so web identification stays limited to this fixed list.
HTTP_PORTS = {80, 81, 8000, 8001, 8008, 8080, 8081, 8082, 8090, 8181, 8888, 5985}
HTTPS_PORTS = {443, 444, 4443, 5986, 8443, 9443, 10443}
TLS_PORTS = HTTPS_PORTS | {636, 465, 993, 995}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def stable_id(*parts: object) -> str:
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:20]


def clean_text(value: object, limit: int = 512) -> str:
    return "".join(c for c in str(value) if c.isprintable() or c in "\t").strip()[:limit]


def evidence(method: str, target: str, details: dict, *, source: str = "network") -> dict:
    record = {"method": method, "source": source, "target": target,
              "observedAt": utc_now(), "details": details}
    record["sha256"] = hashlib.sha256(json.dumps(record, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    return record


def check(identifier: str, title: str, outcome: str, proof: dict | None = None,
          reason: str = "") -> dict:
    return {"id": identifier, "title": title, "outcome": outcome,
            "status": outcome, "evidence": proof, "reason": reason,
            "confidence": "observed" if proof else "not_assessed"}


def finding(ip: str, port: int, code: str, title: str, severity: str, proof: dict,
            recommendation: str, confidence: str = "confirmed") -> dict:
    return {"id": stable_id(ip, port, code), "checkId": code, "title": title,
            "severity": severity, "confidence": confidence, "lifecycle": "open",
            "port": port, "ip": ip, "deviceId": stable_id("device", ip),
            "device": ip, "evidence": proof, "remediation": [recommendation],
            "source": "network", "demo": False,
            "riskScore": {"Kritik": 9.5, "Yuqori": 7.5, "O‘rta": 5.0, "Past": 2.5}.get(severity, 0)}


def _url(ip: str, port: int, tls: bool = False) -> str:
    host = f"[{ip}]" if ":" in ip else ip
    protocol = "https" if tls else "http"
    default = 443 if tls else 80
    return f"{protocol}://{host}{':' + str(port) if port != default else ''}/"


def _redirect_without_secrets(value: str) -> str:
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname or ""
        if ":" in hostname:
            hostname = f"[{hostname}]"
        netloc = hostname + (f":{parsed.port}" if parsed.port else "")
        return clean_text(urlunsplit((parsed.scheme, netloc, parsed.path, "", "")))
    except ValueError:
        return INVALID_REDIRECT


def _http_observation(connection: socket.socket, ip: str, port: int, timeout: float,
                      server_name: str | None = None, scheme: str = "http") -> dict:
    """One HEAD request; no body, redirects, cookie values, authentication or retries.

    Interim ``1xx`` answers (100, 102, 103 Early Hints) are read past, up to a small bound, so that the
    headers are taken from the final response head and not from a preliminary one.
    """
    host = server_name or (f"[{ip}]" if ":" in ip else ip)
    if port not in (80, 443):
        host += f":{port}"
    # server_name only comes from scope validation; still defend the boundary.
    if any(char in host for char in "\r\n\x00"):
        raise ValueError("HTTP Host noto‘g‘ri.")
    connection.sendall((f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ARKON-Audit/2.0\r\n"
                        "Accept: */*\r\nConnection: close\r\n\r\n").encode("ascii"))
    data = bytearray()
    deadline = time.monotonic() + timeout
    position, interim = 0, 0
    while True:
        end = data.find(b"\r\n\r\n", position)
        while end < 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("HTTP javob vaqti tugadi.")
            connection.settimeout(remaining)
            chunk = connection.recv(min(4096, 32768 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            end = data.find(b"\r\n\r\n", position)
            if end < 0 and len(data) >= 32768:
                raise ValueError("HTTP sarlavhasi 32 KiB chegarasidan oshdi.")
        if end < 0:
            raise ValueError("To‘liq HTTP sarlavhasi olinmadi.")
        lines = bytes(data[position:end]).decode("iso-8859-1").split("\r\n")
        match = re.fullmatch(r"HTTP/(1\.[01]|2(?:\.0)?) ([1-5]\d\d)(?: .*)?", lines[0])
        if not match:
            raise ValueError("Javob HTTP protokoli sifatida tasdiqlanmadi.")
        status = int(match.group(2))
        if 100 <= status < 200 and status != 101:
            interim += 1
            if interim > 4:
                raise ValueError("Yakuniy HTTP javobi o‘rniga ko‘p oraliq (1xx) javob keldi.")
            position = end + 4
            continue
        break
    # Only allow-listed headers are kept; cookies are reduced to attribute flags, challenges to scheme names.
    parsed = parse_head(lines[1:], _redirect_without_secrets)
    return {"statusCode": status, "protocol": f"HTTP/{match.group(1)}", "scheme": scheme,
            **parsed, "interimResponses": interim, "method": "HEAD", "path": "/", "redirectFollowed": False,
            "responseBodyCollected": False}


def _certificate_strength(certificate) -> dict:
    """Public key, signature hash and self-signature facts; each is omitted when it cannot be read.

    ``signatureReadable`` says whether the signature algorithm could be read at all. ``signatureHash`` is
    ``None`` only when the signature has no separate hash (Ed25519, Ed448); when the algorithm could not be
    read, ``signatureHash`` is absent and ``signatureReadable`` is false, so the two cases are never confused.
    """
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
    details = {}
    try:
        key = certificate.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            details["publicKey"] = {"algorithm": "RSA", "bits": key.key_size}
        elif isinstance(key, ec.EllipticCurvePublicKey):
            details["publicKey"] = {"algorithm": "EC", "bits": key.curve.key_size, "curve": clean_text(key.curve.name, 40)}
        elif isinstance(key, dsa.DSAPublicKey):
            details["publicKey"] = {"algorithm": "DSA", "bits": key.key_size}
        elif isinstance(key, ed25519.Ed25519PublicKey):
            details["publicKey"] = {"algorithm": "Ed25519", "bits": 256}
        elif isinstance(key, ed448.Ed448PublicKey):
            details["publicKey"] = {"algorithm": "Ed448", "bits": 456}
    except Exception:
        pass
    try:
        algorithm = certificate.signature_hash_algorithm
        name = algorithm.name if algorithm is not None else None
        if name is not None and not isinstance(name, str):
            raise TypeError("unexpected signature hash name")
        details["signatureHash"] = name
        details["signatureReadable"] = True
    except Exception:
        details["signatureReadable"] = False  # e.g. a signature algorithm this runtime does not know
    if certificate.subject != certificate.issuer:
        details["selfSigned"] = False
    else:
        try:
            from cryptography.exceptions import InvalidSignature
            try:
                certificate.verify_directly_issued_by(certificate)
                details["selfSigned"] = True
            except InvalidSignature:
                details["selfSigned"] = False
        except Exception:
            details["selfSigned"] = None  # The runtime could not verify the self-signature.
    return details


def _certificate(der: bytes) -> dict:
    result = {"sha256Fingerprint": hashlib.sha256(der).hexdigest()}
    try:
        from cryptography import x509
        certificate = x509.load_der_x509_certificate(der)
        before = certificate.not_valid_before_utc
        after = certificate.not_valid_after_utc
        now = datetime.now(timezone.utc)
        result.update({"subject": clean_text(certificate.subject.rfc4514_string(), 1024),
                       "issuer": clean_text(certificate.issuer.rfc4514_string(), 1024),
                       "notBefore": before.isoformat(), "notAfter": after.isoformat(),
                       "expired": now > after, "notYetValid": now < before,
                       "daysRemaining": (after - now).days})
        try:
            names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            result["subjectAlternativeNames"] = [clean_text(name.value, 253) for name in names][:100]
        except x509.ExtensionNotFound:
            result["subjectAlternativeNames"] = []
        result.update(_certificate_strength(certificate))
    except ImportError:
        result["metadataLimitation"] = "cryptography moduli o‘rnatilmagan; faqat sertifikat fingerprint olindi."
    except Exception:
        result["metadataLimitation"] = "Sertifikat metama’lumotini tahlil qilish imkonsiz."
    return result


def _certificate_error(error: ssl.SSLCertVerificationError) -> str:
    code = getattr(error, "verify_code", None)
    if code in (62, 64):
        return "hostname_mismatch"
    if code in (9, 10):
        return "validity_period"
    if code in (18, 19, 20, 21, 27):
        return "untrusted_chain"
    return "validation_failed"


def _tls_probe(ip: str, port: int, timeout: float, server_name: str | None,
               gate: Callable[[], bool], context: ssl.SSLContext | None = None) -> tuple[dict, dict | None]:
    identity = server_name or ip
    details = {"expectedIdentity": identity, "verified": False}
    http_details = None
    try:
        verified_context = context or ssl.create_default_context()
        with netsource.create_connection((ip, port), timeout=timeout) as raw:
            with verified_context.wrap_socket(raw, server_hostname=identity) as secure:
                details.update({"verified": True, "protocol": secure.version(),
                                "cipher": secure.cipher()[0] if secure.cipher() else None,
                                "certificate": _certificate(secure.getpeercert(binary_form=True))})
                if port in HTTPS_PORTS and gate():
                    try:
                        http_details = _http_observation(secure, ip, port, timeout, server_name, "https")
                    except (OSError, ValueError, TimeoutError) as error:
                        details["httpLimitation"] = clean_text(error)
    except ssl.SSLCertVerificationError as error:
        details.update({"validationError": _certificate_error(error),
                        "verifyCode": getattr(error, "verify_code", None),
                        "verifyMessage": clean_text(getattr(error, "verify_message", str(error)))})
        # Observe the public certificate only. This connection sends no HTTP,
        # user credential or application data and is never treated as trusted.
        if gate():
            observation_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            observation_context.check_hostname = False
            observation_context.verify_mode = ssl.CERT_NONE
            try:
                with netsource.create_connection((ip, port), timeout=timeout) as raw:
                    with observation_context.wrap_socket(raw, server_hostname=identity) as secure:
                        details.update({"certificateObservationOnly": True, "applicationDataSent": False,
                                        "protocol": secure.version(),
                                        "cipher": secure.cipher()[0] if secure.cipher() else None,
                                        "certificate": _certificate(secure.getpeercert(binary_form=True))})
            except (OSError, ssl.SSLError) as observation_error:
                details["metadataLimitation"] = clean_text(observation_error)
    except (OSError, ssl.SSLError) as error:
        details.update({"protocolError": clean_text(error), "tlsConfirmed": False})
    return details, http_details


def _passive_banner(connection: socket.socket, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    collected = bytearray()
    while len(collected) < 512 and collected.count(b"\n") < 4:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        connection.settimeout(remaining)
        try:
            chunk = connection.recv(min(256, 512 - len(collected)))
        except (socket.timeout, OSError):
            break
        if not chunk:
            break
        collected.extend(chunk)
        if b"SSH-" in collected and b"\n" in collected[collected.index(b"SSH-"):]:
            break
    for line in collected.decode("utf-8", errors="replace").splitlines():
        if line.startswith("SSH-"):
            return clean_text(line, 255)
    return ""


def inspect_host(ip: str, ports: list[int], timeout: float = 0.5,
                 gate: Callable[[], bool] | None = None, server_name: str | None = None,
                 tls_context: ssl.SSLContext | None = None) -> dict:
    """Probe an explicit literal IP. At most one host's bounded work is running here."""
    ip = str(ipaddress.ip_address(ip))
    gate = gate or (lambda: True)
    device_id = stable_id("device", ip)
    device = {"id": device_id, "name": server_name or ip, "ip": ip, "mac": None,
              "vendor": None, "type": "Noma’lum", "category": "other",
              "status": "checking", "coverageReason": "", "services": [], "findings": [],
              "checks": [], "source": "network", "demo": False, "os": None,
              "limitations": ["TCP portlar OS yoki qurilma turini tasdiqlamaydi.",
                              "Ichki sozlamalar uchun mos ruxsat va autentifikatsiya kerak."]}
    attempted, refused, timed_out, errors = [], [], [], []
    active = False
    for port in ports:
        if not gate():
            break
        attempted.append(port)
        started = time.monotonic()
        try:
            connection = netsource.create_connection((ip, port), timeout=timeout)
        except ConnectionRefusedError:
            refused.append(port)
            active = True
            continue
        except (TimeoutError, socket.timeout):
            timed_out.append(port)
            continue
        except OSError as error:
            if error.errno in {errno.ECONNREFUSED, 10061}:
                refused.append(port)
                active = True
            else:
                errors.append({"port": port, "code": error.errno, "message": clean_text(error, 160)})
            continue
        active = True
        latency = round((time.monotonic() - started) * 1000, 1)
        tcp_evidence = evidence("tcp_connect", f"{ip}:{port}", {"port": port, "state": "open", "latencyMs": latency})
        service = {"id": stable_id(ip, port), "name": PORT_HINTS.get(port, "TCP"), "port": port,
                   "transport": "tcp", "confidence": "port_hint", "protocolConfirmed": False,
                   "evidence": tcp_evidence, "observations": []}
        device["services"].append(service)
        device["checks"].append(check(f"TCP-{port}", f"TCP/{port} mavjudligi", "observed", tcp_evidence))
        with connection:
            if port in HTTP_PORTS and gate():
                try:
                    details = _http_observation(connection, ip, port, timeout, server_name)
                    proof = evidence("http_head", _url(ip, port), details)
                    service.update({"name": "HTTP", "protocolConfirmed": True, "confidence": "observed",
                                    "url": _url(ip, port), "evidence": proof})
                    service["observations"].append(proof)
                    device["checks"].append(check(f"HTTP-{port}", "HTTP javobi", "observed", proof))
                    # Only one complete https Location counts; a duplicated, cut or hostless one does not suppress the finding.
                    if https_redirect_state(details) != "secure":
                        device["findings"].append(finding(ip, port, "NET-HTTP-CLEARTEXT",
                            "HTTP xizmati shifrlanmagan kanal orqali javob berdi", "Past", proof,
                            "Maxfiy ma’lumot va autentifikatsiya uchun HTTPS ishlating; bu HEAD tekshiruvi login yoki ma’lumot uzatilishini baholamaydi."))
                except (OSError, ValueError, TimeoutError) as error:
                    device["checks"].append(check(f"HTTP-{port}", "HTTP javobi", "error", reason=clean_text(error)))
            elif port == 22 and gate():
                banner = _passive_banner(connection, timeout)
                if banner:
                    proof = evidence("passive_ssh_banner", f"{ip}:{port}", {"banner": banner})
                    service.update({"name": "SSH", "protocolConfirmed": True, "confidence": "observed", "banner": banner})
                    service["observations"].append(proof)
                    device["checks"].append(check(f"SSH-{port}", "SSH banner", "observed", proof))
                    if banner.startswith("SSH-1.") and not banner.startswith("SSH-1.99"):
                        device["findings"].append(finding(ip, port, "NET-SSH-V1", "SSH serveri eskirgan 1.x protokolini e’lon qildi",
                            "O‘rta", proof, "SSH 2 protokoliga o‘ting; server sozlamasini vakolatli administrator bilan tekshiring."))
                else:
                    device["checks"].append(check(f"SSH-{port}", "SSH banner", "not_checked", reason="SSH banner belgilangan vaqtda olinmadi."))
        if port in TLS_PORTS and gate():
            details, http_details = _tls_probe(ip, port, timeout, server_name, gate, tls_context)
            proof = evidence("tls_handshake", f"{ip}:{port}", details)
            service["observations"].append(proof)
            service["tls"] = details
            confirmed = "certificate" in details or details.get("verified") is True
            if confirmed:
                service.update({"protocolConfirmed": True, "confidence": "observed",
                                "name": "TLS" if port not in HTTPS_PORTS else "TLS (HTTP tasdiqlanmagan)"})
            outcome = "observed" if details.get("verified") else ("finding" if "validationError" in details else "error")
            device["checks"].append(check(f"TLS-{port}", "TLS sertifikati va ulanish", outcome, proof))
            if "validationError" in details:
                category = details["validationError"]
                title = {"hostname_mismatch": "TLS sertifikati tekshirilgan manzilga mos kelmadi",
                         "validity_period": "TLS sertifikatining amal qilish muddati tekshiruvdan o‘tmadi",
                         "untrusted_chain": "TLS sertifikat zanjiri audit kompyuterida ishonchli deb topilmadi"}.get(category, "TLS sertifikati tasdiqlanmadi")
                device["findings"].append(finding(ip, port, "NET-TLS-" + category.upper(), title, "O‘rta", proof,
                    "Sertifikat muddati, SAN nomlari va ishonchli CA zanjirini tekshiring. IP orqali auditda DNS nomli sertifikat mos kelmasligi mumkin; ichki CA audit kompyuteriga to‘g‘ri o‘rnatilganini tekshiring."))
            certificate = details.get("certificate", {})
            if certificate.get("expired") and details.get("validationError") != "validity_period":
                device["findings"].append(finding(ip, port, "NET-TLS-EXPIRED", "Kuzatilgan TLS sertifikatining muddati tugagan", "O‘rta", proof,
                    "Xizmat sertifikatini yangilang va to‘liq ishonchli zanjirni sozlang."))
            if http_details:
                http_proof = evidence("https_head", _url(ip, port, True), http_details)
                service.update({"name": "HTTPS", "url": _url(ip, port, True), "evidence": http_proof})
                service["observations"].append(http_proof)
                device["checks"].append(check(f"HTTPS-{port}", "HTTPS javobi", "observed", http_proof))
            if port in HTTPS_PORTS and gate():
                # One handshake per protocol version; no application data is sent on any of them.
                matrix = probe_protocols(ip, port, timeout, gate, server_name)
                service["observations"].append(evidence("tls_version_matrix", f"{ip}:{port}", matrix))
        if port in (21, 23):
            label = PORT_HINTS[port]
            device["checks"].append(check(f"LEGACY-{port}", f"{label} porti kuzatuvi", "observed", tcp_evidence,
                "Port ochiq; protokol va shifrlash usuli autentifikatsiyasiz tasdiqlanmadi."))

    # WEB-01 … WEB-12 are evaluated from the evidence above; no further connection is opened.
    from .web_controls import evaluate_web
    web_checks, web_findings = evaluate_web(device, ports, attempted, refused, timed_out, errors)
    device["checks"].extend(web_checks)
    device["findings"].extend(web_findings)

    reachability = evidence("tcp_connect_summary", ip,
        {"attemptedPorts": attempted, "openPorts": [service["port"] for service in device["services"]],
         "refusedPorts": refused, "timedOutPorts": timed_out, "errors": errors,
         "responded": active, "requestedPorts": ports})
    device["checks"].insert(0, check("NET-REACHABILITY", "Belgilangan TCP portlari", "observed" if active else "unreachable", reachability))
    device["responsive"] = active
    device["attemptedPorts"] = attempted
    device["completedNetworkChecks"] = len(attempted) == len(ports)
    if not device["completedNetworkChecks"]:
        device["status"] = "limited"
        device["coverageReason"] = "Audit to‘xtatilgani sababli barcha belgilangan portlar tekshirilmadi."
    elif device["services"]:
        device["status"] = "checked"
        device["coverageReason"] = "Belgilangan TCP/xizmat tekshiruvlari bajarildi. Qurilmaning ichki xavfsizlik holati to‘liq tekshirilgan degani emas."
    elif active:
        device["status"] = "limited"
        device["coverageReason"] = "TCP rad javobi olindi, ammo belgilangan portlarda ochiq xizmat topilmadi."
    else:
        device["status"] = "unreachable"
        device["coverageReason"] = "Belgilangan portlardan javob olinmadi. Qurilma o‘chirilgan degan xulosa chiqarilmaydi."
    return device
