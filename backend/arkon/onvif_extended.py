"""The extended, read-only part of an ONVIF audit: service queries on the endpoint the operator approved.

It runs after the five Device Management reads. A service address the device reports (Media, Recording, Search,
Receiver) is never connected to as such: only when its host is the audited address (or the TLS name the operator
gave) is its *path* used, on the same verified HTTPS endpoint. An address that names another host is recorded
as not followed. Requests are sequential and counted (``onvif.MAX_REQUESTS``); two transport failures in a row,
an HTTP-level refusal (401/403) or any certificate failure end the phase, so a struggling recorder is not pressed
and a refusing one is not asked again.
"""
from __future__ import annotations

import http.client
import ipaddress
import ssl
import time
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from .network import _certificate, check, evidence
from .onvif_services import TOKEN

# Services whose operations need an address the device reported, and how many dependent per-item reads are allowed.
SERVICES = ("Media", "Recording", "Search", "Receiver")
MAX_STREAM_URIS, MAX_JOB_STATES, MAX_RECEIVER_STATES = 4, 8, 32
_EXPLANATION = {
    "not_reported": "Qurilma bu xizmat manzilini e’lon qilmadi; xizmatga so‘rov yuborilmadi.",
    "other_host": "Qurilma e’lon qilgan manzil tekshirilayotgan qurilmaga tegishli emas; unga ulanilmadi (scope tashqarisi).",
    "invalid_path": "E’lon qilingan xizmat manzili yoki yo‘li ONVIF shakliga mos emas (sxema, so‘rov qismi yoki yo‘l); unga so‘rov yuborilmadi.",
}


def resolve_endpoint(name: str, reported: dict[str, str], ip: str, identity: str) -> dict:
    """Decide whether a reported service address can be used. Pure: it connects to nothing."""
    from .onvif import _ENDPOINT_PATH  # shared path shape, defined next to the protocol code
    address = reported.get(name)
    row = {"service": name, "reported": address is not None, "followed": False, "path": None}
    if address is None:
        return {**row, "reason": "not_reported", "explanation": _EXPLANATION["not_reported"]}
    try:
        parts = urlsplit(address)
        host = (parts.hostname or "").lower()
        port_text = parts.port
    except ValueError:
        return {**row, "reason": "invalid_path", "explanation": _EXPLANATION["invalid_path"]}
    row["reportedHost"] = host[:253] or None
    try:
        same_host = ipaddress.ip_address(host) == ipaddress.ip_address(ip)
    except ValueError:
        same_host = bool(host) and host == identity.lower()
    if not same_host:
        return {**row, "reason": "other_host", "explanation": _EXPLANATION["other_host"]}
    if (parts.scheme.lower() not in ("http", "https") or parts.query or parts.fragment
            or parts.username is not None or parts.password is not None
            or not _ENDPOINT_PATH.fullmatch(parts.path or "") or ".." in parts.path or "//" in parts.path):
        return {**row, "reason": "invalid_path", "explanation": _EXPLANATION["invalid_path"]}
    # The reported scheme and port are not used: the request goes to the approved endpoint over verified TLS.
    row.update(followed=True, path=parts.path, reportedPort=port_text, reportedScheme=parts.scheme)
    return row


class _Phase:
    def __init__(self, reader, result, ip, port, identity, gate, deadline):
        self.reader, self.result, self.ip, self.port, self.identity = reader, result, ip, port, identity
        self.gate, self.deadline = gate, deadline
        self.stopped: str | None = None
        self.transport_failures = 0
        self.last_failure: tuple = ("not_checked", "So‘rov yuborilmadi.")

    def alive(self) -> bool:
        if self.stopped is None and (not self.gate() or time.monotonic() >= self.deadline):
            self.stopped = "Audit to‘xtatilgan yoki collector vaqti tugagan."
        return self.stopped is None

    def read(self, operation, path, params=None):
        """(data, authentication) or (None, None). A failure is returned as (None, (outcome, reason))."""
        if not self.alive():
            return None, ("not_checked", self.stopped)
        try:
            data, authentication = self.reader.run(operation, path, params)
            self.transport_failures = 0
            return data, authentication
        except ssl.SSLCertVerificationError:
            self.stopped = "ONVIF TLS sertifikati tasdiqlanmadi; qo‘shimcha so‘rovlar to‘xtatildi."
            return None, ("error", self.stopped)
        except PermissionError as error:
            from .onvif import HttpDenied
            if isinstance(error, HttpDenied):
                # The credentials worked for the Device service; an HTTP-level refusal elsewhere is not pressed further.
                self.stopped = "ONVIF xizmati HTTP darajasida kirishni rad etdi; qurilma hisobini bloklamaslik uchun qo‘shimcha so‘rovlar to‘xtatildi."
            return None, ("permission_denied", str(error)[:200])
        except (OSError, TimeoutError):
            self.transport_failures += 1
            reason = "ONVIF HTTPS ulanishi yoki javob vaqti cheklangan."
            if self.transport_failures >= 2:
                self.stopped = reason + " Ketma-ket ikki xatodan keyin qo‘shimcha so‘rovlar to‘xtatildi."
            return None, ("unreachable", reason)
        except RuntimeError as error:  # the request budget
            self.stopped = str(error)[:200]
            return None, ("not_checked", self.stopped)
        except ValueError as error:
            from .onvif import ProtocolError, UnsupportedOperation
            if isinstance(error, UnsupportedOperation):
                return None, ("not_applicable", str(error)[:200])
            return None, ("error", str(error)[:200] if isinstance(error, ProtocolError) else "ONVIF javobini xavfsiz tahlil qilish imkonsiz.")
        except (ET.ParseError, http.client.HTTPException):
            return None, ("error", "ONVIF javobini xavfsiz tahlil qilish imkonsiz.")


def collect_extended(reader, result, *, ip, port, identity, path, gate, deadline, blocked) -> None:
    from .onvif_services import BY_NAME
    checks, onvif = result["checks"], result["inventory"]["onvif"]
    if blocked or "GetDeviceInformation" not in onvif:
        reason = "Asosiy ONVIF o‘qishi cheklangani uchun qo‘shimcha xizmatlar so‘ralmadi" + (": " + blocked if blocked else ".")
        checks.append(check("ONVIF-EXTENDED", "ONVIF qo‘shimcha o‘qish", "not_checked", reason=reason))
        return
    reader.deadline = deadline
    result["inventory"]["onvifEndpoint"] = {"port": port, "path": path}
    phase = _Phase(reader, result, ip, port, identity, gate, deadline)
    target = f"{ip}:{port}"

    def record(operation, check_id, title, data, authentication, service_path, details=None):
        proof = evidence("onvif_https_read_only", f"{target}{service_path}",
                         {"operation": operation, "tlsVerified": True, "expectedIdentity": identity, "authentication": authentication,
                          "response": data, "redirectFollowed": False, **(details or {})})
        checks.append(check(check_id, title, "observed", proof))
        onvif[operation] = data

    def failed(check_id, title, failure):
        outcome, reason = failure
        checks.append(check(check_id, title, outcome, reason=reason))

    def run(operation, service_path, params=None, check_id=None, title=None, emit=True):
        """(data, authentication) of a successful read. A failed one adds its own check unless ``emit`` is false."""
        spec = BY_NAME[operation]
        data, second = phase.read(operation, service_path, params)
        if data is None:
            phase.last_failure = second
            if phase.stopped and second[0] == "not_checked":
                return None  # one ONVIF-EXTENDED check at the end says why the phase ended
            if emit:
                failed(check_id or spec.check_id, title or spec.title, second)
            return None
        return data, second

    # TLS certificate the verified handshake showed (CAM-14 reads it; it was trusted, or no request would have been sent).
    if reader.handshake and reader.handshake.get("certificate"):
        tls = {"verified": True, "expectedIdentity": identity, "protocol": reader.handshake.get("protocol"),
               "cipher": reader.handshake.get("cipher"), "certificate": _certificate(reader.handshake["certificate"])}
        checks.append(check("ONVIF-TLS", "ONVIF endpoint TLS sertifikati", "observed", evidence("onvif_tls_certificate", target, tls),
                            "Sertifikat ishonchli zanjir va nom tekshiruvidan o‘tdi (aks holda so‘rov yuborilmas edi)."))
        onvif["tls"] = tls

    listed = run("GetServices", path)
    services = listed[0]["services"] if listed else []
    if listed:
        record("GetServices", "ONVIF-SERVICES", BY_NAME["GetServices"].title, listed[0], listed[1], path)
    reported = dict(onvif.get("GetCapabilities", {}).get("services", {}))
    reported.update({row["name"]: row["xaddr"] for row in services if row.get("name") and row.get("xaddr", "").startswith("http")})
    endpoints = {name: resolve_endpoint(name, reported, ip, identity) for name in SERVICES}
    if "GetCapabilities" in onvif or listed:
        sources = [name for name, present in (("GetCapabilities", "GetCapabilities" in onvif), ("GetServices", bool(listed))) if present]
        checks.append(check("ONVIF-ENDPOINTS", "ONVIF xizmat manzillari (faqat tekshirilayotgan endpoint)", "observed",
                            evidence("onvif_service_endpoints", target, {"sources": sources, "endpoints": list(endpoints.values()), "xAddrsFollowedToOtherHosts": False}),
                            "Xizmat manzillari faqat yo‘li bilan, tasdiqlangan endpointda ishlatiladi; boshqa manzilga ulanilmaydi."))
    else:
        checks.append(check("ONVIF-ENDPOINTS", "ONVIF xizmat manzillari (faqat tekshirilayotgan endpoint)", "not_checked",
                            reason="Qurilma imkoniyatlari va xizmatlari o‘qilmadi; xizmat manzillari noma’lum."))

    def usable(name):
        return endpoints[name]["path"] if endpoints[name]["followed"] else None

    # Device service: accounts (names and levels only) and dynamic DNS.
    for operation in ("GetUsers", "GetDynamicDNS"):
        got = run(operation, path)
        if got:
            record(operation, BY_NAME[operation].check_id, BY_NAME[operation].title, got[0], got[1], path)

    # Media: video sources, profiles and the stream address of the first profiles (the stream is never opened).
    media = usable("Media")
    if media:
        got = run("GetVideoSources", media)
        if got:
            record("GetVideoSources", "ONVIF-VIDEO-SOURCES", BY_NAME["GetVideoSources"].title, got[0], got[1], media)
        profiles = run("GetProfiles", media)
        if profiles:
            record("GetProfiles", "ONVIF-PROFILES", BY_NAME["GetProfiles"].title, profiles[0], profiles[1], media)
            streams, skipped, first_failure = [], 0, None
            tokens = [row["token"] for row in profiles[0]["profiles"] if TOKEN.fullmatch(row["token"] or "")]
            for token in tokens[:MAX_STREAM_URIS]:
                got = run("GetStreamUri", media, {"profileToken": token}, emit=False)
                if got:
                    streams.append(got[0])
                else:
                    skipped += 1
                    first_failure = first_failure or phase.last_failure
            if streams:
                data = {"streams": streams, "requested": min(len(tokens), MAX_STREAM_URIS), "failed": skipped, "profileCount": profiles[0]["profileCount"],
                        "unreadableProfileTokens": len(profiles[0]["profiles"]) - len(tokens), "truncated": len(tokens) > MAX_STREAM_URIS or profiles[0]["truncated"]}
                record("GetStreamUri", "ONVIF-STREAMS", BY_NAME["GetStreamUri"].title, data, "WSSE PasswordDigest", media)
            elif skipped:
                # The first real failure explains the missing addresses; a later "stopped" only repeats the end of the phase.
                failure = first_failure if first_failure and first_failure[0] != "not_checked" else phase.last_failure
                if not (phase.stopped and failure[0] == "not_checked"):
                    failed("ONVIF-STREAMS", BY_NAME["GetStreamUri"].title, failure)
    # Search and Recording: what is stored and how recording jobs are doing.
    search = usable("Search")
    if search:
        got = run("GetRecordingSummary", search)
        if got:
            record("GetRecordingSummary", "ONVIF-RECORDING-SUMMARY", BY_NAME["GetRecordingSummary"].title, got[0], got[1], search)
    recording = usable("Recording")
    if recording:
        got = run("GetRecordings", recording)
        if got:
            record("GetRecordings", "ONVIF-RECORDINGS", BY_NAME["GetRecordings"].title, got[0], got[1], recording)
        jobs = run("GetRecordingJobs", recording)
        if jobs:
            states, failed_states = [], 0
            tokens = [row["token"] for row in jobs[0]["jobs"] if TOKEN.fullmatch(row["token"] or "")]
            for token in tokens[:MAX_JOB_STATES]:
                state = run("GetRecordingJobState", recording, {"jobToken": token}, emit=False)
                if state:
                    states.append(state[0])
                else:
                    failed_states += 1
            data = {**jobs[0], "states": states, "statesFailed": failed_states,
                    "statesRequested": min(len(tokens), MAX_JOB_STATES), "statesTruncated": len(tokens) > MAX_JOB_STATES}
            record("GetRecordingJobs", "ONVIF-RECORDING-JOBS", BY_NAME["GetRecordingJobs"].title, data, jobs[1], recording)
    # Receiver: the channels a recorder takes from cameras, with their connection state.
    receiver = usable("Receiver")
    if receiver:
        receivers = run("GetReceivers", receiver)
        if receivers:
            states, failed_states = [], 0
            tokens = [row["token"] for row in receivers[0]["receivers"] if TOKEN.fullmatch(row["token"] or "")]
            for token in tokens[:MAX_RECEIVER_STATES]:
                state = run("GetReceiverState", receiver, {"receiverToken": token}, emit=False)
                if state:
                    states.append(state[0])
                else:
                    failed_states += 1
            data = {**receivers[0], "states": states, "statesFailed": failed_states,
                    "statesRequested": min(len(tokens), MAX_RECEIVER_STATES), "statesTruncated": len(tokens) > MAX_RECEIVER_STATES}
            record("GetReceivers", "ONVIF-RECEIVERS", BY_NAME["GetReceivers"].title, data, receivers[1], receiver)
    if phase.stopped:
        checks.append(check("ONVIF-EXTENDED", "ONVIF qo‘shimcha o‘qish", "not_checked", reason=phase.stopped))
    from .camera_identity import classify
    identity_result = classify(onvif)
    result["inventory"]["deviceRole"] = identity_result["role"]
    if identity_result["category"]:
        result["inventory"]["category"] = identity_result["category"]
        result["inventory"]["deviceType"] = identity_result["deviceType"]
