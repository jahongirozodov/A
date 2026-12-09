"""Read-only ONVIF operations beyond the five Device Management basics: allowlist, requests and extractors.

Every operation here is a ``Get*`` query. Nothing configures the device, nothing creates, deletes, reboots or
upgrades, and no video, audio or recording content is requested. ``GetStreamUri`` only asks the device which
address a profile is served at; the stream itself is never opened. Extractors keep the minimum a control needs,
cap every list, read no secret (``GetUsers`` ``Password`` and storage credentials are never read) and drop the
user information and query of every address.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit, urlunsplit

from .network import clean_text

TDS = "http://www.onvif.org/ver10/device/wsdl"
TRT = "http://www.onvif.org/ver10/media/wsdl"
TRC = "http://www.onvif.org/ver10/recording/wsdl"
TSE = "http://www.onvif.org/ver10/search/wsdl"
TRV = "http://www.onvif.org/ver10/receiver/wsdl"
TT = "http://www.onvif.org/ver10/schema"
SERVICE_NAMESPACES = {"device": TDS, "media": TRT, "recording": TRC, "search": TSE, "receiver": TRV}
# Namespaces a device reports in GetServices, mapped to the capability names used for endpoints.
KNOWN_SERVICES = {
    "http://www.onvif.org/ver10/device/wsdl": "Device", "http://www.onvif.org/ver10/media/wsdl": "Media",
    "http://www.onvif.org/ver20/media/wsdl": "Media2", "http://www.onvif.org/ver10/recording/wsdl": "Recording",
    "http://www.onvif.org/ver10/search/wsdl": "Search", "http://www.onvif.org/ver10/replay/wsdl": "Replay",
    "http://www.onvif.org/ver10/receiver/wsdl": "Receiver", "http://www.onvif.org/ver10/deviceIO/wsdl": "DeviceIO",
    "http://www.onvif.org/ver20/ptz/wsdl": "PTZ", "http://www.onvif.org/ver20/imaging/wsdl": "Imaging",
    "http://www.onvif.org/ver10/events/wsdl": "Events", "http://www.onvif.org/ver20/analytics/wsdl": "Analytics",
}
MAX_USERS, MAX_SERVICES, MAX_SOURCES, MAX_PROFILES = 128, 32, 256, 64
MAX_RECORDINGS, MAX_JOBS, MAX_RECEIVERS = 128, 64, 128
TOKEN = re.compile(r"[A-Za-z0-9_.:\-]{1,64}")
_DURATION = re.compile(r"P(?:([0-9]{1,6})D)?(?:T(?:([0-9]{1,6})H)?(?:([0-9]{1,6})M)?(?:([0-9]{1,9})(?:\.[0-9]{1,3})?S)?)?")
_STREAM_SCHEMES = {"rtsp", "rtsps", "http", "https"}


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def text_of(element, name: str, default="") -> str:
    for child in element.iter():
        if local(child.tag) == name:
            return clean_text(child.text or "", 2048)
    return default


def children_of(element, name: str):
    return [child for child in element.iter() if local(child.tag) == name]


def direct_text(element, name: str) -> str:
    for child in element:
        if local(child.tag) == name:
            return clean_text(child.text or "", 2048)
    return ""


def safe_url(value: str) -> str:
    """An address without user information and query, or a fixed marker when it is not an http(s) address."""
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


def capability_endpoints(response) -> dict[str, str]:
    """Service name to reported address, from GetCapabilities (top-level categories and Extension children)."""
    found: dict[str, str] = {}
    for capabilities in children_of(response, "Capabilities")[:1]:
        for category in capabilities:
            name = local(category.tag)
            candidates = list(category) if name == "Extension" else [category]
            for item in candidates[:16]:
                address = direct_text(item, "XAddr")
                if address:
                    found.setdefault(local(item.tag) if name == "Extension" else name, safe_url(address))
    return found


def parse_time(value: str) -> str | None:
    """An ISO UTC time from an xs:dateTime that names its zone; None when absent, malformed or zone-less."""
    if not isinstance(value, str) or not value.strip() or len(value) > 40:
        return None
    try:
        moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    return moment.astimezone(timezone.utc).isoformat()


def parse_duration(value: str) -> int | None:
    """Seconds from an xs:duration made of days, hours, minutes and seconds only; years and months are ambiguous."""
    match = _DURATION.fullmatch(value.strip()) if isinstance(value, str) else None
    if match is None or value.strip() in {"P", "PT"} or value.strip().endswith("T"):
        return None
    days, hours, minutes, seconds = (int(part or 0) for part in match.groups())
    return days * 86400 + hours * 3600 + minutes * 60 + seconds


def stream_address(value: str, audited_hosts) -> dict:
    """Facts of a stream or media address: scheme, port and whether it names the audited host. No credentials, no query."""
    try:
        parts = urlsplit(value.strip())
        scheme, host, port = parts.scheme.lower(), parts.hostname, parts.port
        user_info = parts.username is not None or parts.password is not None
    except ValueError:
        return {"readable": False}
    if scheme not in _STREAM_SCHEMES or not host:
        return {"readable": False, "scheme": clean_text(scheme, 12) or None}
    return {"readable": True, "scheme": scheme, "host": clean_text(host, 253), "port": port,
            "hostIsAudited": host.lower() in {name.lower() for name in audited_hosts},
            "userInfoPresent": user_info, "queryPresent": bool(parts.query)}


@dataclass(frozen=True)
class Operation:
    name: str
    service: str
    check_id: str
    title: str
    extract: Callable
    request: Callable | None = None


def _sub(parent, namespace, name, text=None):
    element = ET.SubElement(parent, f"{{{namespace}}}{name}")
    if text is not None:
        element.text = text
    return element


def _users(response, _context):
    users = []
    for item in children_of(response, "User"):
        # Only the name and the level are read. A password element is never touched.
        users.append({"name": direct_text(item, "Username")[:64], "level": direct_text(item, "UserLevel")[:32]})
    return {"users": users[:MAX_USERS], "userCount": len(users), "truncated": len(users) > MAX_USERS}


def _services(response, _context):
    rows = []
    for item in children_of(response, "Service"):
        namespace = direct_text(item, "Namespace")
        rows.append({"namespace": namespace[:200], "name": KNOWN_SERVICES.get(namespace), "xaddr": safe_url(direct_text(item, "XAddr")),
                     "version": ".".join(part for part in (text_of(item, "Major"), text_of(item, "Minor")) if part)[:12]})
    return {"services": rows[:MAX_SERVICES], "serviceCount": len(rows), "truncated": len(rows) > MAX_SERVICES}


def _dynamic_dns(response, _context):
    return {"type": text_of(response, "Type")[:32], "name": text_of(response, "Name")[:253]}


def _video_sources(response, _context):
    tokens = [clean_text(item.get("token", ""), 64) for item in children_of(response, "VideoSources")]
    return {"count": len(tokens), "tokens": tokens[:MAX_SOURCES], "truncated": len(tokens) > MAX_SOURCES}


def _profiles(response, _context):
    rows = []
    for item in children_of(response, "Profiles"):
        multicasts = children_of(item, "Multicast")
        configured = active = False
        readable = True
        for multicast in multicasts:
            address = text_of(multicast, "IPv4Address") or text_of(multicast, "IPv6Address")
            # An all-zero address means "no multicast group", as ONVIF devices report it when multicast is unused.
            set_up = bool(address) and address not in {"0.0.0.0", "::"}
            start = direct_text(multicast, "AutoStart").lower()
            if start not in {"true", "false", "1", "0"}:
                readable = False
            configured |= set_up
            active |= set_up and start in {"true", "1"}
        rows.append({"token": clean_text(item.get("token", ""), 64), "name": direct_text(item, "Name")[:80],
                     "encoding": text_of(item, "Encoding")[:24],
                     "multicast": {"configured": configured, "autoStart": active, "autoStartReadable": readable}})
    return {"profiles": rows[:MAX_PROFILES], "profileCount": len(rows), "truncated": len(rows) > MAX_PROFILES}


def _stream_uri(response, context):
    return {"profileToken": context.get("profileToken"), **stream_address(text_of(response, "Uri"), context["audited"])}


def _recording_summary(response, _context):
    return {"dataFrom": parse_time(text_of(response, "DataFrom")), "dataUntil": parse_time(text_of(response, "DataUntil")),
            "numberRecordings": int(text_of(response, "NumberRecordings")) if text_of(response, "NumberRecordings").isdigit() else None}


def _recordings(response, _context):
    rows = []
    for item in children_of(response, "RecordingItem"):
        tracks = sorted({text_of(track, "TrackType")[:16] for track in children_of(item, "Track") if text_of(track, "TrackType")})
        retention = text_of(item, "MaximumRetentionTime")
        rows.append({"token": clean_text(direct_text(item, "RecordingToken"), 64), "sourceName": text_of(item, "Name")[:80],
                     "maxRetentionSeconds": parse_duration(retention) if retention else None,
                     "maxRetentionReadable": bool(retention) and parse_duration(retention) is not None, "trackTypes": tracks[:8]})
    return {"recordings": rows[:MAX_RECORDINGS], "recordingCount": len(rows), "truncated": len(rows) > MAX_RECORDINGS}


def _recording_jobs(response, _context):
    rows = []
    for item in children_of(response, "JobItem"):
        rows.append({"token": clean_text(direct_text(item, "JobToken"), 64), "recordingToken": clean_text(text_of(item, "RecordingToken"), 64),
                     "mode": text_of(item, "Mode")[:16]})
    return {"jobs": rows[:MAX_JOBS], "jobCount": len(rows), "truncated": len(rows) > MAX_JOBS}


def _recording_job_state(response, context):
    outer = next(iter(children_of(response, "State")), None)
    states = []
    if outer is not None:
        states = [clean_text(item.text, 24) for item in outer.iter() if item is not outer and local(item.tag) == "State" and (item.text or "").strip()]
    errors = [item for item in children_of(response, "Error") if (item.text or "").strip()]
    lowered = {state.lower() for state in states}
    return {"jobToken": context.get("jobToken"), "state": (direct_text(outer, "State")[:24] or None) if outer is not None else None,
            "states": sorted(set(states))[:8], "error": bool(errors) or bool(lowered & {"error", "failed", "fault"})}


def _receivers(response, context):
    rows = []
    for item in children_of(response, "Receivers"):
        uri = text_of(item, "MediaUri")
        row = {"token": clean_text(direct_text(item, "Token") or item.get("token", ""), 64), "mode": text_of(item, "Mode")[:24]}
        row["source"] = stream_address(uri, context["audited"]) if uri else {"readable": False}
        rows.append(row)
    return {"receivers": rows[:MAX_RECEIVERS], "receiverCount": len(rows), "truncated": len(rows) > MAX_RECEIVERS}


def _receiver_state(response, context):
    return {"receiverToken": context.get("receiverToken"), "state": text_of(response, "State")[:24] or None}


def _stream_request(parent, params):
    setup = _sub(parent, TRT, "StreamSetup")
    _sub(setup, TT, "Stream", "RTP-Unicast")
    _sub(_sub(setup, TT, "Transport"), TT, "Protocol", "RTSP")
    _sub(parent, TRT, "ProfileToken", params["profileToken"])


def _services_request(parent, _params):
    _sub(parent, TDS, "IncludeCapability", "false")


def _job_request(parent, params):
    _sub(parent, TRC, "JobToken", params["jobToken"])


def _receiver_request(parent, params):
    _sub(parent, TRV, "ReceiverToken", params["receiverToken"])


# The complete list of operations the extended read may send. Anything else is refused before it is built.
EXTENDED_OPERATIONS = (
    Operation("GetServices", "device", "ONVIF-SERVICES", "ONVIF xizmatlari ro‘yxati", _services, _services_request),
    Operation("GetUsers", "device", "ONVIF-USERS", "ONVIF foydalanuvchi hisoblari (parolsiz)", _users),
    Operation("GetDynamicDNS", "device", "ONVIF-DDNS", "ONVIF dinamik DNS sozlamasi", _dynamic_dns),
    Operation("GetVideoSources", "media", "ONVIF-VIDEO-SOURCES", "ONVIF video manbalari soni", _video_sources),
    Operation("GetProfiles", "media", "ONVIF-PROFILES", "ONVIF media profillari", _profiles),
    Operation("GetStreamUri", "media", "ONVIF-STREAMS", "ONVIF oqim manzillari (oqim ochilmaydi)", _stream_uri, _stream_request),
    Operation("GetRecordingSummary", "search", "ONVIF-RECORDING-SUMMARY", "ONVIF yozuvlar xulosasi", _recording_summary),
    Operation("GetRecordings", "recording", "ONVIF-RECORDINGS", "ONVIF yozuvlar sozlamasi", _recordings),
    Operation("GetRecordingJobs", "recording", "ONVIF-RECORDING-JOBS", "ONVIF yozuv topshiriqlari", _recording_jobs),
    Operation("GetRecordingJobState", "recording", "ONVIF-RECORDING-JOB-STATE", "ONVIF yozuv topshirig‘i holati", _recording_job_state, _job_request),
    Operation("GetReceivers", "receiver", "ONVIF-RECEIVERS", "ONVIF qabul qilgichlar (NVR kanallari)", _receivers),
    Operation("GetReceiverState", "receiver", "ONVIF-RECEIVER-STATE", "ONVIF qabul qilgich holati", _receiver_state, _receiver_request),
)
BY_NAME = {operation.name: operation for operation in EXTENDED_OPERATIONS}
