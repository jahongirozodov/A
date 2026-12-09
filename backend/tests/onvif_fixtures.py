"""Spec-driven answers of a controlled ONVIF device (camera or recorder) for the extended read tests.

``answer(spec)`` returns the ``script`` hook of ``test_onvif.onvif_server``: it answers every read-only
operation the audit may send from a plain dictionary, so a test changes one fact and sees one control change.
Operations that are not in the audit's allowlist are never answered (the hook records them as unexpected).
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape

SOAP = "http://www.w3.org/2003/05/soap-envelope"
NAMESPACES = {"tds": "http://www.onvif.org/ver10/device/wsdl", "trt": "http://www.onvif.org/ver10/media/wsdl",
              "trc": "http://www.onvif.org/ver10/recording/wsdl", "tse": "http://www.onvif.org/ver10/search/wsdl",
              "trv": "http://www.onvif.org/ver10/receiver/wsdl", "tt": "http://www.onvif.org/ver10/schema"}
SERVICE_NAMESPACE = {"Media": "http://www.onvif.org/ver10/media/wsdl", "Recording": "http://www.onvif.org/ver10/recording/wsdl",
                     "Search": "http://www.onvif.org/ver10/search/wsdl", "Receiver": "http://www.onvif.org/ver10/receiver/wsdl",
                     "Device": "http://www.onvif.org/ver10/device/wsdl"}
PREFIX = {"GetServices": "tds", "GetUsers": "tds", "GetDynamicDNS": "tds", "GetDeviceInformation": "tds",
          "GetSystemDateAndTime": "tds", "GetNetworkProtocols": "tds", "GetNTP": "tds", "GetCapabilities": "tds",
          "GetVideoSources": "trt", "GetProfiles": "trt", "GetStreamUri": "trt", "GetRecordingSummary": "tse",
          "GetRecordings": "trc", "GetRecordingJobs": "trc", "GetRecordingJobState": "trc",
          "GetReceivers": "trv", "GetReceiverState": "trv"}
ALLOWED = frozenset(PREFIX)
PATHS = {"Media": "/onvif/media_service", "Recording": "/onvif/recording_service", "Search": "/onvif/search_service",
         "Receiver": "/onvif/receiver_service"}

CAMERA = {
    "info": {"Manufacturer": "Loopback Manufacturer", "Model": "CAM-1", "FirmwareVersion": "2.4.1",
             "SerialNumber": "SN-0001", "HardwareId": "HW-1"},
    "protocols": [("HTTP", False, 80), ("HTTPS", True, 443), ("RTSP", True, 554)],
    "ntp": {"fromDhcp": False, "servers": ["ntp.example.invalid"]},
    "time": {"type": "NTP", "offset": 0},
    "services": {"Media": PATHS["Media"]},
    "users": [("installer", "Administrator"), ("viewer", "User")],
    "ddns": {"type": "NoUpdate", "name": ""},
    "sources": ["vs1"],
    "profiles": [{"token": "p1", "name": "main", "encoding": "H264", "multicast": ("0.0.0.0", False)}],
    "streams": {"p1": "rtsps://127.0.0.1:322/live/1"},
    "summary": None, "recordings": None, "jobs": None, "receivers": None,
    "faults": {}, "raw": {}, "drop": set(), "status": {},
}


def device(**changes):
    spec = copy.deepcopy(CAMERA)
    for key, value in changes.items():
        if key not in spec:
            raise KeyError(key)
        spec[key] = copy.deepcopy(value)
    return spec


def recorder(channels=2, **changes):
    now = datetime.now(timezone.utc)
    spec = device(services={"Media": PATHS["Media"], "Recording": PATHS["Recording"], "Search": PATHS["Search"], "Receiver": PATHS["Receiver"]},
                  sources=[], profiles=[], streams={},
                  summary={"from": now - timedelta(days=12), "until": now - timedelta(seconds=30), "number": channels},
                  recordings=[{"token": f"rec{index}", "name": f"channel {index}", "retention": "PT0S"} for index in range(1, channels + 1)],
                  jobs=[{"token": f"job{index}", "recording": f"rec{index}", "mode": "Active", "state": "Active"} for index in range(1, channels + 1)],
                  receivers=[{"token": f"rx{index}", "uri": f"rtsp://127.0.0.1:554/cam{index}", "mode": "AlwaysConnect", "state": "Connected"}
                             for index in range(1, channels + 1)])
    spec["info"] = {**spec["info"], "Model": "NVR-8", "HardwareId": "HW-NVR"}
    for key, value in changes.items():
        spec[key] = copy.deepcopy(value)
    return spec


def _wrap(operation, inner):
    prefix = PREFIX[operation]
    declarations = " ".join(f'xmlns:{name}="{uri}"' for name, uri in NAMESPACES.items())
    return (f'<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="{SOAP}" {declarations}><s:Body>'
            f"<{prefix}:{operation}Response>{inner}</{prefix}:{operation}Response></s:Body></s:Envelope>").encode()


def fault(kind):
    code = {"NotAuthorized": "ter:NotAuthorized", "ActionNotSupported": "ter:ActionNotSupported"}.get(kind, "ter:Action")
    return (500, (f'<?xml version="1.0"?><s:Envelope xmlns:s="{SOAP}"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value>'
                  f"<s:Subcode><s:Value>{code}</s:Value></s:Subcode></s:Code><s:Reason><s:Text>fixture</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>").encode())


def _address(port, value):
    return value if value.startswith("http") else f"https://127.0.0.1:{port}{value}"


def _text(element, name, default=""):
    for child in element.iter():
        if child.tag.rsplit("}", 1)[-1] == name:
            return child.text or default
    return default


def _inner(spec, port, operation, body):
    if operation == "GetDeviceInformation":
        return "".join(f"<tds:{key}>{escape(str(value))}</tds:{key}>" for key, value in spec["info"].items())
    if operation == "GetSystemDateAndTime":
        moment = datetime.now(timezone.utc) + timedelta(seconds=spec["time"]["offset"])
        fields = "".join(f"<tt:{name}>{value}</tt:{name}>" for name, value in (("Hour", moment.hour), ("Minute", moment.minute), ("Second", moment.second)))
        date = "".join(f"<tt:{name}>{value}</tt:{name}>" for name, value in (("Year", moment.year), ("Month", moment.month), ("Day", moment.day)))
        return (f"<tds:SystemDateAndTime><tt:DateTimeType>{spec['time']['type']}</tt:DateTimeType><tt:DaylightSavings>false</tt:DaylightSavings>"
                f"<tt:UTCDateTime><tt:Time>{fields}</tt:Time><tt:Date>{date}</tt:Date></tt:UTCDateTime></tds:SystemDateAndTime>")
    if operation == "GetNetworkProtocols":
        # ``enabled`` is a bool, a literal text (for example "maybe") or None for a row without an Enabled element.
        flag = lambda enabled: "" if enabled is None else f"<tt:Enabled>{str(enabled).lower() if isinstance(enabled, bool) else escape(enabled)}</tt:Enabled>"
        return "".join(f"<tds:NetworkProtocols><tt:Name>{name}</tt:Name>{flag(enabled)}<tt:Port>{value}</tt:Port></tds:NetworkProtocols>"
                       for name, enabled, value in spec["protocols"])
    if operation == "GetNTP":
        ntp = spec["ntp"]
        manual = "".join(f"<tt:NTPManual><tt:Type>DNS</tt:Type><tt:DNSname>{escape(name)}</tt:DNSname></tt:NTPManual>" for name in ntp["servers"])
        return f"<tds:NTPInformation><tt:FromDHCP>{str(ntp['fromDhcp']).lower()}</tt:FromDHCP>{manual}</tds:NTPInformation>"
    if operation == "GetCapabilities":
        parts = [f"<tt:Device><tt:XAddr>{_address(port, '/onvif/device_service')}</tt:XAddr></tt:Device>"]
        if "Media" in spec["services"]:
            parts.append(f"<tt:Media><tt:XAddr>{_address(port, spec['services']['Media'])}</tt:XAddr></tt:Media>")
        extension = "".join(f"<tt:{name}><tt:XAddr>{_address(port, spec['services'][name])}</tt:XAddr></tt:{name}>"
                            for name in ("Recording", "Search", "Receiver") if name in spec["services"])
        if extension:
            parts.append(f"<tt:Extension>{extension}</tt:Extension>")
        return "<tds:Capabilities>" + "".join(parts) + "</tds:Capabilities>"
    if operation == "GetServices":
        rows = [("Device", "/onvif/device_service")] + list(spec["services"].items())
        return "".join(f"<tds:Service><tds:Namespace>{SERVICE_NAMESPACE[name]}</tds:Namespace><tds:XAddr>{_address(port, value)}</tds:XAddr>"
                       f"<tds:Version><tt:Major>2</tt:Major><tt:Minor>0</tt:Minor></tds:Version></tds:Service>" for name, value in rows)
    if operation == "GetUsers":
        return "".join(f"<tds:User><tt:Username>{escape(name)}</tt:Username><tt:Password>do-not-export</tt:Password><tt:UserLevel>{level}</tt:UserLevel></tds:User>"
                       for name, level in spec["users"])
    if operation == "GetDynamicDNS":
        return f"<tds:DynamicDNSInformation><tt:Type>{spec['ddns']['type']}</tt:Type><tt:Name>{escape(spec['ddns']['name'])}</tt:Name></tds:DynamicDNSInformation>"
    if operation == "GetVideoSources":
        return "".join(f'<trt:VideoSources token="{token}"><tt:Framerate>25</tt:Framerate></trt:VideoSources>' for token in spec["sources"])
    if operation == "GetProfiles":
        rows = []
        for profile in spec["profiles"]:
            address, auto = profile["multicast"]
            rows.append(f'<trt:Profiles token="{profile["token"]}"><tt:Name>{escape(profile["name"])}</tt:Name><tt:VideoEncoderConfiguration>'
                        f"<tt:Encoding>{profile['encoding']}</tt:Encoding><tt:Multicast><tt:Address><tt:Type>IPv4</tt:Type><tt:IPv4Address>{address}</tt:IPv4Address></tt:Address>"
                        f"<tt:Port>0</tt:Port><tt:TTL>1</tt:TTL><tt:AutoStart>{str(auto).lower()}</tt:AutoStart></tt:Multicast></tt:VideoEncoderConfiguration></trt:Profiles>")
        return "".join(rows)
    if operation == "GetStreamUri":
        token = _text(body, "ProfileToken")
        return f"<trt:MediaUri><tt:Uri>{escape(spec['streams'].get(token, ''))}</tt:Uri><tt:InvalidAfterConnect>false</tt:InvalidAfterConnect></trt:MediaUri>"
    if operation == "GetRecordingSummary":
        summary = spec["summary"]
        return (f"<tse:Summary><tt:DataFrom>{summary['from'].isoformat()}</tt:DataFrom><tt:DataUntil>{summary['until'].isoformat()}</tt:DataUntil>"
                f"<tt:NumberRecordings>{summary['number']}</tt:NumberRecordings></tse:Summary>")
    if operation == "GetRecordings":
        return "".join(f"<trc:RecordingItem><tt:RecordingToken>{row['token']}</tt:RecordingToken><tt:Configuration><tt:Source><tt:Name>{escape(row['name'])}</tt:Name></tt:Source>"
                       f"<tt:MaximumRetentionTime>{row['retention']}</tt:MaximumRetentionTime></tt:Configuration></trc:RecordingItem>" for row in spec["recordings"])
    if operation == "GetRecordingJobs":
        return "".join(f"<trc:JobItem><tt:JobToken>{row['token']}</tt:JobToken><tt:JobConfiguration><tt:RecordingToken>{row['recording']}</tt:RecordingToken>"
                       f"<tt:Mode>{row['mode']}</tt:Mode></tt:JobConfiguration></trc:JobItem>" for row in spec["jobs"])
    if operation == "GetRecordingJobState":
        row = next((item for item in spec["jobs"] if item["token"] == _text(body, "JobToken")), None)
        if row is None:
            return ""
        # ``state`` None leaves the State element out of the answer.
        state = "" if row["state"] is None else f"<tt:State>{escape(row['state'])}</tt:State>"
        return f"<trc:State><tt:RecordingToken>{row['recording']}</tt:RecordingToken>{state}</trc:State>"
    if operation == "GetReceivers":
        return "".join(f"<trv:Receivers><tt:ReferenceToken>{row['token']}</tt:ReferenceToken><trv:Token>{row['token']}</trv:Token><trv:Configuration><tt:Mode>{row['mode']}</tt:Mode>"
                       f"<tt:MediaUri>{escape(row['uri'])}</tt:MediaUri></trv:Configuration></trv:Receivers>" for row in spec["receivers"])
    if operation == "GetReceiverState":
        row = next((item for item in spec["receivers"] if item["token"] == _text(body, "ReceiverToken")), None)
        return "" if row is None else f"<trv:ReceiverState><tt:State>{row['state']}</tt:State><tt:AutoCreated>false</tt:AutoCreated></trv:ReceiverState>"
    raise AssertionError(operation)


def answer(spec):
    """The ``script`` hook for ``onvif_server``. Unexpected operation names are collected in ``state['unexpected']``."""
    def script(operation, body, path, state):
        state.setdefault("unexpected", [])
        state.setdefault("served", [])
        element = list(body)[0]
        if operation not in ALLOWED:
            state["unexpected"].append(operation)
            return fault("ActionNotSupported")
        state["served"].append((operation, path))
        if operation in spec["drop"]:
            return "drop"
        if operation in spec["faults"]:
            return fault(spec["faults"][operation])
        if operation in spec["raw"]:
            return spec["raw"][operation]
        if operation in spec["status"]:
            return spec["status"][operation], b""
        return _wrap(operation, _inner(spec, state["port"], operation, element))
    return script
