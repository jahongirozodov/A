"""CAM-01 / CAM-02: is an ONVIF device a camera or a recorder, judged only from what the device itself reported.

The input is the data of the read-only ONVIF operations (``inventory["onvif"]``). A port number, a banner or a
vendor guess is never used. A recorder is recognised by the Receiver service (a camera does not pull streams
from other devices) or by a self-reported model/hardware name that says NVR, DVR, XVR or HVR; a camera by a
Media service with exactly one video source and no recorder signal. Anything else stays ``unclassified``: a
device with several video sources may be a multi-sensor camera, a video encoder or a recorder, and the audit
does not choose.
"""
from __future__ import annotations

import re

_RECORDER_NAME = re.compile(r"(?i)(?<![A-Za-z0-9])(?:NVR|DVR|XVR|HVR|NDR)(?![A-Za-z])")
_RECORDING_SERVICES = {"Recording", "Search", "Replay"}


def reported_services(onvif: dict) -> set[str]:
    """Names of the services the device itself listed (GetServices and GetCapabilities)."""
    names = {row["name"] for row in (onvif.get("GetServices") or {}).get("services", []) if isinstance(row, dict) and row.get("name")}
    names |= set((onvif.get("GetCapabilities") or {}).get("services", {}))
    return names


def classify(onvif: dict) -> dict:
    info = onvif.get("GetDeviceInformation") or {}
    services = reported_services(onvif)
    sources = (onvif.get("GetVideoSources") or {}).get("count")
    receivers = (onvif.get("GetReceivers") or {}).get("receiverCount")
    named = " ".join(str(info.get(key) or "") for key in ("Model", "HardwareId"))
    basis: list[str] = []
    if type(receivers) is int and receivers > 0:
        basis.append("Receiver xizmatida qabul qilgichlar bor (qurilma boshqa qurilmalardan oqim oladi)")
    if "Receiver" in services and services & _RECORDING_SERVICES:
        basis.append("Receiver va yozuv xizmatlari e’lon qilingan")
    result = {"role": "unclassified", "certainty": None, "basis": [], "category": None, "deviceType": None,
              "videoSources": sources if type(sources) is int else None, "services": sorted(services)}
    if basis:
        return {**result, "role": "nvr", "certainty": "observed", "basis": basis, "category": "camera", "deviceType": "NVR / DVR"}
    if _RECORDER_NAME.search(named):
        return {**result, "role": "nvr", "certainty": "tentative", "category": "camera", "deviceType": "NVR / DVR",
                "basis": ["Qurilma o‘zi e’lon qilgan model/apparat nomida NVR/DVR belgisi bor; tuzilma dalili yo‘q"]}
    if "Media" in services and sources == 1 and "Receiver" not in services:
        return {**result, "role": "camera", "certainty": "observed", "category": "camera", "deviceType": "Kamera",
                "basis": ["Media xizmati bor va qurilmada bitta video manba e’lon qilingan"]}
    if sources is None:
        why = "Video manbalari soni o‘qilmadi (Media xizmati mavjud emas yoki so‘rovga javob olinmadi)."
    elif sources == 0:
        why = "Qurilma video manbasi e’lon qilmadi."
    else:
        why = f"Qurilma {sources} ta video manba e’lon qildi va Receiver xizmati yo‘q: ko‘p sensorli kamera, enkoder yoki yozuv qurilmasi bo‘lishi mumkin."
    return {**result, "basis": [why]}
