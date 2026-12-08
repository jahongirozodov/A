"""Scoped inventory evidence from the Windows local neighbor table."""
from __future__ import annotations

import hashlib
import ipaddress

from .imports import append_neighbor_observation, normalize_neighbor_row
from .inventory_identity import inventory_id
from .scope import _interval, _tokens
from .storage import canonical, utcnow

SOURCE = "neighbor_cache"
FORMAT = "windows_neighbor_cache"


def capture_neighbors(scope, read_rows):
    if not isinstance(scope, str) or len(scope) > 2048:
        raise ValueError("Inventar doirasiga IP, CIDR yoki IP oralig‘ini kiriting.")
    tokens = _tokens(scope)
    parsed = [_interval(token, usable_hosts=False) for token in tokens]
    if not parsed or len(parsed) > 64 or None in parsed:
        raise ValueError("Inventar doirasiga 1–64 ta IP, CIDR yoki IP oralig‘ini kiriting.")
    intervals = sorted(set(parsed))

    rows = read_rows()
    at = utcnow()
    devices = {}
    interfaces = {}
    ignored = duplicates = 0
    for row in rows:
        try:
            data, evidence = normalize_neighbor_row(row)
        except ValueError:
            ignored += 1
            continue
        address = ipaddress.ip_address(data["ip"])
        if not any(address.version == version and first <= int(address) <= last for version, first, last in intervals):
            ignored += 1
            continue
        ident = inventory_id(data["ip"], data["mac"])
        if ident in devices:
            duplicates += 1
        else:
            devices[ident] = {**data, "id": ident, "name": data["ip"], "type": "Noma’lum", "category": "other",
                              "status": "limited", "source": SOURCE, "demo": False,
                              "coverageReason": "Windows qo‘shnilar jadvalidagi kuzatuv. Xavfsizlik tekshiruvi bajarilmadi.",
                              "services": [], "checks": [], "findings": [],
                              "provenance": {"format": FORMAT, "capturedAt": at, "verifiedByScanner": False, **evidence}}
            interfaces[ident] = set()
        interfaces[ident].add(evidence.get("interfaceIndex", 0))
        append_neighbor_observation(devices[ident]["provenance"], evidence)

    summary = {"observed": len(devices), "ignored": ignored, "duplicates": duplicates}
    if not devices:
        return None, summary, intervals

    # Neighbor state can change even if Windows observes the same devices on the same interfaces.
    inventory_fingerprint = hashlib.sha256(canonical({key: sorted(value) for key, value in interfaces.items()})).hexdigest()
    snapshot = {"schemaVersion": "2.0", "scope": ", ".join(tokens), "source": SOURCE, "demo": False, "networkRequests": False,
                "startedAt": at, "finishedAt": at, "elapsedMs": 0, "progress": 100,
                "phase": {"key": "neighbor_cache", "label": "Qo‘shnilar jadvali o‘qildi", "index": 7},
                "devices": list(devices.values()), "findings": [], "checks": [], "events": [], "modules": [],
                "coverage": {"planned": len({item["ip"] for item in devices.values()}), "discovered": len(devices),
                             "limited": len(devices), "checked": 0, "pending": 0, "unreachable": 0},
                "partial": False, "complete": True, "coverageComplete": False, "resultStatus": "complete",
                "limitations": ["Windows qo‘shnilar jadvali ushbu kompyuter kuzatgan manzillarni qamrab oladi. Xavfsizlik tekshiruvi bajarilmadi."],
                "provenance": {"format": FORMAT, "capturedAt": at, "verifiedByScanner": False,
                               "inventoryFingerprint": inventory_fingerprint}}
    return snapshot, summary, intervals
