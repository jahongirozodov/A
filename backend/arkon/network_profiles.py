"""Input boundaries for explicitly selected read-only equipment profiles."""
from __future__ import annotations

import ipaddress
from pathlib import Path
import re


SNMP_EQUIPMENT_PROFILES = frozenset({"bridge-lldp", "bridge-lldp-cdp"})
# Standard HOST-RESOURCES / Printer / ENTITY / UPS MIB reads for printers and IT IoT devices (see snmp_device_mibs).
DEVICE_PROFILES = frozenset({"printer-iot"})
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.IGNORECASE | re.ASCII)


def single_target_ip(scope: object) -> str | None:
    if isinstance(scope, list) and len(scope) == 1:
        scope = scope[0]
    if not isinstance(scope, str) or len(scope) > 64 or "%" in scope:
        return None
    try:
        address = ipaddress.ip_address(scope.strip())
    except ValueError:
        return None
    if address.is_multicast or address.is_unspecified or str(address) == "255.255.255.255":
        return None
    return str(address)


def model_oid(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 128:
        return None
    oid = value.strip().removeprefix(".")
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,9})(?:\.(?:0|[1-9][0-9]{0,9})){1,31}", oid):
        return None
    parts = [int(part) for part in oid.split(".")]
    if parts[0] > 2 or (parts[0] < 2 and parts[1] > 39) or max(parts) > 4_294_967_295:
        return None
    return oid


def expected_model(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 160 or not value.isprintable():
        return None
    return value.strip() or None


def certificate_name(value: object) -> str | None:
    address = single_target_ip(value) if isinstance(value, str) else None
    if address:
        return address
    if not isinstance(value, str):
        return None
    name = value.strip().removesuffix(".")
    if len(name) <= 253 and all(_DNS_LABEL.fullmatch(label) for label in name.split(".")):
        return name.lower()
    return None


def local_ca_path(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    path = value.strip()
    if not path or len(path) > 2048 or not path.isprintable() or path.startswith(("\\", "//")):
        return None
    return path if Path(path).is_absolute() else None
