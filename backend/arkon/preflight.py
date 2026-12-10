"""Audit preflight (LAN-01): which adapters, routes, names and authorization the audit starts with.

Everything is read from this computer (interface table, routing table, the hostnames the scope already resolved
and the confirmed authorization). Nothing is sent to a target. The result informs the administrator; it never
widens the scope and it does not stop an audit that the scope and authorization rules already allow.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from pathlib import Path

_PROC_ROUTE = Path("/proc/net/route")


def read_default_route():
    """"present" or "absent" for the IPv4 default route, "unknown" when this system gives no table."""
    try:
        lines = _PROC_ROUTE.read_text(encoding="ascii", errors="replace").splitlines()[1:]
    except OSError:
        return "unknown"
    for line in lines:
        parts = line.split()
        if len(parts) >= 8 and parts[1] == "00000000" and parts[7] == "00000000":
            try:
                if int(parts[3], 16) & 0x1:  # RTF_UP
                    return "present"
            except ValueError:
                continue
    return "absent"


def read_default_gateway():
    """The next hop address of the IPv4 default route of this computer, or None when the table gives no single answer.

    Linux only (``/proc/net/route``); Windows has no reader here, so the address stays unknown there. Several default routes of the same best
    metric (or an unreadable row) give None: no gateway is guessed. The address is a fact about this computer's routing table, not about the
    gateway device: nothing is sent to it."""
    try:
        lines = _PROC_ROUTE.read_text(encoding="ascii", errors="replace").splitlines()[1:]
    except OSError:
        return None
    best = {}
    for line in lines:
        parts = line.split()
        if len(parts) < 8 or parts[1] != "00000000" or parts[7] != "00000000":
            continue
        try:
            flags, metric, gateway = int(parts[3], 16), int(parts[6]), int(parts[2], 16)
        except ValueError:
            continue
        if flags & 0x3 != 0x3 or gateway == 0:  # up and a real gateway (an on-link default route has no next hop)
            continue
        best.setdefault(metric, set()).add(str(ipaddress.IPv4Address(int.from_bytes(gateway.to_bytes(4, "big"), "little"))))
    if not best:
        return None
    lowest = best[min(best)]
    return next(iter(lowest)) if len(lowest) == 1 else None


def _adapters(interfaces):
    """Usable IPv4 adapters: up, with a routable (non-loopback, non-link-local) address."""
    result = []
    for row in interfaces if isinstance(interfaces, list) else []:
        try:
            address = ipaddress.ip_address(row["address"])
            network = ipaddress.ip_network(f"{address}/{row['netmask']}", strict=False)
        except (KeyError, ValueError, TypeError):
            continue
        if address.version != 4 or address.is_loopback or address.is_link_local or row.get("isUp") is False:
            continue
        result.append({"name": str(row.get("name", ""))[:64], "address": str(address), "network": str(network)})
    return result


def _gateway(value, default_route):
    """The gateway address only when the route table said a default route is present and the value is one usable unicast IPv4 address."""
    if default_route != "present" or not isinstance(value, str):
        return None
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return None
    return None if address.is_unspecified or address.is_multicast or address.is_loopback or address.is_link_local or address.is_reserved else str(address)


def build_preflight(plan, request, expiry, interfaces, default_route="unknown", now=None, default_gateway=None):
    now = now or datetime.now(timezone.utc)
    adapters = _adapters(interfaces)
    networks = [ipaddress.ip_network(item["network"]) for item in adapters]
    own = {item["address"] for item in adapters}
    counts = {"onLink": 0, "routed": 0, "ownAddress": 0, "loopback": 0}
    for text in plan.addresses:
        address = ipaddress.ip_address(text)
        if address.is_loopback:
            counts["loopback"] += 1
        elif text in own:
            counts["ownAddress"] += 1
        elif address.version == 4 and any(address in network for network in networks):
            counts["onLink"] += 1
        else:
            counts["routed"] += 1
    remaining = max(0, int((expiry - now).total_seconds() // 60))
    warnings = []
    if not adapters:
        warnings.append("Faol tarmoq adapteri topilmadi: mahalliy bo‘lmagan manzillarga ulanish bo‘lmasligi mumkin.")
    if counts["routed"] and default_route == "absent":
        warnings.append(f"{counts['routed']} ta manzil mahalliy tarmoqdan tashqarida, ammo standart marshrut yo‘q: ularga javob olinmaydi.")
    elif counts["routed"] and default_route == "unknown":
        warnings.append(f"{counts['routed']} ta manzil mahalliy tarmoqdan tashqarida; marshrut jadvali o‘qilmadi, shuning uchun yo‘nalish tasdiqlanmadi.")
    if counts["ownAddress"]:
        warnings.append(f"{counts['ownAddress']} ta manzil audit kompyuterining o‘ziga tegishli.")
    if remaining < 10:
        warnings.append(f"Audit vakolati tugashiga {remaining} daqiqa qoldi; katta doira to‘liq tekshirilmasligi mumkin.")
    return {"status": "warnings" if warnings else "ready", "adapters": adapters[:16], "adapterCount": len(adapters),
            "defaultRoute": default_route, "defaultGateway": _gateway(default_gateway, default_route), "targets": counts,
            "dns": {"hostnamesInScope": len(plan.hostnames), "resolvedBeforeAudit": len(plan.hostnames)},
            "scope": {"planned": len(plan.addresses), "excluded": plan.excluded_count, "exclusionRules": len(plan.exclusions)},
            "authorization": {"confirmed": True, "expiresAt": expiry.isoformat(), "minutesRemaining": remaining},
            "warnings": warnings, "networkRequests": False}
