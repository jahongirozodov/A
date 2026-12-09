"""Audit doirasi uchun taklif: shu kompyuterning o‘z IPv4 interfeyslari.

Faqat OS bergan interfeys jadvali o‘qiladi. Tarmoqqa paket yuborilmaydi, hech narsa
tekshirilmaydi va audit boshlanmaydi: natija foydalanuvchi tasdiqlaydigan taklif xolos.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from typing import Iterable

DEFAULT_MAX_HOSTS = 4096
MAX_SUGGESTIONS = 16
# Virtual switch, container, VPN and tunnel adapters are real local networks, but rarely the
# organisation's LAN. They are listed last and never pre-selected.
_VIRTUAL = re.compile(
    r"docker|^br-|^veth|virbr|vethernet|vmware|vmnet|virtualbox|vbox|hyper-v|wsl|loopback|"
    r"^tun|^tap|^utun|^wg|^ppp|tailscale|zerotier|^zt|vpn|bluetooth|^ifb|^dummy", re.IGNORECASE)


def _host_count(network: ipaddress.IPv4Network) -> int:
    # Same counting as scope.py: network and broadcast addresses are not audit targets.
    return network.num_addresses - 2 if network.prefixlen < 31 else network.num_addresses


def _network(address: ipaddress.IPv4Address, netmask) -> ipaddress.IPv4Network:
    """Network of ``address`` under a dotted, contiguous netmask; host masks and bare prefixes are refused."""
    mask = int(ipaddress.IPv4Address(str(netmask or "").strip()))
    inverse = ~mask & 0xFFFFFFFF
    if inverse & (inverse + 1):
        raise ValueError("netmask is not contiguous")
    return ipaddress.IPv4Network((int(address) & mask, bin(mask).count("1")))


def _limit(max_hosts) -> int:
    if isinstance(max_hosts, bool) or not isinstance(max_hosts, int) or not 1 <= max_hosts <= 65536:
        return DEFAULT_MAX_HOSTS
    return max_hosts


def _narrowed(address: ipaddress.IPv4Address, limit: int) -> ipaddress.IPv4Network | None:
    """The /24 around this computer, or a smaller block when even that exceeds the limit."""
    for prefix in range(24, 31):
        network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
        if _host_count(network) <= limit:
            return network
    return None


def suggest_networks(interfaces: Iterable[dict], max_hosts=DEFAULT_MAX_HOSTS) -> list[dict]:
    """Turn local interface rows into scope suggestions.

    Each row is ``{"name", "address", "netmask", "isUp"}``. Rows that are malformed, down,
    loopback, link-local, public or a single host are left out. A network with more usable
    addresses than ``max_hosts`` is marked ``tooLarge`` and its ``scope`` is narrowed to the
    block around this computer, so nothing above the limit is ever offered.
    """
    limit = _limit(max_hosts)
    rows = []
    for row in interfaces or ():
        if not isinstance(row, dict):
            continue
        up = row.get("isUp")
        if up is not None and not up:  # None means the OS did not say; a stated "down" is left out
            continue
        name = str(row.get("name") or "").strip()[:64]
        try:
            address = ipaddress.IPv4Address(str(row.get("address") or "").strip())
            network = _network(address, row.get("netmask"))
        except ValueError:
            continue
        if (address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified
                or address.is_reserved or not address.is_private or network.prefixlen >= 32
                or network.prefixlen == 0):
            continue
        hosts = _host_count(network)
        too_large = hosts > limit
        scope = _narrowed(address, limit) if too_large else network
        rows.append({
            "interface": name or "Interfeys", "address": str(address), "cidr": str(network),
            "prefix": network.prefixlen, "hostCount": hosts, "tooLarge": too_large,
            "scope": str(scope) if scope else None,
            "scopeHostCount": _host_count(scope) if scope else 0,
            "virtual": bool(_VIRTUAL.search(name)),
        })
    rows.sort(key=lambda item: (item["virtual"], item["tooLarge"], item["interface"].lower(), item["cidr"]))
    unique, seen = [], set()
    for item in rows:  # sorted first, so a real adapter wins over a virtual one on the same network
        if item["cidr"] not in seen:
            seen.add(item["cidr"])
            unique.append(item)
    rows = unique[:MAX_SUGGESTIONS]
    preferred = [item for item in rows if not item["virtual"] and not item["tooLarge"]]
    for item in rows:
        # Only one unambiguous network may be pre-filled; the user still confirms and starts.
        item["preferred"] = len(preferred) == 1 and item is preferred[0]
    return rows


def read_local_interfaces() -> list[dict]:
    """Read IPv4 interface rows from the operating system. Raises OSError/ImportError on failure."""
    import psutil

    stats = psutil.net_if_stats()
    rows = []
    for name, values in psutil.net_if_addrs().items():
        state = stats.get(name)
        for value in values:
            if value.family == socket.AF_INET and value.netmask:
                rows.append({"name": name, "address": value.address, "netmask": value.netmask,
                             "isUp": bool(state.isup) if state else None})
    return rows


def local_network_suggestions(max_hosts=DEFAULT_MAX_HOSTS, reader=None) -> dict:
    limit = _limit(max_hosts)
    try:
        items = suggest_networks((reader or read_local_interfaces)(), limit)
    except Exception:  # any reader failure means "unavailable"; the dialog keeps working by hand
        return {"items": [], "maxHosts": limit, "available": False,
                "message": "Bu kompyuterning tarmoq interfeyslarini o‘qib bo‘lmadi. Doirani qo‘lda kiriting."}
    message = "" if items else "Mahalliy tarmoq aniqlanmadi. Doirani qo‘lda kiriting."
    return {"items": items, "maxHosts": limit, "available": True, "message": message}
