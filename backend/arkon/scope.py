"""Bounded, explicit audit targets. Resolution happens once, before any probes."""
from __future__ import annotations

import ipaddress
import queue
import re
import socket
import threading
from dataclasses import dataclass, field
from collections.abc import Iterable as IterableABC
from typing import Callable, Iterable

MAX_HOSTS = 65536
_HOSTNAME = re.compile(r"(?=.{1,253}\.?$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$")


@dataclass(frozen=True)
class ScopePlan:
    addresses: tuple[str, ...]
    requested: str
    exclusions: tuple[str, ...] = ()
    hostnames: dict[str, str] = field(default_factory=dict)
    excluded_count: int = 0

    @property
    def normalized(self) -> str:
        return self.requested


def _valid_ip(value: str):
    if "%" in value:
        raise ValueError("IPv6 zone ID qo‘llanmaydi; aniq marshrutlanadigan IP kiriting.")
    address = ipaddress.ip_address(value)
    if address.is_unspecified or address.is_multicast or str(address) == "255.255.255.255":
        raise ValueError(f"Audit uchun yaroqsiz IP: {value}")
    if address.version == 6 and address.ipv4_mapped:
        _valid_ip(str(address.ipv4_mapped))
    return address


def _tokens(value: str | Iterable[str]) -> list[str]:
    if isinstance(value, str):
        values = re.split(r"[,;\n\r]+", value)
    elif isinstance(value, (dict, bytes, bytearray)) or not isinstance(value, IterableABC):
        raise ValueError("Doira matn yoki matnlar ro‘yxati bo‘lishi kerak.")
    else:
        values = [part for item in value for part in re.split(r"[,;\n\r]+", str(item))]
    return [value.strip().replace("–", "-").replace("—", "-") for value in values if value.strip()]


def _interval(token: str, *, usable_hosts: bool = True):
    """Return (version, first integer, last integer), or None for a hostname."""
    if "%" in token:
        raise ValueError("IPv6 zone ID qo‘llanmaydi; aniq marshrutlanadigan IP kiriting.")
    if "/" in token:
        network = ipaddress.ip_network(token, strict=False)
        first, last = int(network.network_address), int(network.broadcast_address)
        if usable_hosts and network.version == 4 and network.prefixlen < 31:
            first += 1
            last -= 1
        return network.version, first, last
    if "-" in token:
        # Hyphens in DNS names are not ranges.
        pieces = [piece.strip() for piece in token.split("-", 1)]
        try:
            start, end = (ipaddress.ip_address(piece) for piece in pieces)
        except ValueError:
            pass
        else:
            if start.version != end.version or int(start) > int(end):
                raise ValueError(f"IP oralig‘i noto‘g‘ri: {token}")
            return start.version, int(start), int(end)
    try:
        address = ipaddress.ip_address(token)
        return address.version, int(address), int(address)
    except ValueError:
        if "/" in token or ":" in token or "%" in token or not _HOSTNAME.fullmatch(token):
            raise ValueError(f"Scope formati noto‘g‘ri: {token}")
        # Numeric dotted strings with invalid octets must not become DNS requests.
        if re.fullmatch(r"[0-9.]+", token):
            raise ValueError(f"IP manzil noto‘g‘ri: {token}")
        return None


def _timed_resolve(hostname: str, resolver: Callable | None, timeout: float) -> list[str]:
    result_queue: queue.Queue = queue.Queue(maxsize=1)

    def resolve():
        try:
            records = (resolver or socket.getaddrinfo)(hostname, None, type=socket.SOCK_STREAM)
            addresses = [record if isinstance(record, str) else record[4][0] for record in records]
            result_queue.put((addresses, None))
        except Exception as exc:
            result_queue.put((None, exc))

    threading.Thread(target=resolve, name="arkon-scope-dns", daemon=True).start()
    try:
        addresses, error = result_queue.get(timeout=timeout)
    except queue.Empty as exc:
        raise ValueError(f"DNS vaqti tugadi: {hostname}") from exc
    if error:
        raise ValueError(f"Hostname aniqlanmadi: {hostname}") from error
    if not addresses:
        raise ValueError(f"Hostname uchun IP topilmadi: {hostname}")
    return addresses


def parse_scope(scope: str | list[str], exclusions: Iterable[str] | str | None = None,
                max_hosts: int = 4096, resolver: Callable | None = None,
                resolve_timeout: float = 2.0) -> ScopePlan:
    """Validate scope without unbounded CIDR expansion or unpinned DNS probes.

    Oversized *input* ranges are rejected even if exclusions would make them small.
    This intentional operational bound is reported to the caller, never truncated.
    """
    if isinstance(max_hosts, bool) or not isinstance(max_hosts, int) or not 1 <= max_hosts <= MAX_HOSTS:
        raise ValueError(f"maxHosts 1–{MAX_HOSTS} oralig‘ida bo‘lishi kerak.")
    tokens = _tokens(scope)
    if not tokens:
        raise ValueError("Audit scope bo‘sh.")
    if len(tokens) > 2048:
        raise ValueError("Scope yozuvlari juda ko‘p (maksimum 2048).")
    exclusion_tokens = _tokens(exclusions or [])
    if len(exclusion_tokens) > 2048:
        raise ValueError("Istisno yozuvlari juda ko‘p (maksimum 2048).")
    exclusion_intervals = []
    for token in exclusion_tokens:
        interval = _interval(token, usable_hosts=False)
        if interval is None:
            raise ValueError("Istisnolarda hostname o‘rniga aniq IP, CIDR yoki IP oralig‘ini kiriting.")
        exclusion_intervals.append(interval)

    unique: dict[str, None] = {}
    hostnames: dict[str, str] = {}
    excluded: set[str] = set()
    expanded_count = 0
    dns_count = 0
    for token in tokens:
        interval = _interval(token)
        if interval is None:
            dns_count += 1
            if dns_count > 32:
                raise ValueError("Bitta auditda maksimum 32 hostname mumkin.")
            values = _timed_resolve(token.rstrip("."), resolver, resolve_timeout)
            if len(values) > max_hosts:
                raise ValueError(f"Hostname natijalari maxHosts={max_hosts} chegarasidan oshdi.")
        else:
            version, first, last = interval
            count = last - first + 1
            if count > max_hosts:
                raise ValueError(f"{token} juda katta: {count} manzil; maxHosts={max_hosts}.")
            address_type = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
            values = (str(address_type(value)) for value in range(first, last + 1))
        for raw in values:
            expanded_count += 1
            if expanded_count > max_hosts * 4:
                raise ValueError("Takrorlanuvchi scope oralig‘lari operatsion chegaradan oshdi.")
            address = _valid_ip(str(raw))
            normalized = str(address)
            if any(version == address.version and first <= int(address) <= last
                   for version, first, last in exclusion_intervals):
                excluded.add(normalized)
                continue
            unique[normalized] = None
            if interval is None:
                hostnames.setdefault(normalized, token.rstrip("."))
            if len(unique) > max_hosts:
                raise ValueError(f"Scope maxHosts={max_hosts} chegarasidan oshdi.")
    if not unique:
        raise ValueError("Istisnolardan keyin audit uchun manzil qolmadi.")
    return ScopePlan(tuple(unique), ", ".join(tokens), tuple(exclusion_tokens), hostnames, len(excluded))


def address_in_scope(address: str, scope: str | Iterable[str]) -> bool:
    """Credential scope matching. No DNS is permitted at credential-use time."""
    try:
        target = _valid_ip(address)
        for token in _tokens(scope):
            interval = _interval(token, usable_hosts=False)
            if interval and interval[0] == target.version and interval[1] <= int(target) <= interval[2]:
                return True
    except (ValueError, TypeError):
        return False
    return False
