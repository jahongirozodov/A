"""Correlate audited addresses with the local operating-system neighbour table (LAN-03).

The table is read from this computer only; no packet is sent. The engine reads it after the audited host was
probed (the probe's own connection is what makes the operating system resolve an on-link address), never
before. An address that is not in the table, an address that maps to several different MAC values, and rows the
inventory rules reject all stay without a MAC: the table is a cache, so a missing row says nothing about the
device. /proc/net/arp cannot tell a stale row from a fresh one, so Linux rows carry no state at all.
"""
from __future__ import annotations

import sys
from pathlib import Path

from .imports import normalize_neighbor_row

SOURCE = "os_neighbor_table"
_MAX_ROWS = 10_000
_PROC_ARP = Path("/proc/net/arp")


def read_neighbor_rows() -> list[dict]:
    """Rows shaped like the Windows reader's: IPAddress, LinkLayerAddress, State. Raises OSError when unavailable."""
    if sys.platform == "win32":
        from .windows_neighbors import NeighborTableError, read_windows_neighbors
        try:
            return read_windows_neighbors()
        except NeighborTableError as error:
            raise OSError(str(error)) from None
    rows = []
    with _PROC_ARP.open(encoding="ascii", errors="replace") as stream:
        next(stream, None)
        for line in stream:
            parts = line.split()
            if len(parts) < 6 or len(rows) >= _MAX_ROWS:
                continue
            # Flag 0x2 marks a completed resolution (it also covers stale rows); incomplete rows carry no usable MAC.
            try:
                completed = int(parts[2], 16) & 0x2
            except ValueError:
                continue
            if completed:
                rows.append({"IPAddress": parts[0], "LinkLayerAddress": parts[3]})
    return rows


def neighbor_macs(addresses, reader=read_neighbor_rows) -> dict[str, str]:
    """MAC per requested address; {} when the table is unreadable."""
    wanted = addresses if isinstance(addresses, (set, frozenset)) else set(addresses)
    try:
        rows = reader()
    except (OSError, ValueError, StopIteration):
        return {}
    found: dict[str, set] = {}
    for row in rows[:_MAX_ROWS] if isinstance(rows, list) else []:
        try:
            data, _ = normalize_neighbor_row(row)
        except (ValueError, AttributeError):
            continue
        if data["ip"] in wanted:
            found.setdefault(data["ip"], set()).add(data["mac"])
    return {address: next(iter(macs)) for address, macs in found.items() if len(macs) == 1}
