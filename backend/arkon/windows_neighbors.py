"""Read the Windows IP Helper neighbor table without initiating network traffic."""
from __future__ import annotations

import ctypes
import ipaddress
import sys


MAX_NEIGHBOR_ROWS = 10_000
_AF_UNSPEC, _AF_INET, _AF_INET6 = 0, 2, 23
_ERROR_NOT_FOUND = 1168
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
_STATES = ("Unreachable", "Incomplete", "Probe", "Delay", "Stale", "Reachable", "Permanent")
_READ_ERROR = "Windows qo‘shnilar jadvalini o‘qib bo‘lmadi."


class NeighborTableError(RuntimeError):
    """The local operating system could not provide a usable table."""


class _SockaddrIn(ctypes.Structure):
    _fields_ = [
        ("family", ctypes.c_uint16),
        ("port", ctypes.c_uint16),
        ("address", ctypes.c_ubyte * 4),
        ("padding", ctypes.c_ubyte * 8),
    ]


class _SockaddrIn6(ctypes.Structure):
    _fields_ = [
        ("family", ctypes.c_uint16),
        ("port", ctypes.c_uint16),
        ("flow_info", ctypes.c_uint32),
        ("address", ctypes.c_ubyte * 16),
        ("scope_id", ctypes.c_uint32),
    ]


class _SockaddrInet(ctypes.Union):
    _fields_ = [
        ("ipv4", _SockaddrIn),
        ("ipv6", _SockaddrIn6),
        ("family", ctypes.c_uint16),
    ]


# MIB_IPNET_ROW2 includes the alignment of NET_LUID and the full reachability union.
class _IpNetRow(ctypes.Structure):
    _fields_ = [
        ("address", _SockaddrInet),
        ("interface_index", ctypes.c_uint32),
        ("interface_luid", ctypes.c_uint64),
        ("physical_address", ctypes.c_ubyte * 32),
        ("physical_address_length", ctypes.c_uint32),
        ("state", ctypes.c_int32),
        ("flags", ctypes.c_ubyte),
        ("reachability_time", ctypes.c_uint32),
    ]


class _IpNetTable(ctypes.Structure):
    _fields_ = [
        ("count", ctypes.c_uint32),
        ("rows", _IpNetRow * 1),
    ]


def _load_ip_helper():
    if sys.platform != "win32":
        raise NeighborTableError("Qo‘shnilar jadvalini avtomatik o‘qish Windows tizimida mavjud.")
    try:
        return ctypes.WinDLL("iphlpapi.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    except OSError:
        raise NeighborTableError(_READ_ERROR) from None


def _decode_row(row):
    if row.physical_address_length != 6:
        return None

    if row.address.family == _AF_INET:
        address = str(ipaddress.IPv4Address(bytes(row.address.ipv4.address)))
    elif row.address.family == _AF_INET6:
        ipv6 = row.address.ipv6
        address = str(ipaddress.IPv6Address(bytes(ipv6.address)))
        if ipv6.scope_id:
            address += f"%{ipv6.scope_id}"
    else:
        return None

    return {
        "IPAddress": address,
        "LinkLayerAddress": bytes(row.physical_address[:6]).hex(":"),
        "State": _STATES[row.state] if 0 <= row.state < len(_STATES) else "Unknown",
        "InterfaceIndex": str(row.interface_index),
    }


def read_windows_neighbors() -> list[dict[str, str]]:
    """Return supported entries from the local table and release its native buffer."""
    helper = _load_ip_helper()
    table_pointer = ctypes.POINTER(_IpNetTable)
    try:
        get_table = helper.GetIpNetTable2
        free_table = helper.FreeMibTable
    except AttributeError:
        raise NeighborTableError(_READ_ERROR) from None
    get_table.argtypes = [ctypes.c_uint16, ctypes.POINTER(table_pointer)]
    get_table.restype = ctypes.c_uint32
    free_table.argtypes = [ctypes.c_void_p]
    free_table.restype = None

    table = table_pointer()
    try:
        result = get_table(_AF_UNSPEC, ctypes.byref(table))
        if result == _ERROR_NOT_FOUND:
            return []
        if result != 0 or not table:
            raise NeighborTableError(_READ_ERROR)

        count = table.contents.count
        if count > MAX_NEIGHBOR_ROWS:
            raise NeighborTableError("Windows qo‘shnilar jadvali 10 000 qatordan oshdi.")

        # The SDK may align the first row after the count and includes padding in row strides.
        start = ctypes.addressof(table.contents) + _IpNetTable.rows.offset
        rows = ctypes.cast(start, ctypes.POINTER(_IpNetRow))
        observations = []
        for index in range(count):
            observation = _decode_row(rows[index])
            if observation is not None:
                observations.append(observation)
        return observations
    except OSError:
        raise NeighborTableError(_READ_ERROR) from None
    finally:
        if table:
            free_table(table)
