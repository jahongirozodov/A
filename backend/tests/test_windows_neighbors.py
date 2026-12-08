"""Exercise the Windows SDK boundary with synthetic native buffers."""
from __future__ import annotations

import ctypes
import ipaddress
import struct
import unittest
from unittest.mock import Mock, patch

from arkon import windows_neighbors


def native_row(ip, *, interface=5, state=4, family=None, mac_length=6):
    """A MIB_IPNET_ROW2 encoded independently of the ctypes definitions."""
    address = ipaddress.ip_address(ip)
    ip_bytes = address.packed
    family = family if family is not None else (2 if address.version == 4 else 23)
    offset = 4 if address.version == 4 else 8
    row = bytearray(88)
    struct.pack_into("<H", row, 0, family)
    row[offset:offset + len(ip_bytes)] = ip_bytes
    if address.version == 6:
        struct.pack_into("<I", row, 24, int(address.scope_id or 0))
    struct.pack_into("<I", row, 28, interface)
    row[40:46] = b"\x02\x12\x34\xab\xcd\xef"
    struct.pack_into("<II", row, 72, mac_length, state)
    return row


def native_api(*rows, count=None, result=0, allocated=True):
    """Return a double for the two DLL calls and hold its buffer alive."""
    payload = struct.pack("<I4x", len(rows) if count is None else count) + b"".join(rows)
    memory = ctypes.create_string_buffer(payload)
    address = ctypes.addressof(memory) if allocated else None

    def get(family, output):
        ctypes.cast(output, ctypes.POINTER(ctypes.c_void_p))[0] = address
        return result

    dll = Mock(GetIpNetTable2=Mock(side_effect=get), FreeMibTable=Mock())
    return dll, memory


class WindowsNeighborReaderTests(unittest.TestCase):
    def test_uses_both_address_families_with_sdk_row_alignment(self):
        dll, memory = native_api(
            native_row("192.0.2.9", interface=7, state=5),
            native_row("2001:db8::4", interface=20, state=4),
            native_row("fe80::9%12", interface=12, state=6),
        )
        with patch.object(windows_neighbors, "_load_ip_helper", return_value=dll):
            rows = windows_neighbors.read_windows_neighbors()

        self.assertEqual(rows, [
            {"IPAddress": "192.0.2.9", "LinkLayerAddress": "02:12:34:ab:cd:ef", "State": "Reachable", "InterfaceIndex": "7"},
            {"IPAddress": "2001:db8::4", "LinkLayerAddress": "02:12:34:ab:cd:ef", "State": "Stale", "InterfaceIndex": "20"},
            {"IPAddress": "fe80::9%12", "LinkLayerAddress": "02:12:34:ab:cd:ef", "State": "Permanent", "InterfaceIndex": "12"},
        ])
        self.assertEqual(dll.GetIpNetTable2.call_args.args[0], 0)
        dll.GetIpNetTable2.assert_called_once()
        dll.FreeMibTable.assert_called_once()
        self.assertEqual(ctypes.cast(dll.FreeMibTable.call_args.args[0], ctypes.c_void_p).value, ctypes.addressof(memory))

    def test_skips_unsupported_families_and_link_layer_sizes(self):
        dll, memory = native_api(
            native_row("192.0.2.10", family=42),
            native_row("192.0.2.11", mac_length=0),
            native_row("192.0.2.12", mac_length=7),
            native_row("192.0.2.13", mac_length=33),
        )
        with patch.object(windows_neighbors, "_load_ip_helper", return_value=dll):
            self.assertEqual(windows_neighbors.read_windows_neighbors(), [])
        dll.FreeMibTable.assert_called_once()
        self.assertEqual(ctypes.cast(dll.FreeMibTable.call_args.args[0], ctypes.c_void_p).value, ctypes.addressof(memory))

    def test_no_data_can_have_an_empty_buffer_or_no_buffer(self):
        for result, allocated in ((0, True), (1168, False), (1168, True)):
            with self.subTest(result=result, allocated=allocated):
                dll, memory = native_api(result=result, allocated=allocated)
                with patch.object(windows_neighbors, "_load_ip_helper", return_value=dll):
                    self.assertEqual(windows_neighbors.read_windows_neighbors(), [])
                if allocated:
                    dll.FreeMibTable.assert_called_once()
                    self.assertEqual(ctypes.cast(dll.FreeMibTable.call_args.args[0], ctypes.c_void_p).value, ctypes.addressof(memory))
                else:
                    dll.FreeMibTable.assert_not_called()

    def test_excess_count_is_rejected_before_reading_any_rows(self):
        dll, memory = native_api(count=10001)
        with patch.object(windows_neighbors, "_load_ip_helper", return_value=dll):
            with self.assertRaises(windows_neighbors.NeighborTableError):
                windows_neighbors.read_windows_neighbors()
        dll.FreeMibTable.assert_called_once()
        self.assertEqual(ctypes.cast(dll.FreeMibTable.call_args.args[0], ctypes.c_void_p).value, ctypes.addressof(memory))

    def test_native_error_is_reported_without_returning_cached_rows(self):
        dll, memory = native_api(native_row("192.0.2.14"), result=5)
        with patch.object(windows_neighbors, "_load_ip_helper", return_value=dll):
            with self.assertRaises(windows_neighbors.NeighborTableError) as error:
                windows_neighbors.read_windows_neighbors()
        self.assertNotIn("192.0.2.14", str(error.exception))
        dll.FreeMibTable.assert_called_once()
        self.assertEqual(ctypes.cast(dll.FreeMibTable.call_args.args[0], ctypes.c_void_p).value, ctypes.addressof(memory))

    def test_platform_without_windows_reports_unavailable(self):
        with patch.object(windows_neighbors.sys, "platform", "linux"):
            with self.assertRaisesRegex(windows_neighbors.NeighborTableError, "Windows"):
                windows_neighbors.read_windows_neighbors()
