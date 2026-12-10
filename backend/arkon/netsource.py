"""SET-03: tarmoq interfeyslarini o‘qish va audit ulanishlari uchun manba manzilni tanlash.

* Faqat OS bergan interfeys jadvali o‘qiladi. Operatsion tizimning tarmoq sozlamalari (manzil, marshrut, DNS, firewall)
  hech qachon o‘zgartirilmaydi; bu modul faqat ARKON o‘zi ochadigan TCP/UDP ulanishlarni tanlangan manzilga bog‘laydi.
* Tanlov ``{"name", "address"}`` ko‘rinishida saqlanadi. Saqlashda ham, audit boshlanishida ham interfeys mavjudligi va
  yoqilganligi tekshiriladi. Interfeys yo‘qolgan bo‘lsa audit boshlanmaydi: jimgina «avtomatik» marshrutga qaytilmaydi.
* Bog‘lanadigan kanallar: TCP port/TLS/banner tekshiruvi, ONVIF, RESTCONF, ulanish diagnostikasi, SSH (paramiko), LDAPS (ldap3)
  va SNMP. Windows WinRM/CIM ulanishini Windows PowerShell o‘zi ochadi; unga manba manzil berib bo‘lmaydi va u OS marshrutidan
  foydalanadi. Nuclei alohida dastur (tashqi jarayon) bo‘lib, o‘z ulanishini o‘zi ochadi: unga ham manba manzil berilmaydi. IPv6 nishonlar
  ham OS marshruti bilan ulanadi (tanlanadigan manba manzil faqat IPv4). Bu cheklovlar auditning ``network`` blokida ochiq yoziladi.
"""
from __future__ import annotations

import contextlib
import ipaddress
import socket
import threading

from .local_networks import _VIRTUAL

BOUND_CHANNELS = ("TCP port va TLS tekshiruvi", "ONVIF", "RESTCONF", "ulanish diagnostikasi", "SSH", "LDAPS", "SNMP")
UNBOUND_CHANNELS = ("Windows WinRM/CIM (Windows PowerShell o‘zi ulanadi)", "Nuclei (alohida dastur o‘zi ulanadi)", "IPv6 nishonlar")
DEFAULT_LABEL = "Avtomatik (operatsion tizim tanlaydi)"

_lock = threading.RLock()
_active: dict = {"address": None}
_users = 0


# -- reading ------------------------------------------------------------------------------------------------------
def read_interface_rows() -> list[dict]:
    """One row per interface address: ``{"name", "family": 4|6, "address", "netmask", "isUp"}``. Raises OSError/ImportError."""
    import psutil

    stats = psutil.net_if_stats()
    rows = []
    for name, values in psutil.net_if_addrs().items():
        state = stats.get(name)
        for value in values:
            if value.family == socket.AF_INET:
                family = 4
            elif value.family == socket.AF_INET6:
                family = 6
            else:
                continue
            rows.append({"name": name, "family": family, "address": value.address, "netmask": value.netmask,
                         "isUp": bool(state.isup) if state else None})
    return rows


def _rows(reader):
    rows = (reader or read_interface_rows)()
    if not isinstance(rows, list):
        raise OSError("interface table is not a list")
    return rows


def _prefix(netmask, family):
    try:
        if family == 4 and netmask:
            return ipaddress.IPv4Network(f"0.0.0.0/{netmask}").prefixlen
        if family == 6 and netmask:
            return ipaddress.IPv6Network(f"::/{netmask}").prefixlen
    except ValueError:
        return None
    return None


def list_interfaces(reader=None) -> dict:
    """Read-only list for the settings page: name, up/down, addresses. Nothing is sent and nothing is changed."""
    try:
        rows = _rows(reader)
    except Exception:  # the OS did not answer: say so instead of showing an empty "no interfaces" list
        return {"available": False, "interfaces": [], "default": DEFAULT_LABEL,
                "message": "Bu kompyuterning tarmoq interfeyslarini o‘qib bo‘lmadi. «Avtomatik» tanlov ishlayveradi."}
    grouped: dict[str, dict] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or "").strip()[:64]
        if not name:
            continue
        raw_address = str(row.get("address") or "").split("%", 1)[0].strip()
        try:
            address = ipaddress.ip_address(raw_address)
        except ValueError:
            continue
        family = address.version
        item = grouped.setdefault(name, {"name": name, "isUp": row.get("isUp"), "virtual": bool(_VIRTUAL.search(name)), "addresses": []})
        if row.get("isUp") is False:
            item["isUp"] = False
        item["addresses"].append({
            "family": f"IPv{family}", "address": str(address), "prefix": _prefix(row.get("netmask"), family),
            "selectable": family == 4 and not (address.is_multicast or address.is_unspecified),
            "loopback": address.is_loopback, "linkLocal": address.is_link_local})
    interfaces = sorted(grouped.values(), key=lambda item: (item["virtual"], item["name"].lower()))
    for item in interfaces:
        item["addresses"].sort(key=lambda a: (a["family"], a["address"]))
        item["state"] = "up" if item["isUp"] else ("down" if item["isUp"] is False else "unknown")
    return {"available": True, "interfaces": interfaces, "default": DEFAULT_LABEL,
            "message": "" if interfaces else "Tarmoq interfeysi topilmadi.",
            "bound": list(BOUND_CHANNELS), "notBound": list(UNBOUND_CHANNELS)}


# -- choosing -----------------------------------------------------------------------------------------------------
def _clean_choice(value):
    if value is None or value == "" or value == {}:
        return None
    if not isinstance(value, dict) or set(value) - {"name", "address"}:
        raise ValueError("Tarmoq interfeysi tanlovi «name» va «address» maydonlaridan iborat bo‘lishi kerak.")
    address = value.get("address")
    if not isinstance(address, str) or not address.strip():
        raise ValueError("Interfeys manzilini tanlang yoki «Avtomatik» qoldiring.")
    try:
        parsed = ipaddress.ip_address(address.strip())
    except ValueError as error:
        raise ValueError("Manba manzil to‘g‘ri IPv4 manzil bo‘lishi kerak.") from error
    if parsed.version != 4 or parsed.is_multicast or parsed.is_unspecified:
        raise ValueError("Manba manzil sifatida faqat shu kompyuterning oddiy IPv4 manzili tanlanadi.")
    name = value.get("name")
    if name is not None and (not isinstance(name, str) or len(name) > 64):
        raise ValueError("Interfeys nomi noto‘g‘ri.")
    return {"name": (name or "").strip(), "address": str(parsed)}


def check_choice(value, reader=None, *, at_start=False):
    """Return the normalised choice (or None for the automatic route), after proving that it exists and is up right now.

    ``at_start`` only changes the wording of the refusal: the audit is not started, and no other route is used instead."""
    choice = _clean_choice(value)
    if choice is None:
        return None
    try:
        rows = _rows(reader)
    except Exception as error:
        raise ValueError("Tarmoq interfeyslarini o‘qib bo‘lmadi, shu sababli tanlangan interfeys tekshirilmadi."
                         + (" Audit boshlanmadi." if at_start else " Tanlov saqlanmadi.")) from error
    owners = []
    for row in rows:
        if not isinstance(row, dict) or row.get("family") not in (4, None):
            continue
        if str(row.get("address") or "").strip() == choice["address"]:
            owners.append(row)
    if choice["name"]:
        owners = [row for row in owners if str(row.get("name") or "").strip() == choice["name"]]
    label = (choice["name"] + " · " if choice["name"] else "") + choice["address"]
    if not owners:
        raise ValueError(("Tanlangan tarmoq interfeysi (" + label + ") hozir topilmadi. Audit boshlanmadi; Sozlamalar → Umumiy bo‘limida "
                          "interfeysni qayta tanlang yoki «Avtomatik»ni qoldiring.") if at_start else
                         ("Bunday interfeys yoki manzil bu kompyuterda topilmadi (" + label + "). Ro‘yxatdan tanlang."))
    if all(row.get("isUp") is False for row in owners):
        raise ValueError(("Tanlangan tarmoq interfeysi (" + label + ") o‘chiq. Audit boshlanmadi; interfeysni yoqing yoki Sozlamalarda boshqasini tanlang.")
                         if at_start else ("Tanlangan interfeys (" + label + ") hozir o‘chiq. Yoqilgan interfeysni tanlang."))
    if not choice["name"]:
        choice["name"] = str(owners[0].get("name") or "").strip()[:64]
    return choice


def description(choice):
    """The ``network`` block recorded in an audit that used a chosen source address (and nowhere else)."""
    return {"interface": choice["name"], "sourceAddress": choice["address"], "boundChannels": list(BOUND_CHANNELS),
            "notBound": list(UNBOUND_CHANNELS),
            "note": "Manba manzil faqat ARKON o‘zi ochgan ulanishlarga qo‘llandi; operatsion tizim sozlamalari o‘zgartirilmadi."}


# -- applying -----------------------------------------------------------------------------------------------------
@contextlib.contextmanager
def bound(address):
    """Inside the block every connection ARKON opens leaves from ``address`` (an IPv4 text); a falsy ``address`` changes nothing.

    Blocks may overlap (one per host being inspected): the binding stays until the last of them ends. Two different addresses can
    never be active together, because an audit, a retest and a credential test never run at the same time."""
    if not address:
        yield
        return
    global _users
    with _lock:
        if _users and _active["address"] != address:
            raise RuntimeError("Boshqa manba manzil bilan ulanishlar hali tugamagan.")
        _active["address"] = address
        _users += 1
    try:
        yield
    finally:
        with _lock:
            _users -= 1
            if _users == 0:
                _active["address"] = None


def current():
    with _lock:
        return _active["address"]


def source_for(target_ip):
    """``(source_ip, 0)`` for ``socket.create_connection(source_address=...)``, or None: no choice made or the target is IPv6."""
    address = current()
    if not address:
        return None
    try:
        if ipaddress.ip_address(str(target_ip).split("%", 1)[0]).version != 4:
            return None
    except ValueError:
        return None
    return (address, 0)


def create_connection(address, timeout=None):
    """``socket.create_connection`` that leaves from the chosen source address, if there is one."""
    source = source_for(address[0])
    if source is None:
        return socket.create_connection(address, timeout=timeout)
    return socket.create_connection(address, timeout=timeout, source_address=source)
