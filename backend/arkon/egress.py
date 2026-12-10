"""SEC-16: no telemetry and a default-deny outbound guard.

The product sends nothing anywhere on its own. While the guard is installed, every TCP connect, UDP send and host-name lookup made through Python's
``socket`` module is refused unless it goes to the loopback interface or to a target the operator approved for the audit that is running right now:

* ``permit(addresses, hostnames)`` is called by the audit engine with the concrete addresses of the approved scope (exclusions are already removed
  from them, so an excluded address is never reachable) and is released when the audit ends, however it ends;
* ``resolving(names)`` allows the lookup of exactly the host names the operator typed into the scope, only while the scope is being resolved;
* everything else raises ``EgressDenied`` (a ``PermissionError``) and is counted; the application then reports the connection as failed.

Limit, stated plainly: this guards Python sockets, which carry every protocol the application speaks itself (TCP checks, TLS, HTTP, SSH, LDAP, SNMP,
ONVIF). Child programs it starts (PowerShell for WinRM, the Nuclei binary) open their own sockets and are only as bounded as their arguments, which
are always the audited address."""
from __future__ import annotations

import contextlib
import ipaddress
import itertools
import socket
import threading
from collections import deque


class EgressDenied(PermissionError):
    """The connection was refused by the default-deny outbound guard."""


_lock = threading.RLock()
_installs = 0
_originals: dict = {}
_permits: dict[int, tuple[frozenset, frozenset]] = {}
_sequence = itertools.count(1)
_denied = {"count": 0, "recent": deque(maxlen=20)}
LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain"})


def _address_of(value):
    text = str(value).split("%", 1)[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _refuse(host, port=None):
    with _lock:
        _denied["count"] += 1
        _denied["recent"].append(f"{host}:{port}" if port is not None else str(host))
    raise EgressDenied(f"Tashqi ulanish rad etildi (default-deny): {host}")


def is_allowed(host) -> bool:
    """True for loopback and for a target approved by a running audit."""
    if isinstance(host, bytes):
        host = host.decode("ascii", "ignore")
    if not isinstance(host, str):
        return False
    if host == "" or host == "<broadcast>":
        return False
    address = _address_of(host)
    with _lock:
        if address is None:
            name = host.rstrip(".").casefold()
            return name in LOOPBACK_NAMES or any(name in names for _, names in _permits.values())
        if address.is_loopback:
            return True
        text = str(address)
        return any(text in addresses for addresses, _ in _permits.values())


def _check_address(sock, address):
    if sock.family not in (socket.AF_INET, socket.AF_INET6):
        return  # local IPC (AF_UNIX, socketpair) is not a network connection
    if not isinstance(address, tuple) or not address:
        _refuse(address)
    if not is_allowed(address[0]):
        _refuse(address[0], address[1] if len(address) > 1 else None)


def _check_name(host):
    if host is None or host == "" or isinstance(host, int):
        return
    if isinstance(host, bytes):
        host = host.decode("ascii", "ignore")
    address = _address_of(host)
    if address is not None:
        return  # a literal needs no lookup; the connect that follows is checked
    if not is_allowed(host):
        _refuse(host)


def install():
    """Start enforcing. Counted, so two owners (the lifespan and the launcher) can both install and one uninstall does not disarm the other."""
    global _installs
    with _lock:
        _installs += 1
        if _installs > 1:
            return
        sock_class = socket.socket
        _originals.update(connect=sock_class.connect, connect_ex=sock_class.connect_ex, sendto=sock_class.sendto,
                          getaddrinfo=socket.getaddrinfo, gethostbyname=socket.gethostbyname, gethostbyname_ex=socket.gethostbyname_ex)
        original = dict(_originals)

        def connect(self, address):
            _check_address(self, address)
            return original["connect"](self, address)

        def connect_ex(self, address):
            _check_address(self, address)
            return original["connect_ex"](self, address)

        def sendto(self, data, *arguments):
            _check_address(self, arguments[-1] if arguments else None)
            return original["sendto"](self, data, *arguments)

        def getaddrinfo(host, *arguments, **keywords):
            _check_name(host)
            return original["getaddrinfo"](host, *arguments, **keywords)

        def gethostbyname(host):
            _check_name(host)
            return original["gethostbyname"](host)

        def gethostbyname_ex(host):
            _check_name(host)
            return original["gethostbyname_ex"](host)

        sock_class.connect, sock_class.connect_ex, sock_class.sendto = connect, connect_ex, sendto
        socket.getaddrinfo, socket.gethostbyname, socket.gethostbyname_ex = getaddrinfo, gethostbyname, gethostbyname_ex


def uninstall():
    global _installs
    with _lock:
        if _installs == 0:
            return
        _installs -= 1
        if _installs:
            return
        sock_class = socket.socket
        sock_class.connect, sock_class.connect_ex, sock_class.sendto = _originals["connect"], _originals["connect_ex"], _originals["sendto"]
        socket.getaddrinfo, socket.gethostbyname, socket.gethostbyname_ex = _originals["getaddrinfo"], _originals["gethostbyname"], _originals["gethostbyname_ex"]
        _originals.clear()


def installed() -> bool:
    return _installs > 0


def permit(addresses=(), hostnames=()) -> int:
    """Approve concrete addresses (and the host names that resolve to them) until ``release``. Returns the token to release."""
    approved = frozenset(str(_address_of(item)) for item in addresses if _address_of(item) is not None)
    names = frozenset(str(item).rstrip(".").casefold() for item in hostnames)
    with _lock:
        token = next(_sequence)
        _permits[token] = (approved, names)
        return token


def release(token) -> None:
    with _lock:
        _permits.pop(token, None)


@contextlib.contextmanager
def resolving(names):
    """Allow the lookup of exactly these host names, only for the duration of the block (the scope is being resolved)."""
    token = permit((), names)
    try:
        yield
    finally:
        release(token)


@contextlib.contextmanager
def allowed(addresses=(), hostnames=()):
    token = permit(addresses, hostnames)
    try:
        yield
    finally:
        release(token)


def status() -> dict:
    with _lock:
        return {"policy": "default-deny", "installed": installed(), "telemetry": False,
                "approvedAddresses": sum(len(addresses) for addresses, _ in _permits.values()), "activeApprovals": len(_permits),
                "denied": _denied["count"], "recentDenied": list(_denied["recent"]),
                "scope": "Python soketlari (TCP, UDP, nom qidirish). Dastur ishga tushiradigan tashqi dasturlar (PowerShell, Nuclei) bu qo‘riqchidan tashqarida; ularga faqat auditdagi manzil beriladi."}


def reset_counters() -> None:
    with _lock:
        _denied["count"] = 0
        _denied["recent"].clear()
