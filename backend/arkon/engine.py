"""Local asynchronous audit coordinator with explicit scope and evidence.

The engine has no public listener and does not persist credentials. The desktop
API supplies scoped vault records and an incremental snapshot persistence hook.
"""
from __future__ import annotations

import copy
import ipaddress
import platform
import socket
import threading
import time
import uuid
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Callable

from .ad_controls import CONTROL_IDS as AD_CONTROL_IDS, ad_checks, ad_summary
from .camera_controls import camera_checks, read as read_onvif_check
from .camera_lifecycle import camera_lifecycle_checks
from .collectors import capabilities, collect_for_host
from .device_lifecycle import lifecycle_checks
from .device_snmp import device_role, firmware_observation
from .distribution_fixes import parse_source_rpm
from .iot_controls import iot_checks
from .knowledge_catalog import InventoryMatches, InventoryVersion
from .neighbor_correlation import SOURCE as NEIGHBOR_SOURCE, neighbor_macs
from .network import DEFAULT_PORTS, check, clean_text, evidence, inspect_host, stable_id, utc_now
from .network_policy import add_policy_facts
from . import egress, netsource, redaction
from .local_networks import read_local_interfaces
from .device_classification import apply_classification
from .preflight import build_preflight, read_default_gateway, read_default_route
from .printer_controls import printer_checks
from .scope import ScopePlan, _interval as _scope_interval, _tokens as _scope_tokens, address_in_scope, parse_scope
from .linux_analysis import linux_checks
from .windows_controls import CONTROL_IDS as WINDOWS_CONTROL_IDS, windows_checks, read as read_windows_check
from .windows_hardening import HARDENING_CONTROL_IDS as WINDOWS_HARDENING_IDS, hardening_checks
from .windows_hardening_read import OPTIONAL_RAW_IDS as WINDOWS_OPTIONAL_RAW_IDS


PHASES = [
    {"key": "preflight", "label": "Tayyorgarlik", "index": 0},
    {"key": "discovery", "label": "Qurilmalarni aniqlash", "index": 1},
    {"key": "checking", "label": "Xavfsizlik tekshiruvi", "index": 2},
    {"key": "reporting", "label": "Natijalarni tayyorlash", "index": 3},
    {"key": "complete", "label": "Yakunlandi", "index": 4},
]
KnowledgeMatcher = Callable[[list[InventoryVersion]], InventoryMatches]
# Windows controls judged from the stored raw checks (which already decide the module status), like the CAM-/PRN-/IOT- controls.
# The raw checks of optional components (TPM, RSoP, VSS, Run keys ...) are excluded too: a machine without one must not make the module "limited".
WINDOWS_DERIVED_IDS = frozenset(WINDOWS_CONTROL_IDS) | frozenset(WINDOWS_HARDENING_IDS) | WINDOWS_OPTIONAL_RAW_IDS | {"WIN-05", "WIN-DCSETTINGS"}
AD_DERIVED_IDS = frozenset(AD_CONTROL_IDS)  # AD-001 ... AD-024 are judged from the raw AD-DIR-* checks, which decide the module status themselves
# QA-24: the derived-control modules a host passes through after collection. A module that stops with an unexpected error shows up as ``MODULE-<NAME>``.
MODULE_TITLES = {
    "AUTHENTICATED": "Hisob bilan tekshiruv moduli", "KNOWLEDGE": "Oflayn ma’lumotlar bazasi bilan solishtirish moduli", "NUCLEI": "Nuclei shablonlari moduli", "LIFECYCLE": "Qurilma hayot sikli moduli",
    "CAMERA": "Kamera nazoratlari moduli", "DEVICE": "Printer va IoT nazoratlari moduli", "WINDOWS": "Windows nazoratlari moduli",
    "AD": "Active Directory nazoratlari moduli", "LINUX": "Linux nazoratlari moduli", "CLASSIFICATION": "Qurilma rolini aniqlash moduli",
    "POLICY": "Siyosat faktlari moduli",
}
MODULE_FAILED = ("Modul kutilmagan xato bilan to‘xtadi; uning natijasi saqlanmadi va «o‘tdi» deb hisoblanmaydi. "
                 "Boshqa modullar va boshqa qurilmalar tekshiruvi davom etdi.")
MODULE_FAILED_COVERAGE = "Modullardan biri kutilmagan xato bilan to‘xtadi; uning nazoratlari baholanmadi. Tekshiruvlar ro‘yxatida ko‘rsatilgan."


def _integer(value, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} butun son bo‘lishi kerak.")
    if isinstance(value, str) and not value.isdigit():
        raise ValueError(f"{name} butun son bo‘lishi kerak.")
    if not isinstance(value, (str, int)):
        raise ValueError(f"{name} butun son bo‘lishi kerak.")
    number = int(value)
    if not minimum <= number <= maximum:
        raise ValueError(f"{name} {minimum}–{maximum} oralig‘ida bo‘lishi kerak.")
    return number


def _authorization(value: dict) -> datetime:
    if not isinstance(value, dict) or value.get("confirmed") is not True:
        raise ValueError("Audit uchun vakolat tasdig‘i talab qilinadi.")
    raw = value.get("expiresAt")
    if not isinstance(raw, str):
        raise ValueError("Vakolatning expiresAt muddati kiritilmagan.")
    try:
        expiry = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except (ValueError, TypeError) as error:
        raise ValueError("Vakolat muddati ISO sana-vaqt shaklida bo‘lishi kerak.") from error
    if expiry.tzinfo is None:
        raise ValueError("Vakolat muddati timezone bilan kiritilishi kerak.")
    expiry = expiry.astimezone(timezone.utc)
    if expiry <= datetime.now(timezone.utc):
        raise ValueError("Audit vakolatining muddati tugagan.")
    return expiry


def _local_inventory() -> dict:
    inventory = {"hostname": socket.gethostname(), "os": platform.system(),
                 "osRelease": platform.release(), "architecture": platform.machine(),
                 "interfaces": [], "domainMembershipRequired": False}
    try:
        import psutil
        for name, values in psutil.net_if_addrs().items():
            rows = []
            for value in values:
                if value.family in (socket.AF_INET, socket.AF_INET6):
                    rows.append({"address": value.address, "netmask": value.netmask})
            inventory["interfaces"].append({"name": name, "addresses": rows})
    except (ImportError, OSError):
        inventory["interfaceLimitation"] = "Lokal interfeys inventari olinmadi."
    return inventory


def _read_preflight_sources():
    try:
        interfaces = read_local_interfaces()
    except Exception:
        interfaces = []
    route = read_default_route()
    return interfaces, route, read_default_gateway() if route == "present" else None


def _inventory_proof(checks, check_id, method):
    observations = [item for item in checks if item.get("id") == check_id]
    if len(observations) != 1 or observations[0].get("outcome") != "observed":
        return None
    proof = observations[0].get("evidence")
    if not isinstance(proof, dict) or proof.get("method") != method:
        return None
    details = proof.get("details")
    if not isinstance(details, dict) or details.get("truncated") is not False:
        return None
    if method == "ssh_read_only" and not (
        details.get("check") == check_id and type(details.get("exitCode")) is int and details["exitCode"] == 0
        and details.get("outputAltered") is False and isinstance(details.get("output"), str)
    ):
        return None
    return proof


def _linux_os_release(output):
    fields = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in {"PRETTY_NAME", "NAME", "VERSION_ID", "ID", "VERSION_CODENAME"}:
            continue
        if key in fields:
            return {}
        value = value.strip()
        if value.startswith(('"', "'")):
            if len(value) < 2 or not value.endswith(value[0]):
                return {}
            value = value[1:-1]
        fields[key] = value
    return fields


# More rows than a complete package answer can hold (the read is cut at 512 KiB), so the cap never drops a package silently.
_MAX_PACKAGE_ROWS = 50000
MAX_HOSTS_LIMIT = 65536  # technical load boundary of one audit; the licence adds no count limit (SET-21)
MAX_CONCURRENCY = 64


def _installed_package_versions(output):
    # Both package commands emit newline-delimited rows. A terminal fragment is not a version observation.
    for line in output.split("\n")[:-1][:_MAX_PACKAGE_ROWS]:
        fields = line.split("\t")
        if len(fields) not in (4, 5, 6):
            continue
        manager, product, qualifier, version = fields[:4]
        if manager == "dpkg" and qualifier == "installed" and len(fields) != 5:
            source, source_version = fields[4:] or (None, None)
            yield product, version, manager, source, source_version
        elif manager == "rpm" and len(fields) in (4, 5):
            release_version, separator, release = version.strip().partition("-")
            if not separator or not release_version or not release or "(none)" in (release_version, release):
                continue
            if qualifier in {"(none)", "0"}:
                epoch = None
            elif len(qualifier) <= 10 and qualifier.isascii() and qualifier.isdecimal() and not qualifier.startswith("0"):
                epoch = qualifier
            else:
                continue
            source = parse_source_rpm(fields[4], epoch) if len(fields) == 5 else None
            yield (product, f"{epoch}:{version.strip()}" if epoch else version, manager, *(source or (None, None)))


def _single_cim(checks, key):
    proof = _inventory_proof(checks, "WIN-" + key.upper(), "winrm_https_cim")
    if proof is not None:
        details = proof["details"]
        rows = details.get("records")
        if details.get("query") == key and isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict):
            return rows[0], proof.get("sha256")
    return {}, None


def _windows_architecture(os_architecture, system_type):
    if not isinstance(os_architecture, str) or not isinstance(system_type, str):
        return None
    key = os_architecture.strip().casefold(), system_type.strip().casefold()
    return {("64-bit", "x64-based pc"): "x64", ("64-bit", "arm64-based pc"): "arm64",
            ("32-bit", "x86-based pc"): "x86", ("32-bit", "x64-based pc"): "x86"}.get(key)


def _windows_full_build(windows, build, digest):
    """Join the CIM version with the registry UBR only when both report the same build number."""
    version, number = windows.get("Version"), windows.get("BuildNumber")
    current, revision = build.get("CurrentBuildNumber"), build.get("UBR")
    if not digest or not isinstance(version, str) or not isinstance(number, str) or type(revision) is not int:
        return None, None
    parts = version.strip().split(".")
    if (len(parts) != 3 or not all(part.isascii() and part.isdecimal() for part in parts)
            or parts[2] != number.strip() or current != parts[2] or not 0 <= revision <= 999_999):
        return None, None
    return f"{version.strip()}.{revision}", digest


def _knowledge_observations(checks):
    products = {}

    def add(product, version, kind, check_id, digest, **context):
        if not all(isinstance(value, str) and value.strip().isprintable() and "\ufffd" not in value
                   for value in (product, version)):
            return
        product, version = product.strip(), version.strip()
        products.setdefault((product.casefold(), version, kind, context.get("source_package"), context.get("source_version")),
                            InventoryVersion(product, version, kind, check_id, digest, **context))

    linux = _inventory_proof(checks, "LIN-OS", "ssh_read_only")
    release = _linux_os_release(linux["details"]["output"]) if linux else {}

    packages = _inventory_proof(checks, "LIN-PACKAGES", "ssh_read_only")
    if packages:
        for product, version, manager, source, source_version in _installed_package_versions(packages["details"]["output"]):
            add(product, version, "linux-package", "LIN-PACKAGES", packages.get("sha256"), package_manager=manager,
                distro_id=release.get("ID"), distro_release=release.get("VERSION_CODENAME"),
                distro_version=release.get("VERSION_ID"),
                distro_evidence_sha256=linux.get("sha256") if linux else None,
                source_package=source, source_version=source_version)

    if linux:
        add(release.get("PRETTY_NAME") or release.get("NAME"), release.get("VERSION_ID"),
            "operating-system", "LIN-OS", linux.get("sha256"))

    windows, windows_digest = _single_cim(checks, "os")
    if windows:
        system, system_digest = _single_cim(checks, "computer")
        full_build, build_digest = _windows_full_build(windows, *_single_cim(checks, "osBuild"))
        add(windows.get("Caption"), windows.get("Version"), "operating-system", "WIN-OS", windows_digest,
            architecture=_windows_architecture(windows.get("OSArchitecture"), system.get("SystemType")),
            architecture_evidence_sha256=system_digest, full_build=full_build, build_evidence_sha256=build_digest)
    return list(products.values())


def _product_rows(products, matched, limit):
    """The products one offline knowledge lookup was asked about, each with ``checked``.

    ``checked`` is True only when the signed base could compare the product (it holds a rule for it) and no comparison for
    exactly this product was left open (an ambiguous CPE binding, or an installed version a fix rule could not be ordered
    against). A retest closes a CVE candidate only for a product that was positively checked: a product the base could not
    compare is unknown, never "version changed, so fixed".
    """
    open_names = {(str(row.get("observedProduct")).casefold(), str(row.get("observedVersion")), str(row.get("evidenceKind")))
                  for row in getattr(matched, "ambiguous", []) if isinstance(row, dict)}
    open_sources = {(row.get("sourcePackage"), row.get("installedSourceVersion"), row.get("inventoryEvidenceSha256"))
                    for row in getattr(matched, "unsupported", []) if isinstance(row, dict)}
    rows = []
    for index, item in enumerate(products[:limit]):
        left_open = ((item.product.casefold(), item.version, item.kind) in open_names
                     or (item.source_package, item.source_version, item.sha256) in open_sources)
        rows.append({"product": item.product, "version": item.version, "kind": item.kind,
                     "checked": index in matched.checked and not left_open})
    return rows


def _candidates_cut(device) -> bool:
    """True when the device's candidate list reached its size limit: a candidate missing from it is then not evidence of absence."""
    return any("500 yozuv chegarasiga" in str(note) for note in device.get("limitations", []))


def _web_banner_observations(checks):
    """Product and version a web server announced in a response header (WEB-02), numeric versions only.

    A header read as ambiguous (duplicate Server header) is not ``observed`` and is skipped, as is any
    banner whose version is not a plain dotted number: such a value would be guessed, not compared.
    """
    products = {}
    for item in checks:
        proof = item.get("evidence") if item.get("id") == "WEB-02" and item.get("outcome") == "observed" else None
        details = proof.get("details") if isinstance(proof, dict) else None
        if (not isinstance(details, dict) or proof.get("method") != "web_response_analysis"
                or proof.get("source") != "network" or details.get("basis") != "response_header"
                or not isinstance(details.get("products"), list)):
            continue
        for banner in details["products"]:
            if (not isinstance(banner, dict) or banner.get("numeric") is not True
                    or not isinstance(banner.get("product"), str) or not isinstance(banner.get("version"), str)
                    or not banner["product"].strip() or not banner["version"].strip()
                    or not banner["product"].strip().isprintable() or "\ufffd" in banner["product"]):
                continue
            product, version = banner["product"].strip(), banner["version"].strip()
            products.setdefault((product.casefold(), version),
                                InventoryVersion(product, version, "web-banner", "WEB-02", proof.get("sha256")))
    return list(products.values())


def _camera_firmware_observations(checks):
    """Manufacturer, model and firmware a camera or recorder reported through ONVIF (CAM-05), when all three are plain text."""
    info = read_onvif_check(checks, "ONVIF-DEVICE")
    if info is None:
        return []
    response, source = info
    vendor, model, version = (" ".join(str(response.get(key) or "").split()) for key in ("Manufacturer", "Model", "FirmwareVersion"))
    if (not vendor or not model or not version or len(version) > 128
            or not all(value.isprintable() and "\ufffd" not in value for value in (vendor, model, version))):
        return []
    return [InventoryVersion(f"{vendor} {model}", version, "camera-firmware", "ONVIF-DEVICE", source["evidence"].get("sha256"))]


def _device_firmware_observations(checks):
    """Manufacturer, model and firmware a printer or an IT IoT device reported about itself through standard SNMP MIBs, when all three are plain text."""
    found = firmware_observation(checks, device_role(checks))
    if found is None:
        return []
    product, version, kind, source = found
    return [InventoryVersion(product, version, kind, source["id"], (source.get("evidence") or {}).get("sha256"))]


def _windows_software_observations(checks):
    """Program name and version of every Uninstall registry entry (WIN-SOFTWARE) that carries a plain-text version.

    Only a complete list is used (not cut, no invalid or repeated row): a partial list would let a vulnerable program go unseen
    and the result would read as clean. A program with no version text cannot be compared and is left out."""
    got = read_windows_check(checks, "WIN-SOFTWARE", "software")
    if got is None or not got[1]:
        return []
    rows, _, source = got
    products = {}
    for row in rows:
        name, version = row.get("DisplayName"), row.get("DisplayVersion")
        if (isinstance(name, str) and isinstance(version, str) and name.strip() and version.strip() and len(version) <= 128
                and name.isprintable() and version.isprintable() and "\ufffd" not in name + version):
            products.setdefault((name.strip().casefold(), version.strip()),
                                InventoryVersion(name.strip(), version.strip(), "windows-software", "WIN-SOFTWARE", (source.get("evidence") or {}).get("sha256")))
    return list(products.values())


def _web_targets(device: dict, approved_ports) -> list[tuple[str, str, int]]:
    """Web services this audit itself confirmed (HTTP or HTTPS answered) on an approved port: [(scheme, ip, port)]."""
    targets = []
    for service in device.get("services", []):
        port = service.get("port")
        if not isinstance(port, int) or port not in approved_ports:
            continue
        if service.get("name") == "HTTP" and service.get("protocolConfirmed") is True:
            targets.append(("http", device["ip"], port))
        elif service.get("name") == "HTTPS" and service.get("url"):
            targets.append(("https", device["ip"], port))
    return targets


FOCUS_STAGES = frozenset({"network", "authenticated", "knowledge", "nuclei"})


def _focus(value):
    """A retest's focus: the one device stage set and the ports to probe (or None for a full audit)."""
    if value is None:
        return None
    stages = value.get("stages") if isinstance(value, dict) else None
    ports = value.get("ports") if isinstance(value, dict) else None
    if (not isinstance(stages, (set, frozenset, list, tuple)) or not stages or not set(stages) <= FOCUS_STAGES
            or not isinstance(ports, list) or len(ports) > 8 or any(type(port) is not int or not 1 <= port <= 65535 for port in ports)
            or ("network" in stages and not ports)):
        raise ValueError("Qayta tekshirish doirasi noto‘g‘ri.")
    return {"stages": frozenset(stages), "ports": list(dict.fromkeys(ports))}


_NUCLEI_REASONS = {
    "timeout": "Nuclei belgilangan vaqt chegarasida tugamadi; qisman natijalar nomzod sifatida saqlandi, tekshiruv to‘liq emas.",
    "cancelled": "Audit to‘xtatildi yoki pauza qilindi; Nuclei to‘xtatildi, tekshiruv to‘liq emas.",
    "truncated": "Nuclei chiqishi hajm chegarasidan oshdi va to‘xtatildi; tekshiruv to‘liq emas.",
    "unusable": "Nuclei ishga tushirilmadi; tekshiruv bajarilmadi.",
    "hash_mismatch": "Nuclei fayli skan boshlanishidan oldin o‘zgargan (SHA-256 mos emas); ishga tushirilmadi, tekshiruv bajarilmadi.",
}
V2_REQUIRED = ("Xavfsiz tasdiqlash (V2) bajarilmadi: bu auditda yozma ruxsat yozuvi tanlanmagan va operator tasdiqlamagan. "
               "Nuclei shablonlari faqat ruxsat yozuvi va har bir auditdagi operator tasdig‘i bilan ishga tushadi.")


def _scope_names(raw_scope):
    """The host names (not IP, CIDR or range) of a requested scope: the only names the guard lets the resolver look up while the scope is parsed."""
    try:
        return [token.rstrip(".") for token in _scope_tokens(raw_scope) if _scope_interval(token) is None]
    except (ValueError, TypeError):
        return []


class _Run:
    egress_token = None

    def __init__(self, plan: ScopePlan, request: dict, expiry: datetime, knowledge_matcher: KnowledgeMatcher | None):
        self.plan, self.request, self.expiry = plan, request, expiry
        self.knowledge_matcher = knowledge_matcher
        self.resume_event = threading.Event()
        self.resume_event.set()
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.inflight: set = set()
        self.monotonic_started = time.monotonic()
        self.paused_at: float | None = None
        self.paused_total = 0.0
        self.credentials: list[dict] = []
        # LAN-03: last neighbour-table read; hosts finished after it started trigger a new read (see _neighbor_mac).
        self.neighbor_lock = threading.Lock()
        self.neighbors: dict[str, str] = {}
        self.neighbor_read_at: float | None = None
        self.neighbor_wanted = frozenset(plan.addresses)
        self.lifecycle_lookup: Callable[[str], dict | None] | None = None
        self.camera_lifecycle_lookup: Callable[[str, str], dict | None] | None = None
        self.windows_knowledge = None
        self.nuclei = None
        self.safe_confirmation = None
        self.focus: dict | None = None
        self.source_address: str | None = None  # SET-03: the chosen source address of this audit's own connections
        self.noted: set = set()
        self.completed = 0
        self.snapshot = {
            "schemaVersion": "2.0", "auditId": "AUD-" + uuid.uuid4().hex[:16].upper(),
            "scope": plan.normalized, "source": "network", "demo": False, "networkRequests": True,
            "startedAt": utc_now(), "finishedAt": None, "elapsedMs": 0, "progress": 0,
            "phase": copy.deepcopy(PHASES[0]), "devices": [], "findings": [], "advisories": [], "events": [],
            "coverage": {"planned": len(plan.addresses), "discovered": 0, "checked": 0,
                         "limited": 0, "unreachable": 0, "pending": len(plan.addresses)},
            "modules": [
                {"id": "preflight", "name": "Scope va vakolat", "status": "running"},
                {"id": "network", "name": "TCP / HTTP / TLS", "status": "waiting"},
                {"id": "authenticated", "name": "Hisob bilan tekshiruvlar", "status": "waiting"},
                {"id": "analysis", "name": "Dalillarni tahlil qilish", "status": "waiting"},
                {"id": "reporting", "name": "Natijalarni saqlash", "status": "waiting"},
            ],
            "partial": True, "complete": False, "resultStatus": "running", "revision": 1,
            "authorization": {"confirmed": True, "expiresAt": expiry.isoformat(),
                              "acknowledgedAt": utc_now()},
            "configuration": {"ports": request["ports"], "timeoutMs": request["timeoutMs"],
                              "concurrency": request["concurrency"], "maxHosts": request["maxHosts"],
                              "exclusions": list(plan.exclusions), "excludedCount": plan.excluded_count,
                              "credentialCount": len(request["credentialIds"]),
                              "resolvedHostnames": plan.hostnames},
            "capabilities": capabilities(), "limitations": [
                "Audit faqat berilgan scope va portlarni tekshiradi; topilgan boshqa tarmoqlar qo‘shilmaydi.",
                "Ochiq port OS, qurilma turi, CVE yoki barcha ichki sozlamalarni tasdiqlamaydi.",
                "Javob yo‘qligi qurilma o‘chirilganini anglatmaydi.",
                "SCADA va ASUTP tekshiruvlari qo‘llanmaydi; bunday manzillar scope orqali istisno qilinishi kerak.",
            ],
            "eventCount": 0,
        }

    def elapsed_ms(self) -> int:
        end = self.paused_at if self.paused_at is not None else time.monotonic()
        return max(0, round((end - self.monotonic_started - self.paused_total) * 1000))


class AuditEngine:
    def __init__(self, on_snapshot: Callable[[dict], None] | None = None,
                 credential_lookup: Callable[[str], dict] | None = None,
                 neighbor_reader: Callable[[], list] | None = None,
                 preflight_reader: Callable[[], tuple] | None = None,
                 credential_release: Callable[[list], None] | None = None):
        self._on_snapshot = on_snapshot
        self._preflight_reader = preflight_reader or _read_preflight_sources
        self._neighbor_reader = neighbor_reader
        self._credential_lookup = credential_lookup
        self._credential_release = credential_release  # forgets in-memory (session-only) secrets once the audit that used them has ended
        self._lock = threading.RLock()
        self._publish_lock = threading.Lock()
        self._runs: dict[str, _Run] = {}
        self._latest: str | None = None
        self._closed = False

    def start(self, request: dict, *, knowledge_matcher: KnowledgeMatcher | None = None,
              lifecycle_lookup: Callable[[str], dict | None] | None = None,
              camera_lifecycle_lookup: Callable[[str, str], dict | None] | None = None,
              windows_knowledge=None, nuclei=None, safe_confirmation=None, focus=None, network=None) -> dict:
        """``network`` (SET-03): ``{"interface", "sourceAddress", ...}`` from ``netsource.description``, already proven to exist; the audit's own
        connections then leave from that address and the choice is written into the snapshot."""
        if not isinstance(request, dict):
            raise ValueError("Audit so‘rovi JSON obyekt bo‘lishi kerak.")
        expiry = _authorization(request.get("authorization"))
        maximum = _integer(request.get("maxHosts", 4096), "maxHosts", 1, MAX_HOSTS_LIMIT)
        timeout = _integer(request.get("timeoutMs", 500), "timeoutMs", 100, 10000)
        concurrency = _integer(request.get("concurrency", 16), "concurrency", 1, MAX_CONCURRENCY)
        collector_timeout = _integer(request.get("collectorTimeoutMs", 15000), "collectorTimeoutMs", 1000, 60000)
        ports = request.get("ports", DEFAULT_PORTS)
        if not isinstance(ports, list) or not 1 <= len(ports) <= 64:
            raise ValueError("Portlar ro‘yxati 1–64 elementdan iborat bo‘lishi kerak.")
        ports = list(dict.fromkeys(_integer(port, "port", 1, 65535) for port in ports))
        credential_ids = request.get("credentialIds", [])
        if not isinstance(credential_ids, list) or len(credential_ids) > 64 or any(not isinstance(item, str) or not item or len(item) > 200 for item in credential_ids):
            raise ValueError("credentialIds 0–64 ta haqiqiy hisob ID ro‘yxati bo‘lishi kerak.")
        exclusions = request.get("exclusions", [])
        if not isinstance(exclusions, (str, list)):
            raise ValueError("Istisnolar ro‘yxat yoki satr bo‘lishi kerak.")
        raw_scope = request.get("scope", "")
        if not isinstance(raw_scope, (str, list)):
            raise ValueError("Scope IP/CIDR/hostname matni bo‘lishi kerak.")
        if isinstance(raw_scope, list) and any(not isinstance(item, str) for item in raw_scope):
            raise ValueError("Scope elementlari satr bo‘lishi kerak.")
        if isinstance(exclusions, list) and any(not isinstance(item, str) for item in exclusions):
            raise ValueError("Istisno elementlari satr bo‘lishi kerak.")
        with self._lock:
            if self._closed:
                raise RuntimeError("Audit engine yopilgan.")
            if self.is_busy():
                raise RuntimeError("Bitta audit allaqachon bajarilmoqda.")
            with egress.resolving(_scope_names(raw_scope)):  # SEC-16: only the host names the operator typed may be looked up, and only now
                plan = parse_scope(raw_scope, exclusions, maximum)
            _authorization(request.get("authorization"))  # DNS resolution may consume time.
            normalized = {"scope": raw_scope, "ports": ports, "exclusions": exclusions,
                          "maxHosts": maximum, "timeoutMs": timeout, "concurrency": concurrency,
                          "collectorTimeoutMs": collector_timeout, "credentialIds": list(dict.fromkeys(credential_ids))}
            run = _Run(plan, normalized, expiry, knowledge_matcher)
            # SEC-16: from here on the audit may reach exactly the approved addresses (exclusions already removed); released when the audit ends.
            run.egress_token = egress.permit(plan.addresses, plan.hostnames.values())
            run.lifecycle_lookup = lifecycle_lookup
            run.camera_lifecycle_lookup = camera_lifecycle_lookup
            run.windows_knowledge = windows_knowledge
            run.nuclei = nuclei
            run.safe_confirmation = safe_confirmation
            run.focus = _focus(focus)
            if network is not None:
                run.source_address = str(ipaddress.IPv4Address(network["sourceAddress"]))
                run.snapshot["network"] = copy.deepcopy(network)
            if run.focus is not None:
                run.snapshot["focus"] = {"ports": run.focus["ports"], "stages": sorted(run.focus["stages"])}
            run.snapshot["verification"] = {"levels": ["O", "V1"] + (["V2"] if safe_confirmation is not None else []),
                                            "v2": safe_confirmation.summary() if safe_confirmation is not None else None,
                                            "note": "V2 faqat oldindan ko‘rib chiqilgan, zarar yetkazmaydigan tekshiruvlar; ekspluatatsiya (E) mavjud emas."}
            audit_id = run.snapshot["auditId"]
            self._runs[audit_id] = run
            self._latest = audit_id
            self._event(run, "info", f"Audit tasdiqlandi: {len(plan.addresses)} manzil, {len(ports)} TCP port.")
        self._publish(run)
        run.thread = threading.Thread(target=self._worker, args=(run,), name="arkon-audit-" + audit_id[-6:], daemon=True)
        try:
            run.thread.start()
        except BaseException:
            egress.release(run.egress_token)
            raise
        return self.snapshot(audit_id)

    def snapshot(self, run_id: str | None = None) -> dict:
        with self._lock:
            key = run_id or self._latest
            if key not in self._runs:
                raise KeyError("Audit topilmadi.")
            run = self._runs[key]
            result = copy.deepcopy(run.snapshot)
            if result["resultStatus"] in ("running", "paused"):
                result["elapsedMs"] = run.elapsed_ms()
            return result

    def is_busy(self) -> bool:
        """Include bounded draining work and the final persistence callback."""
        with self._lock:
            return any(run.snapshot["resultStatus"] in ("running", "paused")
                       or (run.thread is not None and run.thread.is_alive())
                       or any(not future.done() for future in run.inflight)
                       for run in self._runs.values())

    def control(self, run_id: str, action: str) -> dict:
        if action not in ("pause", "resume", "stop"):
            raise ValueError("Amal pause, resume yoki stop bo‘lishi kerak.")
        with self._lock:
            if run_id not in self._runs:
                raise KeyError("Audit topilmadi.")
            run = self._runs[run_id]
            status = run.snapshot["resultStatus"]
            if status in ("complete", "stopped"):
                return copy.deepcopy(run.snapshot)
            if action == "pause" and status == "running":
                run.paused_at = time.monotonic()
                run.resume_event.clear()
                run.snapshot["resultStatus"] = "paused"
                run.snapshot["elapsedMs"] = run.elapsed_ms()
                self._event(run, "info", "Audit pauzada. Yangi ulanishlar va natija yangilanishlari kutmoqda.")
            elif action == "resume" and status == "paused":
                if datetime.now(timezone.utc) >= run.expiry:
                    self._stop_locked(run, "Vakolat muddati tugadi; audit qayta davom ettirilmadi.")
                else:
                    run.paused_total += time.monotonic() - (run.paused_at or time.monotonic())
                    run.paused_at = None
                    run.snapshot["resultStatus"] = "running"
                    self._event(run, "info", "Audit davom ettirildi.")
                    run.resume_event.set()
            elif action == "stop":
                self._stop_locked(run, "Audit foydalanuvchi tomonidan to‘xtatildi. Qisman natijalar saqlandi.")
            run.snapshot["revision"] += 1
        self._publish(run)
        return self.snapshot(run_id)

    def shutdown(self):
        with self._lock:
            self._closed = True
            active = [run for run in self._runs.values() if run.snapshot["resultStatus"] in ("running", "paused")]
        for run in active:
            self.control(run.snapshot["auditId"], "stop")
        # Running sockets/child processes are bounded by their own timeouts.
        # The UI process is not blocked waiting for every remote service.
        deadline = time.monotonic() + 3.0
        for run in list(self._runs.values()):
            if run.thread and run.thread.is_alive():
                run.thread.join(max(0, deadline - time.monotonic()))

    def _event(self, run: _Run, kind: str, message: str, device_id: str | None = None):
        run.snapshot["eventCount"] += 1
        event = {"id": str(run.snapshot["eventCount"]), "atMs": run.elapsed_ms(),
                 "at": utc_now(), "type": kind, "message": redaction.redact_text(message)}
        if device_id:
            event["deviceId"] = device_id
        run.snapshot["events"].append(event)
        if len(run.snapshot["events"]) > 2000:
            run.snapshot["events"] = run.snapshot["events"][-2000:]
            run.snapshot["eventsTruncated"] = True

    def _stop_locked(self, run: _Run, message: str):
        run.snapshot["elapsedMs"] = run.elapsed_ms()
        run.stop_event.set()
        run.resume_event.set()
        run.snapshot.update({"resultStatus": "stopped", "partial": True, "complete": False,
                             "finishedAt": utc_now()})
        for module in run.snapshot["modules"]:
            if module["status"] in ("running", "waiting"):
                module["status"] = "limited"
        self._event(run, "warning", message)

    def _publish(self, run: _Run):
        if self._on_snapshot is None:
            return
        with self._publish_lock:
            snapshot = self.snapshot(run.snapshot["auditId"])
            try:
                self._on_snapshot(snapshot)
            except Exception:
                with self._lock:
                    run.snapshot["persistenceError"] = "Audit natijasini saqlashda xato. Yangi ishlar to‘xtatildi."
                    if run.snapshot["resultStatus"] in ("running", "paused"):
                        self._stop_locked(run, run.snapshot["persistenceError"])

    def _gate(self, run: _Run) -> bool:
        while not run.stop_event.is_set():
            if datetime.now(timezone.utc) >= run.expiry:
                with self._lock:
                    if run.snapshot["resultStatus"] in ("running", "paused"):
                        self._stop_locked(run, "Vakolat muddati tugadi. Audit to‘xtatilib, qisman natijalar saqlandi.")
                self._publish(run)
                return False
            if run.resume_event.wait(0.1):
                return not run.stop_event.is_set()
        return False

    @contextmanager
    def _commit_guard(self, run: _Run):
        """A pause cannot land between the running-state check and mutation."""
        while self._gate(run):
            self._lock.acquire()
            if run.snapshot["resultStatus"] == "running":
                try:
                    yield True
                finally:
                    self._lock.release()
                return
            self._lock.release()
        yield False

    def _load_credentials(self, run: _Run):
        for identifier in run.request["credentialIds"]:
            if not self._gate(run):
                return
            try:
                credential = self._credential_lookup(identifier) if self._credential_lookup else None
                if not isinstance(credential, dict):
                    raise ValueError("Credential mavjud emas.")
                scope = credential.get("scope") or credential.get("scopes")
                if not scope:
                    raise ValueError("Credential scope mavjud emas.")
                # Keep decrypted secrets only inside this run, never snapshot.
                run.credentials.append(dict(credential))
                if credential.get("domainAdmin") and not credential.get("password"):
                    with self._commit_guard(run) as allowed:
                        if not allowed:
                            return
                        self._event(run, "warning", "Domain Admin hisobi uchun parol sessiyada yo‘q: standart holatda u doimiy saqlanmaydi va dastur qayta ishga tushganda yoki "
                                                    "audit tugagach unutiladi. Parolni Sozlamalar → Hisoblar omborida qayta kiriting. Shu hisobga bog‘liq tekshiruvlar bajarilmaydi.")
            except Exception:
                with self._commit_guard(run) as allowed:
                    if not allowed:
                        return
                    self._event(run, "warning", f"Hisob yozuvini o‘qib bo‘lmadi: {clean_text(identifier, 80)}. Shu hisobga bog‘liq tekshiruvlar bajarilmaydi.")
                    run.snapshot["limitations"].append("Tanlangan hisoblardan biri ochilmadi yoki scope belgilanmagan.")

    def _inspect(self, run: _Run, ip: str) -> dict:
        with netsource.bound(run.source_address):  # a draining host keeps the choice until it ends
            return self._inspect_host(run, ip)

    def _inspect_host(self, run: _Run, ip: str) -> dict:
        gate = lambda: self._gate(run)
        # VUL-17: a retest runs only the stages (and the one port) of the checks that produced the finding.
        stages = run.focus["stages"] if run.focus else FOCUS_STAGES
        device = inspect_host(ip, (run.focus["ports"] if run.focus else run.request["ports"]) if "network" in stages else [],
                              run.request["timeoutMs"] / 1000, gate=gate, server_name=run.plan.hostnames.get(ip))
        selected = [credential for credential in run.credentials
                    if "authenticated" in stages and address_in_scope(ip, credential.get("scope") or credential.get("scopes") or [])]
        auth, auth_failed = None, False
        if selected and gate():
            try:
                auth = collect_for_host(ip, selected, run.request["collectorTimeoutMs"] / 1000, gate)
            except Exception:
                auth_failed = True  # QA-24: the network results of this host are kept; only the credentialed part is lost
        if auth is not None:
            device["checks"].extend(auth["checks"])
            device["findings"].extend(auth["findings"])
            device["limitations"].extend(auth["limitations"])
            device["inventory"] = auth["inventory"]
            # CON-02..09: how each stored account connected (method, account type, privilege, failure cause); a separate list, never a check with a result.
            device["connections"] = [item for item in auth.get("connections", []) if isinstance(item, dict)]
            inventory = auth["inventory"]
            if inventory.get("osName"):
                device["os"] = inventory["osName"]
            if inventory.get("hostname"):
                device["name"] = inventory["hostname"]
            if inventory.get("vendor"):
                device["vendor"] = inventory["vendor"]
            if inventory.get("category") in {"server", "workstation", "network", "camera", "printer", "other"}:
                device["category"] = inventory["category"]
                device["type"] = {"server": "Server", "workstation": "Ishchi stansiya", "network": "Tarmoq qurilmasi", "camera": "Kamera", "printer": "Printer", "other": "Noma’lum"}[inventory["category"]]
                if inventory["category"] == "camera" and inventory.get("deviceType") in {"Kamera", "NVR / DVR"}:
                    device["type"] = inventory["deviceType"]
                if inventory["category"] == "printer" and inventory.get("deviceType") in {"Printer", "IT IoT"}:
                    device["type"] = inventory["deviceType"]
            observed_auth = any(item["outcome"] in {"observed", "pass", "finding"} for item in auth["checks"])
            if observed_auth:
                device["responsive"] = True
                device["status"] = "checked"
                device["coverageReason"] = "Tarmoq va dalil qaytargan autentifikatsiyali tekshiruvlar bajarildi; qamrov tekshiruvlar ro‘yxatida ko‘rsatilgan."
            if any(item["outcome"] in {"not_checked", "error", "permission_denied"} for item in auth["checks"]):
                device["status"] = "limited"
                device["coverageReason"] = "Tanlangan tekshiruvlarning bir qismi ruxsat, connector yoki ulanish cheklovi sabab bajarilmadi."
        elif auth_failed:
            self._module_failed(device, "AUTHENTICATED")
        else:
            device["checks"].append(check("AUTH-NOT-CONFIGURED", "Ichki konfiguratsiya auditi", "not_checked",
                reason="Bu IP uchun mos scope ichidagi hisob tanlanmagan."))
            if device.get("responsive"):
                device["status"] = "limited"
                device["coverageReason"] = "Tarmoq kuzatuvlari bajarildi; mos scope ichidagi hisob tanlanmagani sababli ichki konfiguratsiya tekshirilmadi."
        for item in device["findings"]:
            item["deviceId"], item["device"], item["ip"] = device["id"], device["name"], device["ip"]
        self._correlate_neighbor(run, device)
        # QA-24: the modules below only derive controls from the checks already stored for this device. Each one is isolated: an unexpected error in
        # one is recorded as an error check of that module (never a pass), its partial output is dropped, and the other modules and hosts go on.
        if "knowledge" in stages:
            self._module(device, "KNOWLEDGE", self._match_knowledge, run, device)
        else:
            device["advisories"] = []
        if "nuclei" in stages:
            self._module(device, "NUCLEI", self._nuclei_scan, run, device)
        self._module(device, "LIFECYCLE", self._lifecycle_controls, run, device)
        self._module(device, "CAMERA", self._camera_controls, run, device)
        self._module(device, "DEVICE", self._device_controls, run, device)
        self._module(device, "WINDOWS", self._windows_controls, run, device)
        self._module(device, "AD", self._ad_controls, run, device)
        self._module(device, "LINUX", self._linux_controls, device)
        if device.get("responsive"):
            # LAN-05: the role, its reason and its confidence, derived from the checks stored above; before the policy facts read the category
            self._module(device, "CLASSIFICATION", apply_classification, device)
        self._module(device, "POLICY", add_policy_facts, device)
        return device

    @staticmethod
    def _module(device: dict, name: str, action, *args):
        """Run one derived-control module of a host; contain its failure (QA-24).

        The module's partial output is removed (half a module is not a result) and one error check says it stopped. An error is never a pass and is
        counted as not checked in coverage, so nothing it would have judged is reported as compliant."""
        before = {key: len(device[key]) if isinstance(device.get(key), list) else 0 for key in ("checks", "findings", "advisories")}
        try:
            action(*args)
        except Exception:
            for key, size in before.items():
                if isinstance(device.get(key), list):
                    del device[key][size:]
                else:
                    device[key] = []
            AuditEngine._module_failed(device, name)

    @staticmethod
    def _module_failed(device: dict, name: str):
        title = MODULE_TITLES[name]
        device["checks"].append(check(f"MODULE-{name}", title, "error", reason=MODULE_FAILED))
        notice = f"{title} kutilmagan xato bilan to‘xtadi; uning nazoratlari baholanmadi."
        limitations = device.setdefault("limitations", [])
        if notice not in limitations:
            limitations.append(notice)
        if device.get("status") == "checked":
            device["status"] = "limited"
            device["coverageReason"] = MODULE_FAILED_COVERAGE

    def _lifecycle_controls(self, run: _Run, device: dict):
        """Lifecycle checks (support status, end of life) of the observed versions; derived from the stored checks and the pinned lifecycle records."""
        lifecycle, lifecycle_findings = lifecycle_checks(device["ip"], device["checks"], run.lifecycle_lookup)
        device["checks"].extend(lifecycle)
        for item in lifecycle_findings:
            item["device"] = device["name"]
        device["findings"].extend(lifecycle_findings)

    def _camera_controls(self, run: _Run, device: dict):
        """CAM-* controls of a device read through ONVIF; derived only from the checks already stored for it."""
        inventory = device.get("inventory") if isinstance(device.get("inventory"), dict) else {}
        checks, findings = camera_checks(device["ip"], device["checks"], inventory, device.get("category"))
        if not checks:
            return
        port = inventory.get("onvifEndpoint", {}).get("port", 0)
        lifecycle, lifecycle_findings = camera_lifecycle_checks(device["ip"], port, device["checks"], run.camera_lifecycle_lookup)
        device["checks"].extend(checks + lifecycle)
        for item in findings + lifecycle_findings:
            item["device"] = device["name"]
        device["findings"].extend(findings + lifecycle_findings)

    def _device_controls(self, run: _Run, device: dict):
        """PRN-* or IOT-* controls of a device that declared itself a printer or an IT IoT device through standard SNMP MIBs; derived only from stored checks."""
        role = device_role(device["checks"])
        if role not in {"printer", "iot"}:
            return
        inventory = device.get("inventory") if isinstance(device.get("inventory"), dict) else {}
        checks, findings = (printer_checks if role == "printer" else iot_checks)(device["ip"], device["checks"], inventory, device.get("category"))
        device["checks"].extend(checks)
        for item in findings:
            item["device"] = device["name"]
        device["findings"].extend(findings)

    def _windows_controls(self, run: _Run, device: dict):
        """WIN-* controls of a device read through WinRM; derived only from the checks already stored for it and the pinned signed Windows records."""
        checks, findings = windows_checks(device["ip"], device["checks"], run.windows_knowledge)
        more_checks, more_findings = hardening_checks(device["ip"], device["checks"], run.windows_knowledge)
        checks, findings = checks + more_checks, findings + more_findings
        device["checks"].extend(checks)
        for item in findings:
            item["device"] = device["name"]
        device["findings"].extend(findings)

    def _ad_controls(self, run: _Run, device: dict):
        """AD-001 ... AD-024 of a domain controller read over LDAPS; derived only from the directory checks already stored for it (and its Windows checks, when it has them)."""
        checks, findings = ad_checks(device["ip"], device["checks"], run.windows_knowledge)
        if not checks:
            return
        device["checks"].extend(checks)
        for item in findings:
            item["device"] = device["name"]
        device["findings"].extend(findings)
        try:
            summary = ad_summary(device["checks"])
        except Exception:  # a view of the stored sections: if it fails the panel shows "O‘qilmadi", but the controls just derived are kept
            summary = None
        if summary is not None and isinstance(device.get("inventory"), dict):
            device["inventory"]["activeDirectory"] = summary

    def _linux_controls(self, device: dict):
        """LNX-* controls of a device read over SSH; derived only from the checks and CVE candidates already stored for it."""
        checks, findings = linux_checks(device["ip"], device["checks"], device.get("advisories"))
        device["checks"].extend(checks)
        for item in findings:
            item["device"] = device["name"]
        device["findings"].extend(findings)

    def _correlate_neighbor(self, run: _Run, device: dict):
        """LAN-03: the MAC of an audited address, taken from this computer's neighbour table (no packet is sent).

        The table is read only after this host was probed: the probe's own connection is what makes the operating
        system resolve an on-link address, so reading earlier would give a MAC only when the cache happened to be
        warm and the device would change identity between audits."""
        if self._neighbor_reader is None or not device.get("responsive") or not self._gate(run):
            return
        try:
            mac = self._neighbor_mac(run, device["ip"])
        except Exception:
            return  # An unreadable table leaves the MAC unknown; it never stops the host's audit.
        if mac is None:
            return
        device["mac"], device["macSource"] = mac, NEIGHBOR_SOURCE
        proof = evidence("os_neighbor_table", device["ip"], {"mac": mac, "table": "local-os-neighbor-cache", "networkRequests": False},
                         source="local_os")
        device["checks"].append(check("LAN-MAC", "MAC manzili (mahalliy qo‘shnilar jadvali)", "observed", proof,
                                      "MAC audit kompyuterining qo‘shnilar jadvalidan, shu qurilma tekshirilgandan keyin olindi; faqat shu tarmoq segmentidagi "
                                      "qurilmalar uchun mavjud. Jadval eskirgan yozuvni yangisidan ajratmaydi."))

    def _neighbor_mac(self, run: _Run, ip: str) -> str | None:
        needed_after = time.monotonic()  # every connection to this host has ended
        with run.neighbor_lock:
            # One read serves every host that finished before it started; later finishers cause a new read.
            if run.neighbor_read_at is None or run.neighbor_read_at < needed_after:
                started = time.monotonic()
                run.neighbors = neighbor_macs(run.neighbor_wanted, self._neighbor_reader)
                run.neighbor_read_at = started
            return run.neighbors.get(ip)

    def _match_knowledge(self, run: _Run, device: dict):
        """Compare observed versions against the catalogue pinned for this audit."""
        device["advisories"] = []
        self._match_inventory(run, device)
        self._match_web_banners(run, device)
        self._match_camera_firmware(run, device)
        self._match_device_firmware(run, device)
        self._match_windows_software(run, device)

    def _note_once(self, run: _Run, key: str, message: str):
        """One event per run and reason (a skipped step is reported once, not once per device)."""
        if key in run.noted:
            return
        run.noted.add(key)
        with self._commit_guard(run) as allowed:
            if allowed:
                self._event(run, "warning", message)

    def _nuclei_scan(self, run: _Run, device: dict):
        """VUL-07/08: reviewed read-only Nuclei templates against the confirmed web services of this in-scope device.

        Off unless the operator enabled it. A match is a CVE-style *candidate* with the template evidence; it is
        never a finding and never says the vulnerability was exploited. A missing executable is a plain state.
        """
        session = run.nuclei
        if session is None or not getattr(session, "enabled", False):
            return
        title = "Nuclei shablonlari tekshiruvi"
        targets = _web_targets(device, run.request["ports"])
        if not targets:
            device["checks"].append(check("NUCLEI-SCAN", title, "not_applicable", reason="Qurilmada tasdiqlangan veb-xizmat topilmadi."))
            return
        confirmation = run.safe_confirmation
        if confirmation is None:
            device["checks"].append(check("NUCLEI-SCAN", title, "not_checked", reason=V2_REQUIRED))
            self._note_once(run, "v2_noted", V2_REQUIRED)
            return
        permitted, why = confirmation.allows(device["ip"], "nuclei_template")
        if not permitted:
            device["checks"].append(check("NUCLEI-SCAN", title, "not_checked", reason=why))
            self._note_once(run, "v2_noted_" + why[:40], why)
            return
        ready, reason = session.usable()
        if not ready:
            device["checks"].append(check("NUCLEI-SCAN", title, "not_checked", reason=reason))
            self._note_once(run, "nuclei_noted", reason)
            return
        if not self._gate(run):
            return
        alive = lambda: (run.resume_event.is_set() and not run.stop_event.is_set() and datetime.now(timezone.utc) < run.expiry
                         and confirmation.allows(device["ip"], "nuclei_template")[0])
        try:
            result = session.scan(targets, alive, lambda ip: ip == device["ip"] and ip in run.neighbor_wanted)
        except Exception:
            device["checks"].append(check("NUCLEI-SCAN", title, "error", reason="Nuclei bilan ishlashda xato; natija tasdiqlanmadi."))
            return
        catalogue = session.catalogue
        provenance = dict(getattr(session, "provenance", {}) or {})
        added = 0
        for match in result.matches:
            if len(device["advisories"]) >= 500:
                break
            cves = match["cve"]
            advisory_id = cves[0] if cves else match["templateId"]
            candidate_id = stable_id(device["id"], "nuclei", match["templateId"], match["matchedAt"])
            if any(item["id"] == candidate_id for item in device["advisories"]):
                continue
            details = {"templateId": match["templateId"], "templateName": match["name"], "templateSha256": match["templateSha256"],
                       "reviewer": match["reviewer"], "reviewedAt": match["reviewedAt"], "templateSeverity": match["severity"],
                       "templateTags": match["tags"], "cve": cves, "matchedAt": match["matchedAt"], "extractedResults": match["extracted"],
                       "nucleiVersion": result.version, "readOnlyRequestsOnly": True, "exploited": False,
                       "knowledgeSequence": provenance.get("knowledgeSequence"), "knowledgeSha256": provenance.get("knowledgeSha256"),
                       "verificationLevel": "V2", "safeConfirmation": {"permissionId": confirmation.permission["id"],
                                                                      "documentRef": confirmation.permission["documentRef"],
                                                                      "grantedBy": confirmation.permission["grantedBy"],
                                                                      "confirmedBy": confirmation.confirmed_by, "confirmedAt": confirmation.confirmed_at}}
            if match["timestamp"]:
                details["scannerTimestamp"] = match["timestamp"]
            proof = evidence("nuclei_template_match", f"{device['ip']}:{match['port']}", details, source="nuclei")
            candidate = {"id": candidate_id, "advisoryId": advisory_id, "deviceId": device["id"], "ip": device["ip"], "cve": cves,
                         "observedProduct": match["name"], "observedVersion": match["matchedAt"], "evidenceKind": "nuclei-template",
                         "matchBasis": "nuclei_template", "matchStatus": "candidate", "confidence": "tentative",
                         "manualValidationRequired": True, "patchOrBackportValidated": False, "severity": match["severity"],
                         "evidence": proof, "source": "nuclei", "demo": False, "templateId": match["templateId"],
                         "knowledgeSequence": provenance.get("knowledgeSequence"), "knowledgeSha256": provenance.get("knowledgeSha256"),
                         "dataSchemaVersion": provenance.get("dataSchemaVersion"),
                         "limitation": "Nuclei shabloni javobda o‘z belgisini topdi. Bu zaiflik ekspluatatsiya qilib tasdiqlanmagan; "
                                       "ishlab chiqaruvchi va patch dalili bilan qo‘lda tekshiring."}
            if cves and session.scores_for is not None:
                scores = session.scores_for(cves[0])
                if scores is not None:
                    candidate["scores"] = scores
            device["advisories"].append(candidate)
            added += 1
        details = {"targets": [f"{scheme}://{ip}:{port}" for scheme, ip, port in targets[:8]], "templatesRun": result.templates,
                   "matches": len(result.matches), "candidates": added, "state": result.state, "exitCode": result.exit_code,
                   "rejected": dict(result.rejected), "outputBytes": result.output_bytes, "seconds": result.seconds,
                   "nucleiVersion": result.version, "rateLimit": session.settings["rateLimit"], "concurrency": session.settings["concurrency"],
                   "timeoutSeconds": session.settings["timeoutSeconds"], "catalogueTemplates": len(catalogue.templates) if catalogue else 0,
                   "knowledgeSequence": provenance.get("knowledgeSequence"), "knowledgeSha256": provenance.get("knowledgeSha256"),
                   "confirmedVulnerabilities": 0}
        proof = evidence("nuclei_scan", device["ip"], details, source="nuclei")
        if result.state == "failed":
            device["checks"].append(check("NUCLEI-SCAN", title, "error", proof,
                f"Nuclei xato bilan tugadi (kod {result.exit_code}); natija ishonchsiz va nomzodlar tasdiqlanmadi."))
        elif result.state == "complete" and result.clean:
            device["checks"].append(check("NUCLEI-SCAN", title, "observed", proof,
                "Ko‘rib chiqilgan shablonlar bajarildi; moslashuvlar CVE nomzodi sifatida qayd etildi. Moslashuv topilmasa ham zaiflik yo‘qligi tasdiqlanmaydi."))
        elif result.state == "complete":
            device["checks"].append(check("NUCLEI-SCAN", title, "not_checked", proof,
                "Nuclei natijasining bir qismi rad etildi (noma’lum shablon, scope‘dan tashqari manzil yoki yaroqsiz qator); natija to‘liq emas."))
        else:
            device["checks"].append(check("NUCLEI-SCAN", title, "not_checked", proof, _NUCLEI_REASONS.get(result.state, _NUCLEI_REASONS["unusable"])))

    def _add_candidates(self, run: _Run, device: dict, products, matched, candidate_ids) -> bool:
        """Turn catalogue matches into reviewable candidates. False when the audit was stopped meanwhile."""
        for index, advisories in matched.candidates.items():
            if not self._gate(run):
                return False
            observed = products[index]
            product, version, kind = observed.product, observed.version, observed.kind
            for advisory in advisories:
                if len(device["advisories"]) >= 500:
                    break
                advisory_id = advisory.get("id")
                candidate_id = stable_id(device["id"], kind, product.casefold(), version, advisory_id)
                if candidate_id in candidate_ids:
                    continue
                candidate_ids.add(candidate_id)
                details = {"product": product, "version": version, "inventoryCheckId": observed.check_id,
                           "evidenceKind": kind, "advisoryId": advisory_id, "matchBasis": advisory.get("matchBasis"),
                           "knowledgeSequence": advisory.get("knowledgeSequence"), "knowledgeSha256": advisory.get("knowledgeSha256"),
                           "dataSchemaVersion": advisory.get("dataSchemaVersion"), "patchOrBackportValidated": False}
                if observed.sha256:
                    details["inventoryEvidenceSha256"] = observed.sha256
                if observed.package_manager:
                    details["packageManager"] = observed.package_manager
                for field in ("matchedRange", "providers", "cpe", "documentId", "providerProductId", "fixedBuild",
                              "fixedVersion", "sourcePackage", "installedSourceVersion", "distributionRelease",
                              "contextEvidenceSha256", "installedBuild", "fixThreshold", "vendorAdvisory", "scores", "ambiguity"):
                    if field in advisory and advisory[field] is not None:
                        details[field] = copy.deepcopy(advisory[field])
                proof = evidence("offline_inventory_match", device["ip"], details, source="offline_knowledge")
                limitation = ("Versiya veb-serverning o‘zi e’lon qilgan sarlavhasidan olingan: u soxtalashtirilgan yoki yashirilgan bo‘lishi mumkin, "
                              "patch/backport va aniq build holatini isbotlamaydi."
                              if kind == "web-banner" else
                              "Ishlab chiqaruvchi, model va firmware qurilmaning o‘zi ONVIF orqali e’lon qilgan matnidan olingan: u noto‘g‘ri yoki yashirilgan bo‘lishi mumkin, "
                              "vendor tuzatmasi (patch) va aniq build holatini isbotlamaydi."
                              if kind == "camera-firmware" else
                              "Ishlab chiqaruvchi, model va firmware qurilmaning o‘zi standart SNMP MIB orqali e’lon qilgan matnidan olingan: u noto‘g‘ri yoki yashirilgan bo‘lishi mumkin, "
                              "vendor tuzatmasi (patch) va aniq build holatini isbotlamaydi."
                              if kind in {"printer-firmware", "iot-firmware"} else
                              "Dastur nomi va versiyasi Windows reyestridagi Uninstall yozuvidan olingan (dastur o‘rnatuvchisi o‘zi yozgan matn): u noto‘g‘ri bo‘lishi mumkin, "
                              "tuzatma (patch) o‘rnatilganligi va aniq build holatini isbotlamaydi."
                              if kind == "windows-software" else
                              "Versiya mosligi patch/backport, aniq build yoki real ekspluatatsiya holatini isbotlamaydi.")
                candidate = {**copy.deepcopy(advisory), "advisoryId": advisory_id, "id": candidate_id,
                    "deviceId": device["id"], "ip": device["ip"], "observedProduct": product,
                    "observedVersion": version, "evidenceKind": kind, "matchStatus": "candidate",
                    "confidence": "tentative", "manualValidationRequired": True, "evidence": proof,
                    "source": "offline_knowledge", "demo": False, "limitation": limitation}
                device["advisories"].append(candidate)
            if len(device["advisories"]) >= 500:
                notice = "Advisory nomzodlari 500 yozuv chegarasiga yetdi; qolgan mosliklar ko‘rsatilmagan."
                if notice not in device["limitations"]:
                    device["limitations"].append(notice)
                break
        return True

    def _match_inventory(self, run: _Run, device: dict):
        products = _knowledge_observations(device["checks"])
        if not products:
            device["checks"].append(check("KNOWLEDGE-MATCH", "Offline advisory mosligi", "not_checked",
                reason="Mahsulot va versiya bo‘yicha to‘liq inventar dalili mavjud emas."))
            return
        matcher = run.knowledge_matcher
        if matcher is None:
            device["checks"].append(check("KNOWLEDGE-MATCH", "Offline advisory mosligi", "not_checked",
                reason="Faol imzolangan oflayn bilim bazasi mavjud emas."))
            return
        if not self._gate(run):
            return
        candidate_ids = set()
        try:
            matched = matcher(products)
            if not self._add_candidates(run, device, products, matched, candidate_ids):
                return
            if not self._gate(run):
                return
            if not matched.checked:
                device["checks"].append(check("KNOWLEDGE-MATCH", "Oflayn CVE mosligi", "not_checked",
                    reason="Manba yozuviga mos inventar bog‘lanishi yoki distributiv dalili topilmadi."))
                return
            proof = evidence("offline_knowledge_lookup", device["ip"],
                {"queriedProductVersions": len(matched.checked), "candidateCount": len(device["advisories"]),
                 "products": _product_rows(products, matched, 200),
                 "productsTruncated": len(products) > 200, "candidatesTruncated": _candidates_cut(device),
                 "fixThresholdCount": len(matched.backports), "fixThresholds": matched.backports[:50],
                 "unsupportedComparisonCount": len(getattr(matched, "unsupported", [])),
                 "unsupportedComparisons": list(getattr(matched, "unsupported", []))[:50],
                 "ambiguousMatchCount": len(getattr(matched, "ambiguous", [])),
                 "ambiguousMatches": list(getattr(matched, "ambiguous", []))[:50],
                 "confirmedVulnerabilities": 0}, source="offline_knowledge")
            reason = ("Nomzodlar ishlab chiqaruvchi va patch dalili bilan tasdiqlanishi kerak." if device["advisories"] else
                      "Imzolangan bazada moslik topilmadi. Bu zaiflik yo‘qligini tasdiqlamaydi.")
            if any(row.get("reason") == "ambiguous_binding" for row in getattr(matched, "ambiguous", [])):
                reason += " Ba’zi mahsulotlar bazada bir nechta CPE nomiga bog‘langan; noaniq moslik da’vo qilinmadi."
            if any(item.get("matchBasis") == "cpe_range_undecided" for item in device["advisories"]):
                reason += " Ba’zi nomzodlarda versiya oralig‘i aniq solishtirilmadi; sababi har bir nomzodda ko‘rsatilgan."
            device["checks"].append(check("KNOWLEDGE-MATCH", "Offline advisory mosligi", "observed", proof, reason))
        except Exception:
            device["checks"].append(check("KNOWLEDGE-MATCH", "Offline advisory mosligi", "error",
                reason="Bilim bazasini tekshirishda xato; CVE holati tasdiqlanmadi."))

    def _match_web_banners(self, run: _Run, device: dict):
        """WEB-08: CVE candidates for the versions web servers announced about themselves.

        The result is never a pass and never a confirmed vulnerability: a banner can be forged or hidden and
        says nothing about backported fixes, so every match stays a candidate that needs manual validation.
        """
        if not any(item.get("id") == "WEB-02" for item in device["checks"]):
            return
        title = "Veb-server CVE tahlili"
        products = _web_banner_observations(device["checks"])
        if not products:
            device["checks"].append(check("WEB-08", title, "not_checked",
                reason="Veb-server versiyasi aniq va yagona raqamli qiymat sifatida o‘qilmadi (javob olinmagan, sarlavha noaniq yoki versiya e’lon qilinmagan); CVE bilan solishtirib bo‘lmadi."))
            return
        matcher = run.knowledge_matcher
        if matcher is None:
            device["checks"].append(check("WEB-08", title, "not_checked",
                reason="Faol imzolangan oflayn bilim bazasi mavjud emas; veb-server versiyasi CVE bilan solishtirilmadi."))
            return
        if not self._gate(run):
            return
        before = len(device["advisories"])
        try:
            matched = matcher(products)
            if not self._add_candidates(run, device, products, matched, {item["id"] for item in device["advisories"]}):
                return
            if not self._gate(run):
                return
            candidates = len(device["advisories"]) - before
            if not matched.checked:
                device["checks"].append(check("WEB-08", title, "not_checked",
                    reason="Imzolangan bazada e’lon qilingan veb-dastur uchun qoida yo‘q; zaiflik yo‘qligi tasdiqlanmadi."))
                return
            proof = evidence("offline_knowledge_lookup", device["ip"],
                {"evidenceKind": "web-banner", "queriedProductVersions": len(products), "coveredByKnowledge": len(matched.checked),
                 "products": _product_rows(products, matched, 20), "productsTruncated": len(products) > 20,
                 "candidatesTruncated": _candidates_cut(device),
                 "candidateCount": candidates, "confirmedVulnerabilities": 0}, source="offline_knowledge")
            reason = (f"{candidates} ta CVE nomzodi topildi: bu versiya moslik, zaiflik tasdig‘i emas. Banner soxta bo‘lishi, tuzatish esa "
                      "versiyani o‘zgartirmasdan kiritilgan bo‘lishi mumkin; qo‘lda tekshiring."
                      if candidates else "Imzolangan bazada moslik topilmadi. Bu zaiflik yo‘qligini tasdiqlamaydi.")
            if len(matched.checked) < len(products):
                reason += " Ba’zi veb-dasturlar uchun bazada qoida yo‘q."
            device["checks"].append(check("WEB-08", title, "observed", proof, reason))
        except Exception:
            device["checks"].append(check("WEB-08", title, "error",
                reason="Bilim bazasini tekshirishda xato; veb-server CVE holati tasdiqlanmadi."))

    def _match_camera_firmware(self, run: _Run, device: dict):
        """CAM-05: CVE candidates for the firmware a camera or recorder reported about itself through ONVIF.

        Never a pass and never a confirmed vulnerability: the device states its own manufacturer, model and
        firmware text, and a vendor fix may not change that text, so every match stays a candidate that needs
        manual validation.
        """
        if not any(str(item.get("id", "")).startswith("ONVIF-") for item in device["checks"]):
            return
        title = "Kamera/NVR firmware CVE tahlili"
        products = _camera_firmware_observations(device["checks"])
        if not products:
            device["checks"].append(check("CAM-05", title, "not_checked",
                reason="Qurilma ishlab chiqaruvchi, model va firmware matnini to‘liq e’lon qilmadi yoki ONVIF qurilma ma’lumoti o‘qilmadi; CVE bilan solishtirib bo‘lmadi."))
            return
        matcher = run.knowledge_matcher
        if matcher is None:
            device["checks"].append(check("CAM-05", title, "not_checked",
                reason="Faol imzolangan oflayn bilim bazasi mavjud emas; firmware CVE bilan solishtirilmadi."))
            return
        if not self._gate(run):
            return
        before = len(device["advisories"])
        try:
            matched = matcher(products)
            if not self._add_candidates(run, device, products, matched, {item["id"] for item in device["advisories"]}):
                return
            if not self._gate(run):
                return
            candidates = len(device["advisories"]) - before
            if not matched.checked:
                device["checks"].append(check("CAM-05", title, "not_checked",
                    reason="Imzolangan bazada bu ishlab chiqaruvchi va model uchun firmware qoidasi yo‘q; zaiflik yo‘qligi tasdiqlanmadi."))
                return
            proof = evidence("offline_knowledge_lookup", device["ip"],
                {"evidenceKind": "camera-firmware", "queriedProductVersions": len(products), "coveredByKnowledge": len(matched.checked),
                 "products": [{"product": item.product, "version": item.version} for item in products],
                 "candidateCount": candidates, "confirmedVulnerabilities": 0, "deviceReported": True}, source="offline_knowledge")
            reason = (f"{candidates} ta CVE nomzodi topildi: bu firmware matni mosligi, zaiflik tasdig‘i emas. Matn qurilmaning o‘z ma’lumoti, "
                      "tuzatma esa versiyani o‘zgartirmasdan kiritilgan bo‘lishi mumkin; ishlab chiqaruvchi bilan tekshiring."
                      if candidates else "Imzolangan bazada moslik topilmadi. Bu zaiflik yo‘qligini tasdiqlamaydi.")
            device["checks"].append(check("CAM-05", title, "observed", proof, reason))
        except Exception:
            device["checks"].append(check("CAM-05", title, "error",
                reason="Bilim bazasini tekshirishda xato; firmware CVE holati tasdiqlanmadi."))

    def _match_device_firmware(self, run: _Run, device: dict):
        """PRN-04 / IOT-03: CVE candidates for the firmware a printer or an IT IoT device reported about itself through standard SNMP MIBs.

        Never a pass and never a confirmed vulnerability: the device states its own manufacturer, model and firmware
        text, and a vendor fix may not change that text, so every match stays a candidate that needs manual validation.
        """
        role = device_role(device["checks"])
        if role not in {"printer", "iot"}:
            return
        identifier, title, kind = (("PRN-04", "Printer firmware CVE tahlili", "printer-firmware") if role == "printer"
                                   else ("IOT-03", "IT IoT firmware CVE tahlili", "iot-firmware"))
        products = _device_firmware_observations(device["checks"])
        if not products:
            device["checks"].append(check(identifier, title, "not_checked",
                reason="Qurilma ishlab chiqaruvchi, model va firmware matnini to‘liq e’lon qilmadi yoki ENTITY-MIB/UPS-MIB o‘qilmadi; CVE bilan solishtirib bo‘lmadi."))
            return
        matcher = run.knowledge_matcher
        if matcher is None:
            device["checks"].append(check(identifier, title, "not_checked",
                reason="Faol imzolangan oflayn bilim bazasi mavjud emas; firmware CVE bilan solishtirilmadi."))
            return
        if not self._gate(run):
            return
        before = len(device["advisories"])
        try:
            matched = matcher(products)
            if not self._add_candidates(run, device, products, matched, {item["id"] for item in device["advisories"]}):
                return
            if not self._gate(run):
                return
            candidates = len(device["advisories"]) - before
            if not matched.checked:
                device["checks"].append(check(identifier, title, "not_checked",
                    reason="Imzolangan bazada bu ishlab chiqaruvchi va model uchun firmware qoidasi yo‘q; zaiflik yo‘qligi tasdiqlanmadi."))
                return
            proof = evidence("offline_knowledge_lookup", device["ip"],
                {"evidenceKind": kind, "queriedProductVersions": len(products), "coveredByKnowledge": len(matched.checked),
                 "products": [{"product": item.product, "version": item.version} for item in products],
                 "candidateCount": candidates, "confirmedVulnerabilities": 0, "deviceReported": True}, source="offline_knowledge")
            reason = (f"{candidates} ta CVE nomzodi topildi: bu firmware matni mosligi, zaiflik tasdig‘i emas. Matn qurilmaning o‘z ma’lumoti, "
                      "tuzatma esa versiyani o‘zgartirmasdan kiritilgan bo‘lishi mumkin; ishlab chiqaruvchi bilan tekshiring."
                      if candidates else "Imzolangan bazada moslik topilmadi. Bu zaiflik yo‘qligini tasdiqlamaydi.")
            device["checks"].append(check(identifier, title, "observed", proof, reason))
        except Exception:
            device["checks"].append(check(identifier, title, "error",
                reason="Bilim bazasini tekshirishda xato; firmware CVE holati tasdiqlanmadi."))

    def _match_windows_software(self, run: _Run, device: dict):
        """WIN-05: CVE candidates for the programs listed in the Windows Uninstall registry keys.

        Never a pass and never a confirmed vulnerability: a program name and version are text the installer wrote, a
        version match says nothing about patches or the exact build, so every match stays a candidate that needs manual validation.
        """
        if not any(item.get("id") == "WIN-SOFTWARE" for item in device["checks"]):
            return
        title = "Dasturlardagi CVE tahlili"
        products = _windows_software_observations(device["checks"])
        if not products:
            device["checks"].append(check("WIN-05", title, "not_checked",
                reason="Dasturlar ro‘yxati to‘liq va yaroqli yozuvlar bilan o‘qilmadi (kesilgan, takrorlangan yoki yaroqsiz) yoki versiyali dastur yo‘q; CVE bilan solishtirib bo‘lmadi."))
            return
        matcher = run.knowledge_matcher
        if matcher is None:
            device["checks"].append(check("WIN-05", title, "not_checked",
                reason="Faol imzolangan oflayn bilim bazasi mavjud emas; dasturlar CVE bilan solishtirilmadi."))
            return
        if not self._gate(run):
            return
        before = len(device["advisories"])
        try:
            matched = matcher(products)
            if not self._add_candidates(run, device, products, matched, {item["id"] for item in device["advisories"]}):
                return
            if not self._gate(run):
                return
            candidates = len(device["advisories"]) - before
            if not matched.checked:
                device["checks"].append(check("WIN-05", title, "not_checked",
                    reason="Imzolangan bazada o‘rnatilgan dasturlardan birortasi uchun qoida yo‘q; zaiflik yo‘qligi tasdiqlanmadi."))
                return
            proof = evidence("offline_knowledge_lookup", device["ip"],
                {"evidenceKind": "windows-software", "queriedProductVersions": len(products), "coveredByKnowledge": len(matched.checked),
                 "candidateCount": candidates, "confirmedVulnerabilities": 0, "installerReported": True,
                 "inventoryEvidenceSha256": products[0].sha256}, source="offline_knowledge")
            reason = (f"{candidates} ta CVE nomzodi topildi: bu dastur nomi va versiyasi mosligi, zaiflik tasdig‘i emas. Matn o‘rnatuvchining o‘zi yozgan, "
                      "tuzatma esa versiyani o‘zgartirmasdan kiritilgan bo‘lishi mumkin; ishlab chiqaruvchi bilan tekshiring."
                      if candidates else "Imzolangan bazada moslik topilmadi. Bu zaiflik yo‘qligini tasdiqlamaydi.")
            if len(matched.checked) < len(products):
                reason += f" {len(products)} ta versiyali dasturdan {len(matched.checked)} tasi uchun bazada qoida bor; qolganlari solishtirilmadi."
            device["checks"].append(check("WIN-05", title, "observed", proof, reason))
        except Exception:
            device["checks"].append(check("WIN-05", title, "error",
                reason="Bilim bazasini tekshirishda xato; dasturlar CVE holati tasdiqlanmadi."))

    def _worker(self, run: _Run):
        try:
            self._load_credentials(run)
            if not self._gate(run):
                return
            with self._commit_guard(run) as allowed:
                if not allowed:
                    return
                run.snapshot["localHost"] = _local_inventory()
                try:
                    sources = self._preflight_reader()  # (interfaces, route) or (interfaces, route, gateway)
                    interfaces, route = sources[0], sources[1]
                    run.snapshot["preflight"] = build_preflight(run.plan, run.request, run.expiry, interfaces, route,
                                                                default_gateway=sources[2] if len(sources) > 2 else None)
                except Exception:
                    run.snapshot["preflight"] = {"status": "unknown", "warnings": ["Tayyorgarlik ma’lumotlari o‘qilmadi."], "networkRequests": False}
                for warning in run.snapshot["preflight"]["warnings"]:
                    self._event(run, "warning", "Tayyorgarlik: " + warning)
                run.snapshot["phase"] = copy.deepcopy(PHASES[1])
                run.snapshot["modules"][0]["status"] = "complete"
                run.snapshot["modules"][1]["status"] = "running"
                run.snapshot["modules"][2]["status"] = "running" if run.credentials else "limited"
                self._event(run, "info", "Scope tasdiqlandi. Faqat belgilangan IP va portlarga read-only ulanishlar boshlandi.")
                run.snapshot["revision"] += 1
            self._publish(run)
            targets = iter(run.plan.addresses)
            pending = {}
            executor = ThreadPoolExecutor(max_workers=run.request["concurrency"], thread_name_prefix="arkon-host")
            try:
                while True:
                    if not self._gate(run):
                        break
                    while len(pending) < run.request["concurrency"] and self._gate(run):
                        ip = next(targets, None)
                        if ip is None:
                            break
                        future = executor.submit(self._inspect, run, ip)
                        pending[future] = ip
                        with self._lock:
                            run.inflight.add(future)
                        def forget(completed, current=run):
                            with self._lock:
                                current.inflight.discard(completed)
                        future.add_done_callback(forget)
                    if not pending:
                        break
                    finished, _ = wait(pending, timeout=0.2, return_when=FIRST_COMPLETED)
                    for future in finished:
                        ip = pending.pop(future)
                        try:
                            device = future.result()
                        except Exception:
                            device = {"id": stable_id("device", ip), "name": ip, "ip": ip, "mac": None, "vendor": None,
                                      "type": "Noma’lum", "category": "other", "status": "limited", "responsive": False,
                                      "coverageReason": "Tekshiruv moduli xato bilan yakunlandi; boshqa IP tekshiruvlari davom etadi.",
                                      "services": [], "findings": [], "checks": [check("ENGINE-HOST", "Qurilma tekshiruvi", "error", reason="Collector xatosi.")],
                                      "source": "network", "demo": False}
                        if not self._gate(run):
                            break
                        with self._commit_guard(run) as allowed:
                            if not allowed:
                                break
                            run.completed += 1
                            run.snapshot["devices"].append(device)
                            run.snapshot["findings"].extend(device["findings"])
                            run.snapshot["advisories"].extend(device.get("advisories", []))
                            coverage = run.snapshot["coverage"]
                            coverage[device["status"] if device["status"] in ("checked", "limited", "unreachable") else "limited"] += 1
                            coverage["discovered"] += int(device.get("responsive", False))
                            coverage["pending"] = coverage["planned"] - run.completed
                            run.snapshot["progress"] = round(95 * run.completed / coverage["planned"], 1)
                            run.snapshot["phase"] = copy.deepcopy(PHASES[2])
                            self._event(run, "success" if device["status"] == "checked" else "warning",
                                        f"{ip}: {device['coverageReason']}", device["id"])
                            run.snapshot["revision"] += 1
                        self._publish(run)
            finally:
                for future in pending:
                    future.cancel()
                # Futures receive stop via gate; no unbounded queue was submitted.
                executor.shutdown(wait=False, cancel_futures=True)
            if not self._gate(run):
                return
            with self._commit_guard(run) as allowed:
                if not allowed:
                    return
                run.snapshot["phase"] = copy.deepcopy(PHASES[3])
                run.snapshot["modules"][1]["status"] = "complete"
                auth_checks = [item for device in run.snapshot["devices"] for item in device["checks"] if item["id"].startswith(("WIN-", "LIN-", "AD-", "AUTH-", "SNMP-", "ONVIF-")) and item["id"] not in WINDOWS_DERIVED_IDS and item["id"] not in AD_DERIVED_IDS]
                run.snapshot["modules"][2]["status"] = "complete" if auth_checks and all(item["outcome"] in {"observed", "pass", "finding", "not_applicable"} for item in auth_checks) else "limited"
                run.snapshot["modules"][3]["status"] = "complete"
                run.snapshot["modules"][4]["status"] = "running"
                run.snapshot["revision"] += 1
            self._publish(run)
            if not self._gate(run):
                return
            with self._commit_guard(run) as allowed:
                if not allowed:
                    return
                run.snapshot.update({"phase": copy.deepcopy(PHASES[4]), "progress": 100,
                                     "resultStatus": "complete", "complete": True, "partial": False,
                                     "finishedAt": utc_now(), "elapsedMs": run.elapsed_ms()})
                run.snapshot["modules"][4]["status"] = "complete"
                self._event(run, "success", "Audit yakunlandi. Bajarilmagan va cheklangan tekshiruvlar natijada alohida ko‘rsatilgan.")
                run.snapshot["revision"] += 1
            self._publish(run)
        except Exception:
            with self._lock:
                if run.snapshot["resultStatus"] in ("running", "paused"):
                    self._stop_locked(run, "Audit koordinatori xatosi. Mavjud qisman natijalar saqlandi.")
            self._publish(run)
        finally:
            egress.release(getattr(run, "egress_token", None))  # SEC-16: the approval of this audit's addresses ends with the audit
            # Drop this run's references to decrypted vault values.
            run.credentials.clear()
            if self._credential_release is not None:
                try:
                    self._credential_release(list(run.request.get("credentialIds") or []))
                except Exception:
                    pass  # forgetting a session secret must never turn into an audit failure
            run.knowledge_matcher = None
            run.lifecycle_lookup = None
            run.camera_lifecycle_lookup = None
            run.windows_knowledge = None
            run.nuclei = None
