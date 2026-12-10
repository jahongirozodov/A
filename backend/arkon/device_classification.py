"""LAN-05: what kind of device is this, with the reason and how sure the audit is.

The classification is derived, with fixed written rules, only from what the device (or the operator's import file) *said about itself*
and that is already stored in the snapshot: the Windows ``DomainRole`` of the CIM read, the AD ``RootDSE`` answer of the LDAPS server, the ONVIF
identity, the standard printer / UPS tables of SNMP, the SNMP ``sysServices`` bits and ``sysDescr`` text, the running services of an SSH read.
Nothing is asked of the device again and nothing is sent. An open port, a banner, a web page title, a MAC prefix or an address never decides a
role: a device with nothing but ports stays «Noma’lum» and the reason says what would improve it.

Confidence has three levels, the same words an administrator already sees on vulnerability records:

* ``confirmed`` — the device itself answered with a structured fact that defines the role (Windows ``DomainRole``, a LDAPS ``RootDSE``, ONVIF
  receivers, the Printer-MIB device type);
* ``likely`` — a structured capability declaration that fits the role but does not define it (SNMP ``sysServices`` layer bits, a running hypervisor
  service, a display manager);
* ``tentative`` — free text the device (or an import file) wrote about itself: the ``sysDescr`` words, a file's own «type» column, a Linux host
  without a display manager. Never used to change the stored category used by the policy controls.

Two rules that disagree without one being a refinement of the other leave the device ``unknown`` with the disagreement shown: nothing is merged
automatically. The result is stored with the rule version, so a later change of the rules never rewrites an old audit; ``classify`` is pure.
"""
from __future__ import annotations

import re

from .camera_controls import role_of, single
from .device_snmp import device_role
from .windows_dc_read import domain_role

RULES_VERSION = "arkon-classification-1"

# role -> (Uzbek label, stored category, stored type). Category and type are the long-standing values the policy controls and the filters use.
ROLES = {
    "domain_controller": ("Domen kontrolleri", "server", "Server"),
    "server": ("Server", "server", "Server"),
    "endpoint": ("Ishchi stansiya (endpoint)", "workstation", "Ishchi stansiya"),
    "network_device": ("Tarmoq qurilmasi (router yoki switch)", "network", "Tarmoq qurilmasi"),
    "router": ("Router", "network", "Tarmoq qurilmasi"),
    "switch": ("Switch", "network", "Tarmoq qurilmasi"),
    "firewall": ("Firewall", "network", "Tarmoq qurilmasi"),
    "access_point": ("Wi-Fi nuqtasi (AP)", "network", "Tarmoq qurilmasi"),
    "camera": ("Kamera", "camera", "Kamera"),
    "nvr": ("NVR / DVR", "camera", "NVR / DVR"),
    "printer": ("Printer / MFP", "printer", "Printer"),
    "nas": ("NAS (tarmoq xotirasi)", "server", "Server"),
    "virtualization": ("Virtualizatsiya xosti", "server", "Server"),
    "it_iot": ("IT IoT (masalan UPS)", "printer", "IT IoT"),
    "unknown": ("Noma’lum", "other", "Noma’lum"),
}
# A role that is a more specific reading of another one: when both are claimed at the same strength the specific one wins and is not a disagreement.
PARENT = {"domain_controller": "server", "nas": "server", "virtualization": "server",
          "router": "network_device", "switch": "network_device", "firewall": "network_device", "access_point": "network_device"}
LEVELS = {"confirmed": 3, "likely": 2, "tentative": 1}
LEVEL_LABELS = {"confirmed": "Tasdiqlangan", "likely": "Ehtimoliy", "tentative": "Taxminiy", "unknown": "Noma’lum"}
_STORED_CATEGORY_LEVELS = {"confirmed", "likely"}
_CATEGORY_TO_ROLE = {"server": "server", "workstation": "endpoint", "network": "network_device", "camera": "camera", "printer": "printer"}

# Words the device wrote in its own sysDescr; every row is tentative. Per row: (role, product names, generic words).
# A product name is matched as a whole word (a hyphen after it, as in «FortiGate-60F», is fine). A generic word («router», «switch») is matched only
# when it stands alone: «router-config-tool» or «core-switch-agent» is the name of a program or a host, not a statement about the device.
_DESCRIPTION_WORDS = (
    ("firewall", r"fortigate|fortios|pfsense|opnsense|pan-os|palo alto|adaptive security appliance|sonicos|sonicwall|watchguard|check point", r"firewall"),
    ("access_point", r"unifi ap", r"access point|wireless access"),
    ("nas", r"synology|diskstation|qnap|truenas|freenas|netapp|data ontap", None),
    ("virtualization", r"vmware esxi|esxi|proxmox|xenserver|citrix hypervisor|vcenter", None),
    ("router", r"routeros|mikrotik", r"router"),
    ("switch", None, r"switch"),
)
_WORD_START, _WORD_END = r"(?<![A-Za-z0-9])", r"(?![A-Za-z0-9])"
_ALONE_START, _ALONE_END = r"(?<![A-Za-z0-9_-])", r"(?![A-Za-z0-9_-])"
_HYPERVISOR_UNITS = ("libvirtd.service", "virtqemud.service", "pve-cluster.service", "pvedaemon.service", "xenstored.service")
_DESKTOP_UNITS = ("gdm.service", "gdm3.service", "lightdm.service", "sddm.service", "display-manager.service")


def _proof(item):
    proof = item.get("evidence") if isinstance(item, dict) else None
    return proof if isinstance(proof, dict) else {}


def _ref(item, note=""):
    proof = _proof(item)
    ref = {"checkId": item.get("id"), "sha256": proof.get("sha256"), "observedAt": proof.get("observedAt")}
    if note:
        ref["note"] = note
    return ref


def _vote(role, level, rule, reasons, refs=()):
    return {"role": role, "confidence": level, "rule": rule, "reasons": list(reasons), "evidence": [dict(ref) for ref in refs]}


def _observed(checks, identifier):
    item = single(checks, identifier)
    return item if item is not None and item.get("outcome") == "observed" and _proof(item).get("source") == "network" else None


# -- one function per rule -----------------------------------------------------------------------------------------------------------------

def _rule_directory(device):
    item = _observed(device.get("checks", []), "AD-ROOTDSE")
    if item is None or not _proof(item).get("details"):
        return []
    return [_vote("domain_controller", "confirmed", "CLS-AD-ROOTDSE",
                  ["Qurilmaning o‘zi LDAPS orqali domen katalogi (RootDSE) ma’lumotini qaytardi: u domen kontrolleri."], [_ref(item)])]


_WINDOWS_ROLES = {
    0: ("endpoint", "Windows CIM (Win32_ComputerSystem) DomainRole = 0: mustaqil ish stansiyasi."),
    1: ("endpoint", "Windows CIM (Win32_ComputerSystem) DomainRole = 1: domen a’zosi ish stansiyasi."),
    2: ("server", "Windows CIM (Win32_ComputerSystem) DomainRole = 2: mustaqil server."),
    3: ("server", "Windows CIM (Win32_ComputerSystem) DomainRole = 3: domen a’zosi server."),
    4: ("domain_controller", "Windows CIM (Win32_ComputerSystem) DomainRole = 4: zaxira domen kontrolleri."),
    5: ("domain_controller", "Windows CIM (Win32_ComputerSystem) DomainRole = 5: birlamchi domen kontrolleri."),
}


def _rule_windows(device):
    value = domain_role(device.get("inventory") if isinstance(device.get("inventory"), dict) else {})
    item = _observed(device.get("checks", []), "WIN-COMPUTER")
    if value is None or item is None:
        return []
    role, reason = _WINDOWS_ROLES[value]
    return [_vote(role, "confirmed", "CLS-WIN-DOMAINROLE", [reason], [_ref(item)])]


def _rule_camera(device):
    try:
        found = role_of(device.get("checks", []))
    except (TypeError, AttributeError, KeyError, ValueError, IndexError):
        return []
    if not found or found.get("role") not in {"camera", "nvr"}:
        return []
    level = "confirmed" if found.get("certainty") == "observed" else "tentative"
    refs = [_ref(item) for item in device.get("checks", []) if str(item.get("id", "")).startswith("ONVIF-") and item.get("outcome") == "observed"][:3]
    return [_vote(found["role"], level, "CLS-ONVIF-IDENTITY", [str(text) for text in found.get("basis", []) if isinstance(text, str)][:3]
                  or ["ONVIF orqali o‘qilgan qurilma ma’lumoti."], refs)]


def _rule_device_mibs(device):
    try:
        role = device_role(device.get("checks", []))
    except (TypeError, AttributeError, KeyError, ValueError, IndexError):
        return []
    refs = [_ref(item) for item in device.get("checks", []) if str(item.get("id", "")).startswith("SNMP-") and item.get("outcome") in {"observed", "not_checked"}
            and item.get("id") in {"SNMP-HR-DEVICES", "SNMP-HR-PRINTER", "SNMP-PRT-GENERAL", "SNMP-UPS-IDENT"}][:3]
    if role == "printer":
        return [_vote("printer", "confirmed", "CLS-SNMP-PRINTER", ["Qurilma SNMP standart jadvalida (HOST-RESOURCES / Printer-MIB) o‘zini printer deb e’lon qildi."], refs)]
    if role == "iot":
        return [_vote("it_iot", "confirmed", "CLS-SNMP-UPS", ["Qurilma SNMP UPS-MIB identifikatsiya jadvalini qaytardi: u IT IoT (UPS) qurilmasi."], refs)]
    return []


def _snmp_system(device):
    item = _observed(device.get("checks", []), "SNMP-SYSTEM")
    values = (_proof(item).get("details") or {}).get("values") if item is not None else None
    return (item, values) if isinstance(values, dict) else (None, {})


def _rule_snmp_services(device):
    item, values = _snmp_system(device)
    services = values.get("sysServices")
    if item is None or type(services) is not int or not 0 <= services <= 127:
        return []
    if services & 64:  # a device that offers applications is a host; the layer bits alone do not make it a network device
        return []
    routes, bridges = bool(services & 4), bool(services & 2)
    if routes and bridges:
        return [_vote("network_device", "likely", "CLS-SNMP-SERVICES",
                      [f"sysServices = {services}: qurilma ikkinchi va uchinchi qatlamda ishlashini e’lon qildi (router yoki L3 switch)."], [_ref(item)])]
    if routes:
        return [_vote("router", "likely", "CLS-SNMP-SERVICES", [f"sysServices = {services}: qurilma uchinchi qatlamda (IP yo‘naltirish) ishlashini e’lon qildi."], [_ref(item)])]
    if bridges:
        return [_vote("switch", "likely", "CLS-SNMP-SERVICES", [f"sysServices = {services}: qurilma ikkinchi qatlamda (ko‘prik / switch) ishlashini e’lon qildi."], [_ref(item)])]
    return []


def _rule_snmp_description(device):
    item, values = _snmp_system(device)
    text = values.get("sysDescr")
    if item is None or not isinstance(text, str) or not text.strip():
        return []
    votes = []
    for role, products, generic in _DESCRIPTION_WORDS:
        match = None
        for pattern, start, end in ((products, _WORD_START, _WORD_END), (generic, _ALONE_START, _ALONE_END)):
            match = match or (re.search(start + r"(?:" + pattern + r")" + end, text, re.IGNORECASE) if pattern else None)
        if match:
            votes.append(_vote(role, "tentative", "CLS-SNMP-DESCR",
                               [f"SNMP sysDescr matnida «{match.group(0)[:40]}» so‘zi bor. Bu qurilmaning o‘z yozgan matni, tasdiqlangan dalil emas."], [_ref(item)]))
    return votes[:1]  # the first matching row of the fixed order; one text never claims several roles


def _output(device, identifier):
    item = _observed(device.get("checks", []), identifier)
    details = _proof(item).get("details") if item is not None else None
    if item is None or not isinstance(details, dict) or details.get("truncated") or not isinstance(details.get("output"), str):
        return None, None
    return item, details["output"]


def _rule_linux(device):
    if not isinstance(device.get("inventory"), dict) or not device["inventory"].get("LIN-OS"):
        return []
    services_item, text = _output(device, "LIN-SERVICES")
    if services_item is None:
        return []
    units = {line.split(None, 1)[0].lower() for line in text.splitlines() if line.strip()}
    hypervisor = sorted(units & set(_HYPERVISOR_UNITS))
    desktop = sorted(units & set(_DESKTOP_UNITS))
    if hypervisor:
        return [_vote("virtualization", "likely", "CLS-LINUX-HYPERVISOR", [f"Faol xizmatlar ichida virtualizatsiya xizmati bor: {', '.join(hypervisor)}."], [_ref(services_item)])]
    if desktop:
        return [_vote("endpoint", "likely", "CLS-LINUX-DESKTOP", [f"Faol xizmatlar ichida grafik kirish xizmati bor: {', '.join(desktop)}; bu ish stansiyasiga xos."], [_ref(services_item)])]
    return [_vote("server", "tentative", "CLS-LINUX-HEADLESS", ["Linux SSH orqali o‘qildi, faol xizmatlar ichida grafik kirish xizmati yo‘q; server bo‘lishi mumkin, ammo bu qurilma rolini isbotlamaydi."], [_ref(services_item)])]


def _rule_import(device):
    if device.get("source") != "import":
        return []
    role = _CATEGORY_TO_ROLE.get(str(device.get("category") or ""))
    if role is None:
        return []
    return [_vote(role, "tentative", "CLS-IMPORT-DECLARED", ["Import fayli qurilma turini shunday ko‘rsatgan; ARKON bu qatorni jonli tekshirmagan."], [])]


_RULES = (_rule_directory, _rule_windows, _rule_camera, _rule_device_mibs, _rule_snmp_services, _rule_snmp_description, _rule_linux, _rule_import)


def _lineage(role):
    chain = {role}
    while role in PARENT:
        role = PARENT[role]
        chain.add(role)
    return chain


def _decide(votes):
    """The winning vote(s): the strongest level; at one level every role must be the same or a refinement of one chain, else it is a disagreement."""
    top = max(LEVELS[vote["confidence"]] for vote in votes)
    strongest = [vote for vote in votes if LEVELS[vote["confidence"]] == top]
    roles = {vote["role"] for vote in strongest}
    specific = [role for role in roles if all(other in _lineage(role) for other in roles)]
    if len(specific) == 1:
        winner = specific[0]
        return winner, [vote for vote in strongest if vote["role"] in _lineage(winner)], False
    return "unknown", strongest, True


def classify(device) -> dict:
    """The classification record of one stored device. Pure: it reads the device and returns a new dict."""
    votes = []
    if isinstance(device, dict):
        for rule in _RULES:
            try:
                votes.extend(rule(device))
            except (TypeError, AttributeError, KeyError, ValueError, IndexError):
                continue  # evidence of an unexpected shape declares nothing
    if not votes:
        return {"role": "unknown", "label": ROLES["unknown"][0], "confidence": "unknown", "confidenceLabel": LEVEL_LABELS["unknown"], "rule": None,
                "reasons": ["Qurilma turini aniqlash uchun yetarli dalil yo‘q: faqat ochiq port yoki manzil qurilma turini isbotlamaydi. "
                            "Aniqroq natija uchun mos hisob bilan (WinRM, SSH, SNMPv3, ONVIF) audit o‘tkazing yoki dalil faylini import qiling."],
                "evidence": [], "alternatives": [], "conflict": False, "rulesVersion": RULES_VERSION}
    role, winners, conflict = _decide(votes)
    if conflict:
        names = ", ".join(sorted({ROLES[vote["role"]][0] for vote in winners}))
        record = {"role": "unknown", "label": ROLES["unknown"][0], "confidence": "unknown", "confidenceLabel": LEVEL_LABELS["unknown"], "rule": None,
                  "reasons": [f"Dalillar bir-biriga zid: {names}. Qurilma turi avtomatik tanlanmadi; qo‘lda tekshiring."],
                  "evidence": [ref for vote in winners for ref in vote["evidence"]][:6], "conflict": True, "rulesVersion": RULES_VERSION}
    else:
        best = max(winners, key=lambda vote: (vote["role"] == role, len(vote["reasons"])))
        level = max((vote["confidence"] for vote in winners), key=lambda value: LEVELS[value])
        record = {"role": role, "label": ROLES[role][0], "confidence": level, "confidenceLabel": LEVEL_LABELS[level], "rule": best["rule"],
                  "reasons": [reason for vote in winners for reason in vote["reasons"]][:4],
                  "evidence": [ref for vote in winners for ref in vote["evidence"]][:6], "conflict": False, "rulesVersion": RULES_VERSION}
    used = {id(vote) for vote in winners}
    record["alternatives"] = [{"role": vote["role"], "label": ROLES[vote["role"]][0], "confidence": vote["confidence"], "rule": vote["rule"], "reasons": vote["reasons"][:2]}
                              for vote in votes if id(vote) not in used][:4]
    return record


def apply_classification(device) -> dict:
    """Store the record on the device and, only when the device still has no kind and the record is ``confirmed`` or ``likely``, fill its category and type.

    A category the collectors already set is never overwritten, and a ``tentative`` or ``unknown`` record never touches the category: the policy controls
    (NET-07 by device type, risk grouping) must not run on a guess."""
    record = classify(device)
    device["classification"] = record
    if record["confidence"] in _STORED_CATEGORY_LEVELS and device.get("category") in (None, "", "other"):
        _label, category, kind = ROLES[record["role"]]
        device["category"], device["type"] = category, kind
    return record
