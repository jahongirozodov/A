"""TZ 6.1: the segment and link view of one stored audit, built only from what the snapshot already holds.

Nothing here connects to anything. The view is derived when it is asked for (like the NET-09 matrix of ``network_policy`` and the NVR links of
``camera_links``), so no stored snapshot changes and an old audit simply shows less. Four kinds of link are kept apart and each one carries the
evidence it comes from (check id, device, SHA-256, time):

* ``physical`` — confirmed: both devices of the audit declared each other through LLDP or CDP, and each name matched exactly one audited device;
* ``logical`` — the audit computer's own route to its default gateway, or an NVR channel the recorder itself reported (CAM-08). That an address
  sits in a subnet is a *segment*, not a link: sharing a subnet or an address prefix never creates a link;
* ``estimated`` — one device declared a neighbour (the other side was not read or did not agree), or an operator's import file said so. It is a
  claim, never a fact;
* ``unknown`` — a declared neighbour that no audited device matches (or several match). It is shown as the untrusted text the device wrote; it is
  never scanned, resolved or added to the scope.

A link is never inferred from an address, a port, a banner, a MAC prefix or the fact that two devices answered one audit. A missing link means
"not known", never "not connected". VLAN names read from a switch are listed on that switch; which hosts are in which VLAN is not read, so no
host is placed in a VLAN. The matrix compares the organization's forbidden zone-to-zone ports with what this audit computer observed: a clean
answer is "not observed open", never "compliant", and "blocked" would need confirmed firewall evidence that is not read here.
"""
from __future__ import annotations

import hashlib
import ipaddress

from .device_classification import classify
from .network import PORT_HINTS
from .network_policy import _vantage_zone, _zone_of
from .scope import _interval, _tokens

SCHEMA = "arkon-topology-1"
MAX_NODES = 5000
MAX_LINKS = 4000
KINDS = ("physical", "logical", "estimated", "unknown")
KIND_LABELS = {"physical": "Tasdiqlangan fizik", "logical": "Mantiqiy", "estimated": "Taxminiy", "unknown": "Noma’lum"}
# One fixed sentence per basis: the same words in the screen, the table of the report and the drawing.
BASIS_TEXT = {
    "lldp_cdp_reciprocal": "Ikkala qurilma ham bir-birini LLDP yoki CDP orqali qo‘shni deb e’lon qildi.",
    "lldp_cdp_one_sided": "Faqat bir qurilma ikkinchisini qo‘shni deb e’lon qildi; ikkinchi tomon tasdiqlamadi yoki o‘qilmadi.",
    "default_route": "Audit kompyuterining marshrut jadvalida standart shlyuz shu manzil.",
    "onvif_receiver": "NVR o‘zi shu manzilni kanal manbasi deb e’lon qildi (ONVIF).",
    "adapter_subnet": "Manzil audit kompyuterining tarmoq adapteri subnetiga kiradi.",
    "policy_zone": "Manzil tashkilot siyosatidagi zona CIDR qiymatiga kiradi.",
    "prefix_group": "Taxminiy guruh: bir xil manzil prefiksi. Bu VLAN yoki haqiqiy subnet emas.",
    "neighbor_unresolved": "Qurilma e’lon qilgan qo‘shni nomi auditdagi birorta qurilmaga aniq mos kelmadi.",
    "import_declared": "Bu bog‘lanishni operator import fayli ko‘rsatgan; ARKON uni jonli tekshirmagan.",
}
STATE_TEXT = {
    "violation": "Zid",
    "observed_clean": "Ochiq kuzatilmadi",
    "not_checked": "Tekshirilmagan",
    "out_of_scope": "Qamrovdan tashqari",
}
_NAME_LIMIT = 120


def _digest(*parts):
    return hashlib.sha256("|".join(str(part) for part in parts).encode("utf-8")).hexdigest()


def _text(value, limit=_NAME_LIMIT):
    """Untrusted text from a device: printable, bounded, trimmed. The screen escapes it as text."""
    if not isinstance(value, str):
        return None
    cleaned = "".join(char for char in value if char.isprintable()).strip()
    return cleaned[:limit] or None


def _proof(item):
    proof = item.get("evidence") if isinstance(item, dict) else None
    return proof if isinstance(proof, dict) else {}


def _ref(item, device, extra=None):
    proof = _proof(item)
    ref = {"checkId": item.get("id"), "deviceId": device.get("id"), "sha256": proof.get("sha256"), "observedAt": proof.get("observedAt"), "source": proof.get("source")}
    if extra:
        ref.update(extra)
    return ref


def _check(device, identifier):
    checks = device.get("checks")
    found = [item for item in checks if isinstance(item, dict) and item.get("id") == identifier] if isinstance(checks, list) else []
    return found[0] if len(found) == 1 else None


def _rows(device, identifier):
    """(check, rows, complete) of a stored SNMP table read from the network by this audit; (None, [], False) otherwise."""
    item = _check(device, identifier)
    proof = _proof(item) if item else {}
    details = proof.get("details") if isinstance(proof.get("details"), dict) else None
    if details is None or proof.get("source") != "network" or not isinstance(details.get("rows"), list):
        return None, [], False
    return item, [row for row in details["rows"] if isinstance(row, dict)], bool(details.get("complete")) and not details.get("truncated")


def _address(value):
    try:
        return ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return None


def _network(value):
    try:
        return ipaddress.ip_network(value, strict=False)
    except (ValueError, TypeError):
        return None


def _names(device):
    inventory = device.get("inventory") if isinstance(device.get("inventory"), dict) else {}
    system = inventory.get("snmpSystem") if isinstance(inventory.get("snmpSystem"), dict) else {}
    found = {_text(device.get("name")), _text(inventory.get("hostname")), _text(system.get("sysName"))}
    return {name.casefold() for name in found if name}


def _interface_label(device, index):
    inventory = device.get("inventory") if isinstance(device.get("inventory"), dict) else {}
    for row in inventory.get("snmpInterfaces", []) if isinstance(inventory.get("snmpInterfaces"), list) else []:
        if isinstance(row, dict) and row.get("ifIndex") == index and _text(row.get("ifName"), 64):
            return _text(row.get("ifName"), 64)
    return None


def _usable_devices(snapshot):
    rows = []
    for device in snapshot.get("devices", []) if isinstance(snapshot.get("devices"), list) else []:
        if not isinstance(device, dict) or _address(device.get("ip")) is None or not device.get("id"):
            continue
        if device.get("responsive") is False or device.get("status") in {"unreachable", "waiting"}:
            continue
        rows.append(device)
    return rows[:MAX_NODES]


def _adapters(snapshot):
    """Networks of the audit computer's own adapters: (name, address, network). From the preflight, else from the stored local interface list."""
    found = []
    preflight = snapshot.get("preflight") if isinstance(snapshot.get("preflight"), dict) else {}
    for row in preflight.get("adapters", []) if isinstance(preflight.get("adapters"), list) else []:
        network, address = _network(row.get("network")) if isinstance(row, dict) else None, _address(row.get("address")) if isinstance(row, dict) else None
        if network is not None and address is not None:
            found.append((_text(row.get("name"), 64) or "", str(address), network))
    if found:
        return found
    local = snapshot.get("localHost") if isinstance(snapshot.get("localHost"), dict) else {}
    for row in local.get("interfaces", []) if isinstance(local.get("interfaces"), list) else []:
        for entry in row.get("addresses", []) if isinstance(row, dict) and isinstance(row.get("addresses"), list) else []:
            address = _address(str(entry.get("address", "")).split("%")[0]) if isinstance(entry, dict) else None
            if address is None or address.version != 4 or address.is_loopback or address.is_link_local or address.is_unspecified:
                continue
            network = _network(f"{address}/{entry.get('netmask')}")
            if network is not None:
                found.append((_text(row.get("name"), 64) or "", str(address), network))
    return found


def _zones(snapshot):
    policy = snapshot.get("policy") if isinstance(snapshot.get("policy"), dict) else {}
    segmentation = policy.get("segmentation") if isinstance(policy.get("segmentation"), dict) else {}
    zones = []
    for zone in segmentation.get("zones", []) if isinstance(segmentation.get("zones"), list) else []:
        if isinstance(zone, dict) and isinstance(zone.get("name"), str) and isinstance(zone.get("cidrs"), list):
            cidrs = [str(_network(item)) for item in zone["cidrs"] if _network(item) is not None]  # the network form: 10.1.0.5/24 is 10.1.0.0/24
            if cidrs:
                zones.append({"name": zone["name"], "cidrs": cidrs})
    rules = [rule for rule in segmentation.get("forbidden", []) if isinstance(rule, dict) and isinstance(rule.get("ports"), list)] \
        if isinstance(segmentation.get("forbidden"), list) else []
    return zones, rules


def _overlaps_scope(scope, cidrs):
    """True when any scope token shares an address with one of the CIDRs. A hostname token cannot be placed, so it never counts."""
    try:
        tokens = _tokens(scope or "")
        for token in tokens:
            interval = _interval(token, usable_hosts=False)
            if interval is None:
                continue
            for cidr in cidrs:
                network = _network(cidr)
                if network is not None and network.version == interval[0] and interval[1] <= int(network.broadcast_address) and int(network.network_address) <= interval[2]:
                    return True
    except (ValueError, TypeError):
        return False
    return False


def _prefix_of(address):
    value = _address(address)
    if value is None or value.version != 4:
        return None
    return str(ipaddress.ip_network(f"{value}/24", strict=False))


# -- segments --------------------------------------------------------------------------------------------------------------------------------

def _segments(snapshot, devices):
    segments, member_of = {}, {}

    def add(segment, device_id):
        segments.setdefault(segment["id"], {**segment, "deviceIds": []})["deviceIds"].append(device_id)
        member_of.setdefault(device_id, []).append(segment["id"])

    adapters = _adapters(snapshot)
    zones, _rules = _zones(snapshot)
    for device in devices:
        address = _address(device["ip"])
        placed = False
        for name, own, network in adapters:
            if address.version == network.version and address in network:
                add({"id": f"adapter:{network}", "kind": "adapter", "certainty": "confirmed", "label": str(network), "cidrs": [str(network)], "adapter": name, "basis": "adapter_subnet"}, device["id"])
                placed = True
                break
        zone_name = _zone_of(zones, device["ip"]) if zones else None
        if zone_name:
            zone = next(item for item in zones if item["name"] == zone_name)
            add({"id": f"zone:{zone_name}", "kind": "zone", "certainty": "policy", "label": zone_name, "cidrs": list(zone["cidrs"]), "basis": "policy_zone"}, device["id"])
            placed = True
        if not placed:
            prefix = _prefix_of(device["ip"])
            if prefix:
                add({"id": f"prefix:{prefix}", "kind": "prefix", "certainty": "estimated", "label": prefix, "cidrs": [prefix], "basis": "prefix_group"}, device["id"])
            else:
                add({"id": "prefix:other", "kind": "prefix", "certainty": "estimated", "label": "Boshqa manzillar", "cidrs": [], "basis": "prefix_group"}, device["id"])
    # An adapter subnet of the audit computer with no audited device is still a segment the audit computer is on.
    for name, own, network in adapters:
        segments.setdefault(f"adapter:{network}", {"id": f"adapter:{network}", "kind": "adapter", "certainty": "confirmed", "label": str(network), "cidrs": [str(network)],
                                                     "adapter": name, "basis": "adapter_subnet", "deviceIds": []})
    for zone in zones:
        segments.setdefault(f"zone:{zone['name']}", {"id": f"zone:{zone['name']}", "kind": "zone", "certainty": "policy", "label": zone["name"], "cidrs": list(zone["cidrs"]),
                                                     "basis": "policy_zone", "deviceIds": []})
    order = {"adapter": 0, "zone": 1, "prefix": 2}
    rows = sorted(segments.values(), key=lambda item: (order[item["kind"]], item["label"]))
    for row in rows:
        row["deviceCount"] = len(row["deviceIds"])
    return rows, member_of


# -- nodes ------------------------------------------------------------------------------------------------------------------------------------

def _node(device, member_of):
    stored = device.get("classification") if isinstance(device.get("classification"), dict) else None
    record = stored or {**classify(device), "computedOnRead": True}
    inventory = device.get("inventory") if isinstance(device.get("inventory"), dict) else {}
    vlans = []
    _item, vlan_rows, _complete = _rows(device, "SNMP-VLANS")
    for row in vlan_rows[:64]:
        if isinstance(row.get("vlanId"), int) and not isinstance(row.get("vlanId"), bool):
            vlans.append({"id": row["vlanId"], "name": _text(row.get("name"), 64)})
    return {"id": device["id"], "kind": "device", "ip": device["ip"], "name": _text(device.get("name")) or _text(inventory.get("hostname")) or device["ip"],
            "mac": _text(device.get("mac"), 32), "category": device.get("category") if isinstance(device.get("category"), str) else None,
            "type": _text(device.get("type"), 64), "status": device.get("status"),
            "role": record.get("role"), "roleLabel": record.get("label"), "confidence": record.get("confidence"), "confidenceLabel": record.get("confidenceLabel"),
            "reasons": [reason for reason in (record.get("reasons") or []) if isinstance(reason, str)][:4], "conflict": bool(record.get("conflict")),
            "segmentIds": member_of.get(device["id"], []), "vlans": vlans, "vlanMembershipRead": False}


# -- links ------------------------------------------------------------------------------------------------------------------------------------

def _ports_of(a, ports):
    """(port label on a's side, port label on b's side) from the declarations: what a device called its own port, or what its neighbour called the far end."""
    sides = {"a": [], "b": []}
    for row in ports or []:
        mine, theirs = ("a", "b") if row.get("by") == a else ("b", "a") if row.get("by") else (None, None)
        if mine is None:
            mine, theirs = "a", "b"
        for side, value in ((mine, row.get("localPort")), (theirs, row.get("remotePort"))):
            if value and value not in sides[side]:
                sides[side].append(value)
    return (", ".join(sides["a"])[:128] or None), (", ".join(sides["b"])[:128] or None)


def _link(kind, basis, a, b, evidence, source="network", **extra):
    port_a, port_b = _ports_of(a, extra.get("ports"))
    return {"id": _digest(kind, basis, a, b)[:16], "kind": kind, "basis": basis, "basisText": BASIS_TEXT[basis], "a": a, "b": b, "source": source,
            "evidence": evidence, "portA": port_a, "portB": port_b, **extra}


def _declarations(devices, by_name):
    """Every neighbour row of every audited device: resolved to an audited device id, or kept as unresolved untrusted text."""
    found = []
    for device in devices:
        for check_id, protocol, name_key, port_key, local_key in (("SNMP-LLDP", "lldp", "systemName", "portDescription", "localPortNumber"),
                                                                   ("SNMP-CDP", "cdp", "deviceId", "devicePort", "localIfIndex")):
            item, rows, complete = _rows(device, check_id)
            seen = set()
            for row in rows:
                name = _text(row.get(name_key))
                local_index = row.get(local_key) if isinstance(row.get(local_key), int) and not isinstance(row.get(local_key), bool) else None
                remote_port = _text(row.get(port_key), 64)
                key = (name, local_index, remote_port)
                if name is None or key in seen:
                    continue
                seen.add(key)
                owners = by_name.get(name.casefold(), set())
                target = next(iter(owners)) if len(owners) == 1 else None
                local_port = _interface_label(device, local_index) if protocol == "cdp" else None
                found.append({"by": device["id"], "protocol": protocol, "name": name, "target": target, "ambiguous": len(owners) > 1,
                              "localPort": local_port or (f"{local_index}-port" if local_index is not None else None), "remotePort": remote_port,
                              "evidence": _ref(item, device, {"protocol": protocol}), "complete": complete})
    return found


def _neighbor_links(snapshot, devices):
    by_name = {}
    for device in devices:
        for name in _names(device):
            by_name.setdefault(name, set()).add(device["id"])
    network_source = snapshot.get("source") == "network"
    pairs, unresolved, nodes = {}, {}, {}
    for row in _declarations(devices, by_name):
        if row["target"] == row["by"]:
            continue  # a device naming itself is not a link
        if row["target"] is None:
            node_id = "unresolved:" + _digest(row["name"].casefold())[:12]
            nodes[node_id] = {"id": node_id, "kind": "unresolved", "name": row["name"], "ip": None, "segmentIds": [],
                              "reason": "ambiguous" if row["ambiguous"] else "no_match"}
            unresolved.setdefault((row["by"], node_id), []).append(row)
            continue
        pairs.setdefault(tuple(sorted((row["by"], row["target"]))), []).append(row)
    links = []
    for (first, second), rows in pairs.items():
        sides = {row["by"] for row in rows}
        confirmed = network_source and sides == {first, second}
        links.append(_link("physical" if confirmed else "estimated", "lldp_cdp_reciprocal" if confirmed else "lldp_cdp_one_sided", first, second,
                           [row["evidence"] for row in rows][:8], source="network" if network_source else snapshot.get("source"),
                           ports=[{"by": row["by"], "protocol": row["protocol"], "localPort": row["localPort"], "remotePort": row["remotePort"]} for row in rows][:8]))
    for (owner, node_id), rows in unresolved.items():
        links.append(_link("unknown", "neighbor_unresolved", owner, node_id, [row["evidence"] for row in rows][:8], source="network" if network_source else snapshot.get("source"),
                           ports=[{"by": row["by"], "protocol": row["protocol"], "localPort": row["localPort"], "remotePort": row["remotePort"]} for row in rows][:8]))
    return links, nodes


def _gateway_link(snapshot, devices):
    preflight = snapshot.get("preflight") if isinstance(snapshot.get("preflight"), dict) else {}
    gateway = preflight.get("defaultGateway")
    if preflight.get("defaultRoute") != "present" or not isinstance(gateway, str):
        return []
    target = next((device for device in devices if device["ip"] == gateway), None)
    if target is None:
        return []
    return [_link("logical", "default_route", "observer", target["id"], [{"checkId": None, "deviceId": None, "sha256": None, "observedAt": snapshot.get("startedAt"),
                                                                          "source": "preflight", "field": "defaultGateway"}])]


def _recorder_links(devices):
    by_ip = {device["ip"]: device for device in devices}
    links = []
    for device in devices:
        item = _check(device, "CAM-08")
        proof = _proof(item) if item else {}
        details = proof.get("details") if isinstance(proof.get("details"), dict) else None
        if details is None or item.get("outcome") != "observed" or not isinstance(details.get("linkedAuditedAddresses"), list):
            continue
        for address in details["linkedAuditedAddresses"]:
            camera = by_ip.get(address) if isinstance(address, str) else None
            if camera is not None and camera["id"] != device["id"]:
                links.append(_link("logical", "onvif_receiver", device["id"], camera["id"], [_ref(item, device)], directed=True))
    return links


def _imported_links(snapshot, device_ids):
    """Links an operator's file declared (``snapshot['links']``): never better than ``estimated``, and only between devices of this snapshot."""
    links = []
    for row in snapshot.get("links", []) if isinstance(snapshot.get("links"), list) else []:
        if not isinstance(row, dict) or row.get("a") not in device_ids or row.get("b") not in device_ids or row.get("a") == row.get("b"):
            continue
        links.append(_link("estimated", "import_declared", row["a"], row["b"], [{"checkId": None, "deviceId": None, "sha256": row.get("sha256"), "observedAt": row.get("observedAt"),
                                                                                   "source": "import"}], source="import",
                           ports=[{"by": None, "protocol": "import", "localPort": _text(row.get("portA"), 64), "remotePort": _text(row.get("portB"), 64)}]))
    return links


# -- matrix -----------------------------------------------------------------------------------------------------------------------------------

def _facts(device):
    item = _check(device, "NET-09")
    proof = _proof(item) if item else {}
    details = proof.get("details") if isinstance(proof.get("details"), dict) and proof.get("method") == "network_policy_facts" and proof.get("source") == "network" else None
    return item, details


def _cell(snapshot, devices, zones, rule, port):
    source, target = rule["from"], rule["to"]
    members = [device for device in devices if _zone_of(zones, device["ip"]) == target]
    cell = {"from": source, "to": target, "port": port, "service": f"TCP/{port}", "serviceHint": PORT_HINTS.get(port), "sourceSegment": f"zone:{source}",
            "devices": [], "evidence": [], "observedAt": None}
    if not members:
        zone = next((item for item in zones if item["name"] == target), None)
        if zone is not None and not _overlaps_scope(snapshot.get("scope") or (snapshot.get("configuration") or {}).get("scope"), zone["cidrs"]):
            return {**cell, "state": "out_of_scope", "reason": "Maqsad zona manzillari bu auditning qamroviga kirmaydi; ular tekshirilmadi."}
        return {**cell, "state": "not_checked", "reason": "Maqsad zonada javob bergan qurilma yo‘q: javobsizlik portning yopiqligini isbotlamaydi."}
    measured, clean, silent, other_vantage, unknown_vantage, opened = [], [], [], [], [], []
    for device in members:
        item, facts = _facts(device)
        vantage, _problem = _vantage_zone(snapshot, zones, device["ip"])
        if vantage is None:
            unknown_vantage.append(device)
            continue
        if vantage != source:
            other_vantage.append(device)
            continue
        if item is None or facts is None:
            silent.append(device)
            continue
        measured.append(device)
        ports_open = {value for value in facts.get("openPorts", []) if isinstance(value, int)}
        answered = {value for value in facts.get("answeredPorts", []) if isinstance(value, int)}
        row = {"deviceId": device["id"], "ip": device["ip"]}
        cell["evidence"].append({"checkId": "NET-09", "deviceId": device["id"], "sha256": _proof(item).get("sha256"), "observedAt": _proof(item).get("observedAt"), "source": "network"})
        cell["observedAt"] = max(filter(None, [cell["observedAt"], _proof(item).get("observedAt")]), default=None)
        if port in ports_open:
            opened.append(device)
            cell["devices"].append({**row, "result": "open"})
        elif port in answered:
            clean.append(device)
            cell["devices"].append({**row, "result": "closed"})
        else:
            silent.append(device)
            cell["devices"].append({**row, "result": "no_answer"})
    if opened:
        return {**cell, "state": "violation", "reason": f"{len(opened)} ta qurilmada taqiqlangan TCP/{port} ochiq kuzatildi."}
    if clean and not silent:
        return {**cell, "state": "observed_clean",
                "reason": f"Javob bergan {len(clean)} ta qurilmada TCP/{port} ochiq kuzatilmadi. Bu faqat shu nuqtadan olingan kuzatuv; boshqa yo‘llar tekshirilmagan, shuning uchun muvofiq deb belgilanmaydi."}
    if other_vantage and not measured:
        return {**cell, "state": "not_checked", "reason": "Audit kompyuteri boshqa zonada turibdi: bu yo‘nalish shu nuqtadan o‘lchanmadi."}
    if unknown_vantage and not measured:
        return {**cell, "state": "not_checked", "reason": "Audit kompyuteri qaysi zonada turgani aniqlanmadi; yo‘nalish o‘lchanmadi."}
    return {**cell, "state": "not_checked", "reason": f"TCP/{port} bo‘yicha aniq javob olinmadi (javobsiz, xato yoki so‘rovda yo‘q); yopiq deb hisoblanmaydi."}


def _matrix(snapshot, devices):
    zones, rules = _zones(snapshot)
    cells, seen = [], set()
    for rule in rules:
        if rule.get("from") not in {zone["name"] for zone in zones} or rule.get("to") not in {zone["name"] for zone in zones}:
            continue
        for port in rule["ports"]:
            if not isinstance(port, int) or isinstance(port, bool) or (rule["from"], rule["to"], port) in seen:
                continue
            seen.add((rule["from"], rule["to"], port))
            cells.append(_cell(snapshot, devices, zones, rule, port))
    return {"zones": [zone["name"] for zone in zones], "cells": cells[:2000], "defined": bool(zones),
            "states": [{"state": key, "label": text} for key, text in STATE_TEXT.items()],
            "compliant": {"available": False, "reason": "«Mos» holati faqat tasdiqlangan ikki tomonlama yoki firewall/ACL dalili bilan beriladi; bitta audit nuqtasidan olingan javob buni isbotlamaydi."},
            "blocked": {"available": False, "reason": "«Bloklangan» holati faqat tasdiqlangan firewall/ACL dalili bilan belgilanadi; bu dalil hozir o‘qilmaydi."}}


# -- the view ---------------------------------------------------------------------------------------------------------------------------------

def endpoint_label(view, ident, tr=None):
    """A readable name of one end of a link: device name (address), the audit computer, or the untrusted neighbour text. ``tr`` translates the fixed words only."""
    say = tr or (lambda value: value)
    if ident == "observer":
        return say("Audit kompyuteri")
    for node in (view.get("nodes") or []) + (view.get("unresolved") or []):
        if node.get("id") == ident:
            if node.get("kind") == "unresolved":
                return f"{node.get('name')} ({say('auditda yo‘q')})"
            name, ip = node.get("name"), node.get("ip")
            return f"{name} ({ip})" if name and name != ip else str(ip or name or ident)
    return str(ident)


def _observer(snapshot, adapters):
    if snapshot.get("source") != "network":
        return None
    preflight = snapshot.get("preflight") if isinstance(snapshot.get("preflight"), dict) else {}
    local = snapshot.get("localHost") if isinstance(snapshot.get("localHost"), dict) else {}
    return {"id": "observer", "kind": "observer", "name": _text(local.get("hostname")) or "Audit kompyuteri",
            "adapters": [{"name": name, "address": address, "network": str(network)} for name, address, network in adapters][:16],
            "defaultRoute": preflight.get("defaultRoute") if preflight.get("defaultRoute") in {"present", "absent", "unknown"} else "unknown",
            "defaultGateway": preflight.get("defaultGateway") if isinstance(preflight.get("defaultGateway"), str) else None}


def build_topology(snapshot) -> dict:
    """The topology view of a stored snapshot: segments, nodes, evidenced links and the zone matrix. Pure; it never changes the snapshot."""
    snapshot = snapshot if isinstance(snapshot, dict) else {}
    devices = _usable_devices(snapshot)
    segments, member_of = _segments(snapshot, devices)
    nodes = [_node(device, member_of) for device in devices]
    adapters = _adapters(snapshot) if snapshot.get("source") == "network" else []
    neighbor, unresolved = _neighbor_links(snapshot, devices)
    ids = {device["id"] for device in devices}
    links = _gateway_link(snapshot, devices) + _recorder_links(devices) + neighbor + _imported_links(snapshot, ids)
    # One link per unordered pair, kind and basis; a repeated declaration adds evidence rather than another line.
    unique = {}
    for link in links:
        key = (link["kind"], link["basis"], tuple(sorted((link["a"], link["b"]))) if not link.get("directed") else (link["a"], link["b"]))
        if key in unique:
            unique[key]["evidence"] = (unique[key]["evidence"] + link["evidence"])[:8]
        else:
            unique[key] = link
    links = list(unique.values())[:MAX_LINKS]
    observer = _observer(snapshot, adapters)
    counts = {kind: sum(1 for link in links if link["kind"] == kind) for kind in KINDS}
    limits = ["Fizik ulanish faqat ikkala qurilma bir-birini LLDP yoki CDP orqali e’lon qilganda tasdiqlangan hisoblanadi.",
              "LLDP va CDP nomlari tekshirilmaydi: qurilma boshqa qurilma nomini yozishi mumkin. Shuning uchun «tasdiqlangan» faqat qurilmalar yozgan matnning bir-biriga mosligini bildiradi, kabelni ko‘rib tekshirish o‘rnini bosmaydi.",
              "Bog‘lanish topilmagan joyda «ulanmagan» deyilmaydi: u shunchaki ma’lum emas.",
              "VLAN nomlari switchdan o‘qiladi; qaysi qurilma qaysi VLANda ekani o‘qilmagan, shuning uchun hech bir qurilma VLANga joylanmaydi."]
    if snapshot.get("source") != "network":
        limits.append("Bu natija jonli audit emas: bog‘lanishlar import fayliga tayanadi va «taxminiy» deb belgilanadi.")
    return {"schema": SCHEMA, "auditId": snapshot.get("auditId"), "source": snapshot.get("source"), "snapshotSha256": snapshot.get("sha256"),
            "observer": observer, "segments": segments, "nodes": nodes, "unresolved": list(unresolved.values()), "links": links,
            "matrix": _matrix(snapshot, devices), "counts": {"nodes": len(nodes), "segments": len(segments), "links": counts, "unresolved": len(unresolved)},
            "kinds": [{"kind": kind, "label": KIND_LABELS[kind]} for kind in KINDS], "limits": limits}
