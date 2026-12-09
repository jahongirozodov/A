"""Organization network policy applied to measured network facts at each audit checkpoint and on import.

The audit stores, for every device that answered, one ``network_policy_facts`` evidence record (address,
neighbour-table MAC when the local table had it, the observed open TCP ports, which ports answered and
whether the port sweep was complete) and leaves NET-01, NET-07 and NET-09 ``not_checked``. The policy is
applied on the copy that ``analysis.enrich`` makes, so the live snapshot is never modified. The policy is the
one captured when the audit started and its version is written into the saved result; a stored result is not
re-judged later. Without a policy the controls stay ``not_checked``: no list means no verdict.

* ``approvedInventory`` (NET-01): the devices the organization approved, by IP and/or MAC. A device that is
  not on the list is *unknown*, not malicious: the finding asks the administrator to identify it.
* ``serviceAllowlist`` (NET-07): ``default`` and ``byCategory`` lists of TCP ports a device type may expose.
  Only ports that answered are judged; a port that timed out or failed is unknown, never closed or tested.
* ``segmentation`` (NET-09): zones (name and CIDRs) and forbidden zone-to-zone TCP ports. Only what this audit
  computer could reach is judged, from the zone it sits in. A path that was not observed is never claimed and
  a clean result is ``observed``, never ``pass``.
"""
from __future__ import annotations

import ipaddress

from .inventory_identity import normalize_mac
from .network import evidence, finding

FACTS_METHOD = "network_policy_facts"
CATEGORIES = ("server", "workstation", "network", "camera", "printer", "other")
MAX_APPROVED = 5000
MAX_ZONES, MAX_CIDRS, MAX_RULES = 100, 50, 500
_TEXT_LIMIT = 120


def _single_ip(value):
    if not isinstance(value, str) or len(value) > 64 or "%" in value or value != value.strip():
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.is_multicast or address.is_unspecified or str(address) == "255.255.255.255":
        return None
    return str(address)


def _label(value, field):
    if not isinstance(value, str) or not value.strip() or len(value) > _TEXT_LIMIT or not value.isprintable():
        raise ValueError(f"{field} 1–{_TEXT_LIMIT} belgilik oddiy matn bo‘lishi kerak.")
    return value.strip()


def _ports(value, field, limit=200):
    if (not isinstance(value, list) or not 1 <= len(value) <= limit
            or any(type(port) is not int or not 1 <= port <= 65535 for port in value) or len(set(value)) != len(value)):
        raise ValueError(f"{field} 1–65535 oralig‘idagi takrorlanmas portlar ro‘yxati bo‘lishi kerak (1–{limit} ta).")
    return list(value)


def validate_approved_inventory(value):
    """Return the normalized list. Every entry names an address, a MAC, or both."""
    if not isinstance(value, list) or len(value) > MAX_APPROVED:
        raise ValueError(f"Tasdiqlangan inventar ro‘yxat bo‘lishi kerak ({MAX_APPROVED} tagacha).")
    result, addresses, macs = [], set(), set()
    for entry in value:
        if not isinstance(entry, dict) or set(entry) - {"ip", "mac", "name", "owner"}:
            raise ValueError("Tasdiqlangan inventar yozuvida faqat ip, mac, name va owner maydonlari bo‘lishi mumkin.")
        item = {}
        if entry.get("ip") is not None:
            item["ip"] = _single_ip(entry["ip"])
            if item["ip"] is None:
                raise ValueError("Tasdiqlangan inventarda IP manzil yaroqsiz (bitta IPv4/IPv6 manzil kerak).")
        if entry.get("mac") is not None:
            item["mac"] = normalize_mac(entry["mac"])
            if item["mac"] is None:
                raise ValueError("Tasdiqlangan inventarda MAC manzil yaroqsiz.")
        if not item:
            raise ValueError("Tasdiqlangan inventar yozuvida IP yoki MAC bo‘lishi kerak.")
        for field in ("name", "owner"):
            if entry.get(field) not in (None, ""):
                item[field] = _label(entry[field], field)
        # An entry may carry only one of the two identifiers; a missing one is never compared or counted as a duplicate.
        ip, mac = item.get("ip"), item.get("mac")
        if (ip is not None and ip in addresses) or (mac is not None and mac in macs):
            raise ValueError("Tasdiqlangan inventarda IP yoki MAC takrorlangan.")
        if ip is not None:
            addresses.add(ip)
        if mac is not None:
            macs.add(mac)
        result.append(item)
    return result


def validate_service_allowlist(value):
    if not isinstance(value, dict) or set(value) - {"default", "byCategory"}:
        raise ValueError("Ruxsat etilgan xizmatlar siyosatida faqat default va byCategory maydonlari bo‘lishi mumkin.")
    result = {}
    if "default" in value:
        result["default"] = _ports(value["default"], "default")
    if "byCategory" in value:
        rows = value["byCategory"]
        if not isinstance(rows, dict) or set(rows) - set(CATEGORIES):
            raise ValueError("byCategory kalitlari: " + ", ".join(CATEGORIES) + ".")
        result["byCategory"] = {name: _ports(ports, name) for name, ports in rows.items()}
    return result


def _network(value):
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("Zona CIDR qiymati yaroqsiz.")
    try:
        return ipaddress.ip_network(value.strip(), strict=True)
    except ValueError:
        raise ValueError("Zona CIDR qiymati yaroqsiz (masalan 10.1.0.0/24).") from None


def validate_segmentation(value):
    if not isinstance(value, dict) or set(value) - {"zones", "forbidden"}:
        raise ValueError("Segmentatsiya siyosatida faqat zones va forbidden maydonlari bo‘lishi mumkin.")
    zones, forbidden = value.get("zones", []), value.get("forbidden", [])
    if not isinstance(zones, list) or len(zones) > MAX_ZONES or not isinstance(forbidden, list) or len(forbidden) > MAX_RULES:
        raise ValueError("zones va forbidden ro‘yxat bo‘lishi kerak.")
    result_zones, names, networks = [], set(), []
    for zone in zones:
        if not isinstance(zone, dict) or set(zone) != {"name", "cidrs"}:
            raise ValueError("Har bir zonada name va cidrs bo‘lishi kerak.")
        name = _label(zone["name"], "Zona nomi")
        cidrs = zone["cidrs"]
        if name in names or not isinstance(cidrs, list) or not 1 <= len(cidrs) <= MAX_CIDRS:
            raise ValueError("Zona nomi takrorlanmas bo‘lishi va 1–50 ta CIDR berilishi kerak.")
        names.add(name)
        parsed = [_network(item) for item in cidrs]
        for network in parsed:
            for other_name, other in networks:
                if network.version == other.version and network.overlaps(other):
                    raise ValueError(f"Zona CIDR qiymatlari bir-birini kesib o‘tmasligi kerak ({other_name}).")
            networks.append((name, network))
        result_zones.append({"name": name, "cidrs": [str(network) for network in parsed]})
    result_rules = []
    for rule in forbidden:
        if not isinstance(rule, dict) or set(rule) != {"from", "to", "ports"}:
            raise ValueError("Har bir taqiq qoidasida from, to va ports bo‘lishi kerak.")
        if rule["from"] not in names or rule["to"] not in names:
            raise ValueError("Taqiq qoidasidagi zona nomi zonalar ro‘yxatida bo‘lishi kerak.")
        result_rules.append({"from": rule["from"], "to": rule["to"], "ports": _ports(rule["ports"], "ports")})
    return {"zones": result_zones, "forbidden": result_rules}


def validate_network_policy(policy):
    """Validate the three optional network policy fields of a full policy document, normalizing them in place."""
    policy["approvedInventory"] = validate_approved_inventory(policy["approvedInventory"])
    policy["serviceAllowlist"] = validate_service_allowlist(policy["serviceAllowlist"])
    policy["segmentation"] = validate_segmentation(policy["segmentation"])


def _usable(validator, value):
    try:
        return validator(value)
    except (ValueError, TypeError):
        return None  # A stored policy of the wrong shape is skipped, never trusted.


def _int_ports(value):
    return sorted({port for port in value if type(port) is int}) if isinstance(value, list) else []


def add_policy_facts(device):
    """Engine side: record the facts the three controls need. Nothing here opens a connection."""
    if not device.get("responsive"):
        return
    reach = [item for item in device["checks"] if item.get("id") == "NET-REACHABILITY"]
    details = reach[0].get("evidence", {}).get("details") if len(reach) == 1 and isinstance(reach[0].get("evidence"), dict) else None
    if not isinstance(details, dict):
        return
    open_ports = _int_ports(details.get("openPorts"))
    requested = _int_ports(details.get("requestedPorts"))
    attempted = _int_ports(details.get("attemptedPorts"))
    refused = _int_ports(details.get("refusedPorts"))
    timed_out = _int_ports(details.get("timedOutPorts"))
    raw_errors = details.get("errors")
    errored = sorted({entry["port"] for entry in raw_errors if isinstance(entry, dict) and type(entry.get("port")) is int}) \
        if isinstance(raw_errors, list) else []
    # Only an open or refused port is a definite answer. A timeout (filtered port, lossy link, slow device) and a
    # connection error are unknown: such a port is never counted as tested, closed or absent.
    answered = sorted(set(open_ports) | set(refused))
    complete = (bool(requested) and attempted == requested and set(requested) <= set(answered) and not timed_out
                and not errored and not raw_errors and device.get("completedNetworkChecks") is True)
    facts = {"ip": device["ip"], "mac": device.get("mac"), "macSource": device.get("macSource"),
             "category": device.get("category") if device.get("category") in CATEGORIES else "other",
             "openPorts": open_ports, "attemptedPorts": attempted, "answeredPorts": answered,
             "timedOutPorts": timed_out, "errorPorts": errored, "complete": complete}
    proof = evidence(FACTS_METHOD, device["ip"], facts)
    for identifier, title in (("NET-01", "Tasdiqlangan inventar bilan solishtirish"),
                              ("NET-07", "Ortiqcha ochiq xizmatlar"),
                              ("NET-09", "Segmentatsiya siyosatiga mosligi")):
        reason = {"NET-01": "Tashkilotning tasdiqlangan inventar ro‘yxati (siyosatda approvedInventory) kiritilmaguncha bu nazorat baholanmaydi.",
                  "NET-07": "Tashkilot siyosatida ruxsat etilgan xizmatlar (serviceAllowlist) belgilanmaguncha bu nazorat baholanmaydi; ochiq portlar kuzatuv sifatida saqlandi.",
                  "NET-09": "Tashkilot siyosatida segmentatsiya zonalari va taqiqlar (segmentation) belgilanmaguncha bu nazorat baholanmaydi."}[identifier]
        device["checks"].append({"id": identifier, "title": title, "outcome": "not_checked", "status": "not_checked",
                                 "evidence": proof, "reason": reason, "confidence": "observed"})


def _facts(control, device):
    proof = control.get("evidence")
    if (not isinstance(proof, dict) or proof.get("method") != FACTS_METHOD or proof.get("source") != "network"
            or proof.get("target") != device.get("ip") or not isinstance(proof.get("details"), dict)
            or proof["details"].get("ip") != device.get("ip")):
        return None
    return proof["details"]


def _criterion(policy, field, rules):
    return {"field": field, "rules": rules, "policyVersion": policy.get("version", 1)}


def _record(snapshot, device, control, outcome, reason, criterion, findings=()):
    control.update(status=outcome, outcome=outcome, policyCriterion=criterion, reason=reason)
    for item in findings:
        item.update(deviceId=device["id"], outcome="finding", policyCriterion=criterion)
        device.setdefault("findings", []).append(item)
        snapshot.setdefault("findings", []).append(item)


def _approved(snapshot, device, control, facts, policy, entries):
    ip, mac = device["ip"], facts.get("mac")
    criterion = _criterion(policy, "approvedInventory", {"entries": len(entries)})
    by_ip = next((entry for entry in entries if entry.get("ip") == ip), None)
    by_mac = next((entry for entry in entries if mac and entry.get("mac") == mac), None)
    mac_only = any("ip" not in entry for entry in entries)
    if by_ip is not None:
        if "mac" not in by_ip:
            return _record(snapshot, device, control, "pass",
                           "Qurilma IP manzili tasdiqlangan inventarda bor. Ro‘yxatda MAC yo‘q, shuning uchun MAC mosligi tekshirilmadi (IP manzil yolg‘iz o‘zi qurilmani isbotlamaydi).",
                           criterion)
        if mac is None:
            return _record(snapshot, device, control, "not_checked",
                           "IP manzil tasdiqlangan inventarda bor, ammo MAC manzili kuzatilmadi (boshqa tarmoq segmenti yoki yozuv yo‘q); MAC mosligi tasdiqlanmadi.",
                           criterion)
        if mac == by_ip["mac"]:
            return _record(snapshot, device, control, "pass", "Qurilmaning IP va MAC manzili tasdiqlangan inventarga mos.", criterion)
        reason = "IP manzil tasdiqlangan inventarda bor, lekin MAC manzil ro‘yxatdagidan farq qiladi."
        item = finding(ip, 0, "NET-01", "Tasdiqlangan inventardagi IP boshqa MAC manzilda kuzatildi", "O‘rta", control["evidence"],
                       "Qurilma almashtirilgan yoki IP manzil boshqa qurilmaga berilgan bo‘lishi mumkin; egasini aniqlang va inventarni yangilang. "
                       "Bu hujum degani emas.")
        return _record(snapshot, device, control, "finding", reason, criterion, [item])
    if by_mac is not None:
        if "ip" not in by_mac:
            return _record(snapshot, device, control, "pass", "Qurilma MAC manzili tasdiqlangan inventarda bor.", criterion)
        return _record(snapshot, device, control, "observed",
                       f"Qurilma MAC manzili tasdiqlangan, lekin ro‘yxatdagi IP ({by_mac['ip']}) dan boshqa manzilda kuzatildi. Inventarni yangilashni ko‘rib chiqing.",
                       criterion)
    if mac is None and mac_only:
        return _record(snapshot, device, control, "not_checked",
                       "MAC manzili kuzatilmadi, ro‘yxatda esa faqat MAC bilan yozilgan qurilmalar bor; qurilma ro‘yxatda yoki yo‘qligi aniqlanmadi.",
                       criterion)
    reason = "Qurilma tasdiqlangan inventar ro‘yxatida yo‘q. Bu uning zararli ekanini bildirmaydi: qurilma noma’lum, egasini aniqlash kerak."
    item = finding(ip, 0, "NET-01", "Tasdiqlangan inventarda yo‘q qurilma aniqlandi", "O‘rta", control["evidence"],
                   "Qurilma egasini va vazifasini aniqlang. Qonuniy bo‘lsa inventarga kiriting; aks holda uni tarmoqdan ajratishni administrator bilan kelishing.")
    return _record(snapshot, device, control, "finding", reason, criterion, [item])


def _services(snapshot, device, control, facts, policy, allowlist):
    category = facts.get("category") if facts.get("category") in CATEGORIES else "other"
    by_category = allowlist.get("byCategory", {})
    allowed = by_category.get(category, allowlist.get("default"))
    rules = {"category": category, "allowedPorts": allowed}
    criterion = _criterion(policy, "serviceAllowlist", rules)
    if allowed is None:
        return _record(snapshot, device, control, "not_checked",
                       "Bu qurilma turi uchun ruxsat etilgan xizmatlar siyosatda belgilanmagan (default yoki turi bo‘yicha ro‘yxat kerak).", criterion)
    open_ports = [port for port in facts.get("openPorts", []) if type(port) is int]
    extra = [port for port in open_ports if port not in allowed]
    if extra:
        names = ", ".join(str(port) for port in extra)
        items = []
        for port in extra:
            service = next((entry for entry in device.get("services", []) if entry.get("port") == port), {})
            items.append(finding(device["ip"], port, "NET-07", f"TCP/{port} xizmati ruxsat etilgan ro‘yxatda yo‘q", "Past",
                                 service.get("evidence") or control["evidence"],
                                 "Xizmat kerak bo‘lmasa o‘chiring yoki portni yoping; kerak bo‘lsa tashkilot siyosatidagi ruxsat etilgan ro‘yxatga rasman kiriting."))
        return _record(snapshot, device, control, "finding",
                       f"Ruxsat etilgan ro‘yxatda yo‘q ochiq TCP portlar: {names}.", criterion, items)
    if facts.get("complete") is not True:
        unknown = _unanswered(facts)
        reason = ("Port tekshiruvi to‘liq yakunlanmadi (audit to‘xtatilgan yoki xato bo‘lgan)"
                  if not unknown else
                  f"Quyidagi portlar javob bermadi yoki xato berdi: {', '.join(map(str, unknown))}. Sababi filtrlangan port, tarmoq yo‘qotishi "
                  "yoki sekin qurilma bo‘lishi mumkin; ularning yopiq ekani tasdiqlanmadi")
        return _record(snapshot, device, control, "not_checked",
                       reason + "; ortiqcha xizmat yo‘qligi tasdiqlanmadi.", criterion)
    tested = ", ".join(str(port) for port in facts.get("answeredPorts", []))
    return _record(snapshot, device, control, "pass",
                   f"Javob bergan portlar ({tested}) ichida ruxsat etilgan ro‘yxatdan tashqari ochiq xizmat topilmadi. Boshqa portlar tekshirilmagan.", criterion)


def _unanswered(facts):
    """Ports that were tried but gave no definite answer (timeout or connection error)."""
    return sorted({port for key in ("timedOutPorts", "errorPorts") for port in facts.get(key, []) if type(port) is int})


def _zone_of(zones, address):
    try:
        value = ipaddress.ip_address(address)
    except ValueError:
        return None
    found = [zone["name"] for zone in zones for cidr in zone["cidrs"]
             if value.version == ipaddress.ip_network(cidr).version and value in ipaddress.ip_network(cidr)]
    return found[0] if len(found) == 1 else None


def _vantage_zone(snapshot, zones, target):
    """The zone the audit computer sits in; None when the local addresses leave it ambiguous."""
    interfaces = (snapshot.get("localHost") or {}).get("interfaces")
    if not isinstance(interfaces, list):
        return None, "Audit kompyuterining tarmoq manzillari natijada yo‘q."
    addresses = []
    for row in interfaces:
        for entry in row.get("addresses", []) if isinstance(row, dict) else []:
            try:
                value = ipaddress.ip_address(entry.get("address", "").split("%")[0])
            except (ValueError, AttributeError):
                continue
            if value.is_loopback or value.is_link_local or value.is_unspecified:
                continue
            addresses.append((value, entry.get("netmask")))
    if not addresses:
        return None, "Audit kompyuterining ishlatiladigan tarmoq manzili aniqlanmadi."
    if any(str(value) == target for value, _ in addresses):
        return None, "Bu audit kompyuterining o‘z manzili."
    zone_names = {_zone_of(zones, str(value)) for value, _ in addresses}
    if len(zone_names) == 1 and None not in zone_names:
        return zone_names.pop(), None
    # Several local zones: only an on-link target identifies the interface the probe left from.
    target_value = ipaddress.ip_address(target)
    onlink = set()
    for value, mask in addresses:
        try:
            network = ipaddress.ip_network(f"{value}/{mask}", strict=False)
        except ValueError:
            continue
        if target_value.version == network.version and target_value in network:
            onlink.add(_zone_of(zones, str(value)))
    if len(onlink) == 1 and None not in onlink:
        return onlink.pop(), None
    return None, "Audit kompyuteri qaysi zonada ekani aniq emas (bir nechta tarmoq yoki zonadan tashqari manzil)."


def _segmentation(snapshot, device, control, facts, policy, segmentation):
    criterion = _criterion(policy, "segmentation", {"zones": len(segmentation["zones"]), "forbidden": len(segmentation["forbidden"])})
    zones = segmentation["zones"]
    target_zone = _zone_of(zones, device["ip"])
    if target_zone is None:
        return _record(snapshot, device, control, "not_checked", "Qurilma manzili segmentatsiya zonalaridan hech biriga (yoki aniq bittasiga) kirmaydi.", criterion)
    source_zone, problem = _vantage_zone(snapshot, zones, device["ip"])
    if source_zone is None:
        return _record(snapshot, device, control, "not_checked", problem, criterion)
    rules = [rule for rule in segmentation["forbidden"] if rule["from"] == source_zone and rule["to"] == target_zone]
    if not rules:
        return _record(snapshot, device, control, "not_applicable",
                       f"Siyosatda «{source_zone}» zonasidan «{target_zone}» zonasiga taqiqlangan port belgilanmagan.", criterion)
    forbidden = sorted({port for rule in rules for port in rule["ports"]})
    open_ports = set(facts.get("openPorts", []))
    reached = [port for port in forbidden if port in open_ports]
    where = f"«{source_zone}» zonasidagi audit kompyuteridan «{target_zone}» zonasidagi qurilmaga"
    if reached:
        items = []
        for port in reached:
            service = next((entry for entry in device.get("services", []) if entry.get("port") == port), {})
            items.append(finding(device["ip"], port, "NET-09", f"Taqiqlangan zonalararo ulanish kuzatildi: TCP/{port}", "Yuqori",
                                 service.get("evidence") or control["evidence"],
                                 "Zonalar orasidagi firewall/ACL qoidasini tekshiring va ushbu portni siyosatga muvofiq yoping. "
                                 "Bu faqat audit kompyuteridan kuzatilgan yo‘l; boshqa yo‘llar tekshirilmagan."))
        return _record(snapshot, device, control, "finding",
                       f"{where} taqiqlangan TCP portlar ochiq kuzatildi: {', '.join(map(str, reached))}.", criterion, items)
    # Only a port that answered (open or refused) counts as probed; a timeout or error leaves it unknown.
    answered = {port for port in facts.get("answeredPorts", []) if type(port) is int}
    unprobed = [port for port in forbidden if port not in answered]
    if unprobed:
        silent = [port for port in unprobed if port in _unanswered(facts)]
        notes = []
        if silent:
            notes.append(f"javob bermadi yoki xato berdi: {', '.join(map(str, silent))}")
        missing = [port for port in unprobed if port not in silent]
        if missing:
            notes.append(f"tekshirilmadi (so‘rovda yo‘q yoki audit to‘xtatilgan): {', '.join(map(str, missing))}")
        return _record(snapshot, device, control, "not_checked",
                       "Taqiqlangan portlarning hammasi aniq tekshirilmadi (" + "; ".join(notes) + "); javobsiz port yopiq deb hisoblanmaydi. "
                       "Zarur portlarni audit so‘rovi portlar ro‘yxatiga qo‘shing.", criterion)
    return _record(snapshot, device, control, "observed",
                   f"{where} taqiqlangan portlar ({', '.join(map(str, forbidden))}) ochiq kuzatilmadi. Bu faqat shu nuqtadan olingan kuzatuv: "
                   "boshqa zonalardan yoki yo‘llardan ulanish mumkinligi tekshirilmagan, shuning uchun muvofiq deb belgilanmaydi.", criterion)


def apply_network_policy(snapshot, policy):
    if snapshot.get("source") != "network" or snapshot.get("demo"):
        return
    approved = _usable(validate_approved_inventory, policy.get("approvedInventory", []))
    allowlist = _usable(validate_service_allowlist, policy.get("serviceAllowlist", {}))
    segmentation = _usable(validate_segmentation, policy.get("segmentation", {}))
    if not approved and not allowlist and not (segmentation and segmentation["zones"]):
        return
    for device in snapshot.get("devices", []):
        for identifier, active, handler, rules in (("NET-01", bool(approved), _approved, approved),
                                                   ("NET-07", bool(allowlist), _services, allowlist),
                                                   ("NET-09", bool(segmentation and segmentation["zones"]), _segmentation, segmentation)):
            if not active:
                continue
            same = [control for control in device.get("checks", []) if control.get("id") == identifier]
            if len(same) != 1 or same[0].get("outcome") != "not_checked":
                continue
            facts = _facts(same[0], device)
            if facts is not None:
                handler(snapshot, device, same[0], facts, policy, rules)
