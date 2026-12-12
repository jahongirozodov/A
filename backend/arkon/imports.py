"""Bounded, offline evidence import. Parsing never resolves DNS or scans hosts."""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
from collections import defaultdict
from pathlib import Path
import re
import xml.etree.ElementTree as ET
import zipfile
from uuid import uuid4

from .configuration_evidence import (DEVICE_CONFIGURATION_FORMAT, MAX_CONFIGURATION_ROWS, PLATFORM_CONFIGURATION_FORMAT,
                                     configuration_checks, configuration_sections, decode_import_json)
from .inventory_identity import inventory_id, normalize_mac
from .storage import canonical, utcnow

MAX_INPUT = 20 * 1024 * 1024
MAX_ROWS = 10000
MAX_CELLS = 128
MAX_NEIGHBOR_OBSERVATIONS = 32
NEIGHBOR_CSV_FORMAT = "windows_neighbor_csv"
MAX_IMPORT_LINKS = 500
MAX_DECLARED_LINK_ROWS = 50000
# LAN-08: CSV exports recognised by their documented column names (never by file name). Each kind only adds the column aliases that mean the same
# thing in the generic row; what the file does not contain (an address for an AD computer, a MAC table without IPs) is refused, never guessed.
IMPORT_KINDS = {
    "ad_computers": "Active Directory kompyuter ro‘yxati (Get-ADComputer CSV)",
    "dhcp_leases": "DHCP ijaralari (Get-DhcpServerv4Lease CSV)",
}
KIND_LIMITATIONS = {
    "ad_computers": "AD kompyuter hisobi qurilma hozir tarmoqda ekanini yoki aynan shu IP manzilda turganini isbotlamaydi; IP manzil faylda berilgan bo‘lsa olinadi, DNS orqali aniqlanmaydi.",
    "dhcp_leases": "DHCP ijarasi qurilma hozir tarmoqda ekanini isbotlamaydi: u faqat server bu MAC ga manzil bergan deydi.",
}
_KIND_ALIASES = {
    "ad_computers": {"dnshostname": "name", "ipv4address": "ip", "operatingsystemversion": "version"},
    "dhcp_leases": {"clientid": "mac"},
}


def _csv_kind(fieldnames):
    """The recognised kind of a CSV header, or None. Documented column names only; a header that fits none stays a generic CSV."""
    keys = {_key(name) for name in fieldnames}
    if "dnshostname" in keys and keys & {"distinguishedname", "samaccountname", "objectclass", "operatingsystem"}:
        return "ad_computers"
    if {"ipaddress", "clientid"} <= keys and keys & {"leaseexpirytime", "addressstate", "scopeid"}:
        return "dhcp_leases"
    return None


def _mac_table_without_addresses(fieldnames):
    """A switch MAC-address table lists MAC, VLAN and port but no IP: it cannot name a device ARKON may check or show."""
    keys = {_key(name) for name in fieldnames}
    return bool({"macaddress", "mac"} & keys and "vlan" in keys and keys & {"port", "interface", "ifname", "switchport"} and not keys & {"ip", "ipaddress", "ipv4address", "address"})


def _text(blob):
    try:
        text = blob.decode("utf-8-sig")
    except UnicodeError as exc:
        raise ValueError("Matnli import UTF-8 formatida bo‘lishi kerak.") from exc
    if "\x00" in text:
        raise ValueError("Importda NUL yoki noto‘g‘ri kodlash bor.")
    return text


def _key(value):
    return re.sub(r"[^a-z0-9]", "", str(value).strip().casefold())


def _device_address(value):
    address = ipaddress.ip_address(str(value).strip())
    if address.is_unspecified or address.is_multicast or str(address) == "255.255.255.255":
        raise ValueError("Yaroqsiz qurilma IP manzili.")
    return address


def normalize_neighbor_row(original):
    fields = {_key(name): value for name, value in original.items()}
    address = _device_address(fields.get("ipaddress", ""))
    if address.version == 6 and (address.scope_id or address.is_link_local):
        raise ValueError("Qo‘shnilar keshidagi IPv6 manzil interfeysga bog‘langan.")
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        _device_address(mapped)
    if (mapped or address).is_loopback:
        raise ValueError("Qo‘shnilar keshida loopback manzil yaroqsiz.")

    state = (fields.get("state") or "").strip()
    mac = normalize_mac(fields.get("linklayeraddress"))
    if state.casefold() in {"incomplete", "1"} or mac is None:
        raise ValueError("Qo‘shnilar keshida yaroqli MAC kuzatuvi yo‘q.")
    evidence = {}
    if re.fullmatch(r"[A-Za-z0-9_-]{1,32}", state):
        evidence["neighborState"] = state
    interface_index = (fields.get("interfaceindex") or "").strip()
    if re.fullmatch(r"[0-9]{1,10}", interface_index):
        index = int(interface_index)
        if 1 <= index <= 0xFFFFFFFF:
            evidence["interfaceIndex"] = index
    return {"ip": str(address), "mac": mac}, evidence


def append_neighbor_observation(provenance, observation):
    observations = provenance.setdefault("observations", [])
    if len(observations) < MAX_NEIGHBOR_OBSERVATIONS:
        observations.append(observation)
    else:
        provenance["observationsTruncated"] = True


def _finding_claims(item):
    addresses, macs, source_ids = set(), set(), set()
    for name, value in item.items():
        if value in (None, ""):
            continue
        field = _key(name)
        if field in {"ip", "ipaddress", "deviceip", "deviceipaddress"}:
            addresses.add(str(_device_address(value)))
        elif field in {"mac", "macaddress", "devicemac", "devicemacaddress", "linklayeraddress"}:
            mac = normalize_mac(value)
            if mac is None:
                raise ValueError
            macs.add(mac)
        elif field in {"deviceid", "sourcedeviceid"}:
            if not isinstance(value, str) or not value.strip():
                raise ValueError
            source_ids.add(value)
    if len(addresses) > 1 or len(macs) > 1:
        raise ValueError
    return next(iter(addresses), None), next(iter(macs), None), source_ids


def _finding_device(item, parent_key, accepted, unique_by_address, keys_by_source_id):
    try:
        address, mac, source_ids = _finding_claims(item)
    except ValueError:
        return None

    if parent_key is not None:
        candidates = (parent_key,)
    elif address is not None and mac is not None:
        candidates = ((address, mac),)
    elif source_ids:
        candidates = min((keys_by_source_id.get(source_id, ()) for source_id in source_ids), key=len)
    else:
        key = unique_by_address.get(address)
        candidates = (key,) if key is not None else ()

    matches = (
        key for key in candidates
        if key in accepted
        and (address is None or key[0] == address)
        and (mac is None or key[1] == mac)
        and all(key in keys_by_source_id.get(source_id, ()) for source_id in source_ids)
    )
    key = next(matches, None)
    if key is None or next(matches, None) is not None:
        return None
    return accepted[key]


def _row(row, extra_aliases=None):
    aliases = {
        "ip": "ip", "ipaddress": "ip", "address": "ip", "ipmanzil": "ip",
        "hostname": "name", "host": "name", "name": "name", "computername": "name",
        "mac": "mac", "macaddress": "mac", "vendor": "vendor", "manufacturer": "vendor",
        "type": "type", "category": "category", "os": "os", "operatingsystem": "os",
        "version": "version", "owner": "owner", "location": "location", "criticality": "criticality",
        "port": "ports", "ports": "ports", "openports": "ports", "protocol": "protocol",
        "status": "status", "services": "services", "findings": "findings",
        "model": "model", "serialnumber": "serialNumber",
    }
    aliases.update(extra_aliases or {})
    result = {}
    for name, value in row.items():
        normalized = aliases.get(_key(name))
        if normalized:
            result[normalized] = value
    return result


def _services(row):
    items = row.get("services", [])
    if isinstance(items, str):
        items = json.loads(items) if items.lstrip().startswith("[") else []
    if not isinstance(items, list) or len(items) > 2048:
        raise ValueError("services ro‘yxati noto‘g‘ri.")
    if row.get("ports") is not None:
        ports = row["ports"] if isinstance(row["ports"], list) else re.split(r"[,;|\s]+", str(row["ports"]))
        items = items + [{"port": item, "protocol": row.get("protocol", "tcp")} for item in ports if str(item).strip()]
    result = {}
    for item in items:
        if isinstance(item, (int, str)):
            item = {"port": item}
        if not isinstance(item, dict):
            raise ValueError("Servis yozuvi noto‘g‘ri.")
        if isinstance(item.get("port"), bool) or (isinstance(item.get("port"), float) and not item["port"].is_integer()):
            raise ValueError("Port butun son bo‘lishi kerak.")
        port = int(item.get("port", 0))
        if not 1 <= port <= 65535:
            raise ValueError("Port 1–65535 oralig‘ida bo‘lishi kerak.")
        protocol = str(item.get("protocol", "tcp")).lower()
        if protocol not in {"tcp", "udp"}:
            raise ValueError("Servis protokoli tcp yoki udp bo‘lishi kerak.")
        value = {"port": port, "protocol": protocol, "name": str(item.get("name") or f"{protocol}/{port}")[:128],
                 "source": "import", "observed": True}
        for field in ("product", "version", "banner", "tunnel", "state"):
            if item.get(field) is not None:
                value[field] = str(item[field])[:2048]
        if item.get("evidence") is not None:
            value["evidence"] = str(item["evidence"])[:8192]
        result[(protocol, port)] = value
    return list(result.values())


def _nmap(text):
    # UTF-8 only, no DTD/entities, no XInclude/external resolution.
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise ValueError("XML DTD va ENTITY deklaratsiyalariga ruxsat yo‘q.")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError("Nmap XML o‘qilmadi.") from exc
    if root.tag != "nmaprun":
        raise ValueError("Faqat Nmap nmaprun XML qo‘llanadi.")
    if sum(1 for _ in root.iter()) > 200000:
        raise ValueError("XML elementlari juda ko‘p.")
    result = []
    for host in root.findall("host"):
        if len(result) >= MAX_ROWS:
            raise ValueError("Import maksimum 10000 qurilmani qo‘llaydi.")
        addresses = host.findall("address")
        ips = [a.get("addr") for a in addresses if a.get("addrtype") in {"ipv4", "ipv6"}]
        if not ips:
            result.append({"ip": ""})
            continue
        mac = next((a for a in addresses if a.get("addrtype") == "mac"), None)
        hostname = host.find("hostnames/hostname")
        status = host.find("status")
        services = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            record = {"port": port.get("portid"), "protocol": port.get("protocol", "tcp"), "state": "open"}
            if service is not None:
                record.update({key: service.get(key) for key in ("name", "product", "version", "tunnel") if service.get(key)})
            record["evidence"] = "Nmap import: XML ports/port/state=open; ushbu dastur tomonidan qayta tekshirilmagan."
            services.append(record)
        for address in ips:
            result.append({"ip": address, "name": hostname.get("name") if hostname is not None else address,
                           "mac": mac.get("addr") if mac is not None else None,
                           "vendor": mac.get("vendor") if mac is not None else None,
                           "status": "unreachable" if status is not None and status.get("state") == "down" else "limited",
                           "services": services})
    return result, []


def _spreadsheet(blob):
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            members = archive.infolist()
            if len(members) > 2048 or sum(item.file_size for item in members) > 64 * 1024 * 1024:
                raise ValueError("XLSX ochilgan hajmi/elementlari operatsion chegaradan oshdi.")
            for member in members:
                if ".." in Path(member.filename).parts or member.filename.startswith(("/", "\\")) or "externalLinks" in member.filename or member.filename.lower().endswith("vbaproject.bin"):
                    raise ValueError("XLSX tashqi havola, macro yoki noto‘g‘ri yo‘l saqlaydi.")
                if member.filename.endswith(".xml"):
                    raw = archive.read(member)
                    if re.search(br"<!\s*(?:DOCTYPE|ENTITY)", raw, re.IGNORECASE) or b"\x00" in raw:
                        raise ValueError("XLSX XML deklaratsiyalari xavfsiz emas.")
        from openpyxl import load_workbook
        workbook = load_workbook(io.BytesIO(blob), read_only=True, data_only=True, keep_links=False)
        try:
            sheet = workbook.active
            if sheet is None:
                raise ValueError("XLSX jadvali bo‘sh.")
            if (sheet.max_row or 0) > MAX_ROWS + 1 or (sheet.max_column or 0) > MAX_CELLS:
                raise ValueError("XLSX 10000 qator/128 ustun chegarasidan oshdi.")
            rows = sheet.iter_rows(values_only=True)
            headers = next(rows, None)
            if not headers:
                raise ValueError("XLSX sarlavhasi yo‘q.")
            result = []
            for values in rows:
                if not any(value is not None for value in values):
                    continue
                result.append(dict(zip(headers, values)))
                if len(result) > MAX_ROWS:
                    raise ValueError("XLSX qatorlari juda ko‘p.")
            return result, []
        finally:
            workbook.close()
    except ValueError:
        raise
    except Exception as exc:  # openpyxl reports a damaged workbook with many kinds of exceptions (OSError, InvalidFileException, zip and XML errors)
        raise ValueError("XLSX fayli o‘qilmadi.") from exc


def _link_endpoint(value, accepted, unique_by_address, keys_by_source_id):
    """The imported device a link end names: a unique address, or a unique declared id. Anything else is unresolved; nothing is guessed or looked up."""
    if not isinstance(value, str) or not value.strip() or len(value) > 253:
        return None
    text = value.strip()
    try:
        key = unique_by_address.get(str(ipaddress.ip_address(text)))
    except ValueError:
        candidates = [key for key in keys_by_source_id.get(text, ()) if key in accepted]
        key = candidates[0] if len(candidates) == 1 else None
    return accepted[key]["id"] if key is not None and key in accepted else None


def _declared_links(declared, accepted, unique_by_address, keys_by_source_id, source_hash, now):
    """JSON ``links`` as snapshot links. Every one stays an operator statement: the topology shows it as an estimate that ARKON did not check."""
    links, seen, unresolved, duplicates, capped = [], set(), 0, 0, False
    if not isinstance(declared, list):
        return links, {"declared": 0, "imported": 0, "unresolved": 0, "duplicates": 0, "truncated": False}
    for position, row in enumerate(declared[:MAX_DECLARED_LINK_ROWS], 1):
        if not isinstance(row, dict):
            unresolved += 1
            continue
        a = _link_endpoint(row.get("from"), accepted, unique_by_address, keys_by_source_id)
        b = _link_endpoint(row.get("to"), accepted, unique_by_address, keys_by_source_id)
        if a is None or b is None or a == b:
            unresolved += 1
            continue
        pair = tuple(sorted((a, b)))
        if pair in seen:
            duplicates += 1
            continue
        if len(links) >= MAX_IMPORT_LINKS:
            capped = True
            break
        seen.add(pair)
        ports = {name: str(row[name])[:64] for name in ("portA", "portB") if isinstance(row.get(name), (str, int)) and not isinstance(row.get(name), bool) and str(row[name]).strip()}
        links.append({"a": a, "b": b, **ports, "sha256": source_hash, "observedAt": now, "source": "import", "row": position})
    return links, {"declared": len(declared), "imported": len(links), "unresolved": unresolved, "duplicates": duplicates, "truncated": capped or len(declared) > MAX_DECLARED_LINK_ROWS}


def parse_import(filename, blob, scope=None):
    if not isinstance(blob, bytes) or not 0 < len(blob) <= MAX_INPUT:
        raise ValueError("Import fayli 1 bayt–20 MiB oralig‘ida bo‘lishi kerak.")
    filename = Path(str(filename).replace("\\", "/")).name[:200]
    extension = Path(filename).suffix.casefold()
    findings = []
    windows_neighbor = False
    configuration_format = None
    csv_kind = None
    declared_links = None
    if extension == ".xlsx":
        rows, findings = _spreadsheet(blob)
    elif extension == ".xml":
        rows, findings = _nmap(_text(blob))
    elif extension == ".json":
        try:
            parsed, configuration_format = decode_import_json(_text(blob))
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError("JSON o‘qilmadi.") from exc
        if configuration_format:
            rows = parsed.get("devices")
            if not isinstance(rows, list) or len(rows) > MAX_CONFIGURATION_ROWS:
                raise ValueError(f"Konfiguratsiya dalili {MAX_CONFIGURATION_ROWS} tagacha qurilma yozuvi ro‘yxati bo‘lishi kerak.")
        else:
            rows = parsed.get("devices", parsed.get("assets")) if isinstance(parsed, dict) else parsed
            findings = parsed.get("findings", []) if isinstance(parsed, dict) else []
            declared_links = parsed.get("links") if isinstance(parsed, dict) else None
            if declared_links is not None and not isinstance(declared_links, list):
                raise ValueError("JSON links maydoni {from, to} yozuvlari ro‘yxati bo‘lishi kerak.")
        if not isinstance(rows, list) or not isinstance(findings, list):
            raise ValueError("JSON qurilmalar ro‘yxati yoki {devices:[...]} bo‘lishi kerak.")
    elif extension == ".csv":
        text = _text(blob)
        preamble, separator, content = text.partition("\n")
        if separator and preamble.casefold().startswith("#type "):
            text = content
        try:
            dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(io.StringIO(text), dialect=dialect)
        try:
            header = reader.fieldnames  # the first row is read here, and a damaged one raises csv.Error
        except csv.Error as exc:
            raise ValueError("CSV formati noto‘g‘ri.") from exc
        if not header or len(header) > MAX_CELLS:
            raise ValueError("CSV sarlavhasi yo‘q yoki ustunlar juda ko‘p.")
        windows_neighbor = {"ipaddress", "linklayeraddress"} <= {_key(name) for name in reader.fieldnames}
        if _mac_table_without_addresses(reader.fieldnames):
            raise ValueError("Bu kommutator MAC-jadvaliga o‘xshaydi: unda IP manzil yo‘q, shuning uchun qurilma yozuvi yaratilmaydi (DNS yoki ARP so‘rovi yuborilmaydi). IP va MAC ustunli ARP jadvalini yoki JSON ro‘yxatni yuklang.")
        csv_kind = None if windows_neighbor else _csv_kind(reader.fieldnames)
        rows = []
        try:
            for row in reader:
                rows.append(row)
                if len(rows) > MAX_ROWS:
                    raise ValueError("CSV qatorlari 10000 dan katta.")
        except csv.Error as exc:
            raise ValueError("CSV formati noto‘g‘ri.") from exc
    elif extension == ".txt":
        rows = [{"ip": line.strip()} for line in _text(blob).splitlines() if line.strip() and not line.lstrip().startswith("#")]
    else:
        raise ValueError("Qo‘llanadigan importlar: Nmap XML, CSV, JSON, XLSX va IP TXT.")
    if len(rows) > MAX_ROWS or len(findings) > 50000:
        raise ValueError("Import qatorlari operatsion chegaradan oshdi.")
    if not rows:
        raise ValueError("Importda qurilma yozuvlari yo‘q.")
    from .scope import address_in_scope, _tokens, _interval
    if configuration_format and scope is not None and not isinstance(scope, str):
        raise ValueError("Konfiguratsiya dalili doirasi IP, CIDR yoki IP oralig‘i ko‘rinishida bo‘lishi kerak.")
    if scope:
        tokens = _tokens(scope)
        if not tokens or any(_interval(token, usable_hosts=False) is None for token in tokens):
            raise ValueError("Import filtri DNS so‘rovisiz IP/CIDR/oraliq bo‘lishi kerak.")
    accepted, invalid, duplicates, out_of_scope = {}, [], 0, 0
    source_hash = hashlib.sha256(blob).hexdigest()
    format_provenance = {"format": NEIGHBOR_CSV_FORMAT} if windows_neighbor else ({"importKind": csv_kind} if csv_kind else {})
    if configuration_format:
        format_provenance = {"format": configuration_format}
    keys_by_source_id = defaultdict(set)
    declared_keys_by_id = defaultdict(set)
    row_findings = []
    configurations = defaultdict(dict)
    ambiguous_configurations = set()
    for position, original in enumerate(rows, 1):
        source_id, source_key = None, None
        try:
            if not isinstance(original, dict) or len(canonical(original)) > 256 * 1024:
                raise ValueError("Qator obyekt emas yoki juda katta.")
            raw_id = original.get("id")
            if not configuration_format and isinstance(raw_id, str) and raw_id.strip():
                source_id = raw_id
            if configuration_format:
                raw_address = original.get("ip")
                if not isinstance(raw_address, str) or "%" in raw_address:
                    raise ValueError("Konfiguratsiya dalilida raqamli IP manzil kerak.")
                try:
                    address = str(_device_address(raw_address))
                except ValueError:
                    raise ValueError("Konfiguratsiya dalilidagi IP manzil yaroqsiz.") from None
                row, evidence = {"mac": original.get("mac")}, {}
                sections = configuration_sections(original, configuration_format)
            else:
                row, evidence = normalize_neighbor_row(original) if windows_neighbor else (_row(original, _KIND_ALIASES.get(csv_kind)), {})
                address = str(_device_address(row.get("ip", "")))
            if scope and not address_in_scope(address, scope):
                out_of_scope += 1
                continue
            mac = normalize_mac(row.get("mac"))
            if row.get("mac") not in (None, "") and mac is None:
                raise ValueError("MAC formati noto‘g‘ri.")
            key = (address, mac)
            services = _services(row)
            if key in accepted:
                duplicates += 1
                value = accepted[key]
                merged = {(s["protocol"], s["port"]): s for s in value["services"] + services}
                value["services"] = list(merged.values())
                if configuration_format:
                    ambiguous_configurations.add(key)
            else:
                value = {"id": inventory_id(address, mac), "ip": address,
                         "name": str(row.get("name") or address)[:253], "mac": mac, "vendor": None,
                         "type": str(row.get("type") or "Noma’lum")[:80], "category": str(row.get("category") or "other")[:40],
                         "status": "unreachable" if str(row.get("status", "")).lower() in {"down", "unreachable", "no_response"} else "limited",
                         "coverageReason": "Import dalili; ushbu ilova real vaqt tekshiruvini bajarmagan.",
                         "services": services, "findings": [], "checks": [], "source": "import", "demo": False,
                         "provenance": {"filename": filename, "sha256": source_hash, "row": position,
                                        "verifiedByScanner": False, **format_provenance, **evidence}}
                for field in ("vendor", "os", "version", "owner", "location", "criticality", "model", "serialNumber"):
                    if row.get(field) is not None:
                        value[field] = str(row[field])[:512]
                accepted[key] = value
                keys_by_source_id[value["id"]].add(key)
            if windows_neighbor:
                append_neighbor_observation(value["provenance"], {"row": position, **evidence})
            if configuration_format:
                configurations[key].update(sections)
            for item in row.get("findings", []) if isinstance(row.get("findings"), list) else []:
                if isinstance(item, dict):
                    row_findings.append((item, key, position))
            source_key = key
        except (ValueError, TypeError, OverflowError, RecursionError) as exc:
            invalid.append({"row": position, "reason": str(exc)[:200]})
        finally:
            if source_id is not None:
                declared_keys_by_id[source_id].add(source_key)
    if not accepted:
        raise ValueError(f"Yaroqli qurilma topilmadi: {len(invalid)} xato, {out_of_scope} scope tashqarisida.")
    for key, sections in configurations.items():
        device = accepted[key]
        device["checks"] = configuration_checks(device["ip"], sections, device["provenance"], key in ambiguous_configurations)
        device["coverageReason"] = "Operator taqdim etgan konfiguratsiya dalili. Jonli tekshiruv bajarilmagan."
    if len(findings) + len(row_findings) > 50000:
        raise ValueError("Import topilmalari 50000 dan katta.")
    # Even a rejected row's declared ID shadows a generated ID for another device.
    for source_id, candidates in declared_keys_by_id.items():
        keys_by_source_id[source_id] = candidates if None not in candidates else set()
    unique_by_address = {}
    for key in accepted:
        address = key[0]
        unique_by_address[address] = None if address in unique_by_address else key
    imported_findings = [(item, None, None) for item in findings if isinstance(item, dict)]
    imported_findings.extend(row_findings)

    normalized_findings, finding_ids, unassigned_findings = [], set(), 0
    for item, parent_key, position in imported_findings:
        device = _finding_device(item, parent_key, accepted, unique_by_address, keys_by_source_id)
        if device is None:
            unassigned_findings += 1  # QA-14: never guessed onto one of several devices that share an address, but counted and said so
            continue
        provenance = {"filename": filename, "sha256": source_hash, "verifiedByScanner": False}
        if position is not None:
            provenance["row"] = position
            item = {**item, "ip": device["ip"]}
        identity = canonical((device["id"], item)) if device["mac"] else canonical(item)
        finding = {"id": "import-f-" + hashlib.sha256(identity).hexdigest()[:20], "deviceId": device["id"],
                   "ip": device["ip"], "title": str(item.get("title") or item.get("name") or "Import topilmasi")[:512],
                   "severity": str(item.get("severity") or "unknown")[:40], "status": "suspected", "outcome": "suspected",
                   "source": "import", "verified": False, "description": str(item.get("description") or "")[:10000],
                   "evidence": item.get("evidence", "Import manbasi tomonidan taqdim etilgan; qayta tekshirish kerak."),
                   "recommendation": str(item.get("recommendation") or item.get("remediation") or "Dalilni qayta tekshiring.")[:10000],
                   "provenance": provenance}
        if len(canonical(finding)) <= 65536 and finding["id"] not in finding_ids:
            normalized_findings.append(finding)
            finding_ids.add(finding["id"])
            device["findings"].append(finding)
    now = utcnow()
    links, link_summary = _declared_links(declared_links, accepted, unique_by_address, keys_by_source_id, source_hash, now) if declared_links is not None else ([], None)
    devices = list(accepted.values())
    unreachable = sum(item["status"] == "unreachable" for item in devices)
    coverage = {"planned": len(unique_by_address), "discovered": len(devices) - unreachable, "checked": 0,
                "limited": len(devices) - unreachable, "unreachable": unreachable, "pending": 0}
    limitations = ["Import skan yoki xavfsizlik muvofiqligi isboti emas.", "Qurilmalar va topilmalar tashqi manbadan olingan; import topilmalari tasdiqlanmagan."]
    if configuration_format == PLATFORM_CONFIGURATION_FORMAT:
        limitations = ["Nazorat bahosi faqat operator taqdim etgan platforma konfiguratsiyasi daliliga taalluqli.",
                       "Import jonli qamrov va muvofiqlik natijalariga qo‘shilmaydi."]
        if any("activeDirectory" in sections for sections in configurations.values()):
            limitations.append("AD maxsus parol siyosatlari uchun hisobga tatbiq etilgan siyosat baholanmagan.")
            limitations.append("GPO e’lonlari faqat taqdim etilgan GptTmpl.inf va Registry.pol matnidan o‘qiladi (SYSVOL o‘qilmaydi); u kimga tatbiq etilishi va mashinaning amaldagi sozlamasi baholanmagan.")
    elif configuration_format == DEVICE_CONFIGURATION_FORMAT:
        coverage = dict.fromkeys(coverage, 0)
        limitations = ["Sozlamalar operator taqdim etgan qurilma konfiguratsiyasi faylidan olingan.",
                       "Fayl dalili jonli qamrov, muvofiqlik, topologiya yoki yozuvlarning amaldagi saqlash muddatini tasdiqlamaydi."]
    if csv_kind:
        limitations.append(KIND_LIMITATIONS[csv_kind])
    if unassigned_findings:
        limitations.append(f"{unassigned_findings} ta topilma bitta qurilmaga aniq bog‘lanmagani uchun import qilinmadi (qurilma topilmadi yoki bir IP manzilda bir nechta qurilma bor).")
    if link_summary is not None:
        limitations.append("Importdagi bog‘lanishlar operator bayonoti: ARKON ularni jonli tekshirmagan, xaritada ular «taxminiy» sifatida ko‘rsatiladi.")
    return {"schemaVersion": "2.0", "auditId": "import-" + uuid4().hex, "scope": scope or ", ".join(unique_by_address),
            "source": "import", "demo": False, "networkRequests": False, "startedAt": now, "finishedAt": now,
            "elapsedMs": 0, "progress": 100, "phase": {"key": "imported", "label": "Import yakunlandi", "index": 7},
            "devices": devices, "findings": normalized_findings, "events": [{"at": now, "level": "info", "message": f"{len(devices)} qurilma import qilindi; real vaqt auditi bajarilmadi."}],
            "coverage": coverage,
            "modules": [], "partial": False, "complete": True, "coverageComplete": False, "resultStatus": "complete",
            "provenance": {"filename": filename, "sha256": source_hash, "importedAt": now,
                           "verifiedByScanner": False, **format_provenance},
            **({"links": links} if link_summary is not None else {}),
            "importSummary": {"totalRows": len(rows), "imported": len(devices), "invalid": len(invalid), "duplicates": duplicates,
                              "outOfScope": out_of_scope, "unassignedFindings": unassigned_findings, "errors": invalid[:200], "errorsTruncated": len(invalid) > 200,
                              **({"kind": csv_kind, "kindLabel": IMPORT_KINDS[csv_kind]} if csv_kind else {}), **({"links": link_summary} if link_summary is not None else {})},
            "limitations": limitations}
