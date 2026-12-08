"""Bounded, offline evidence import. Parsing never resolves DNS or scans hosts."""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET
import zipfile
from uuid import uuid4

from .storage import utcnow, canonical

MAX_INPUT = 20 * 1024 * 1024
MAX_ROWS = 10000
MAX_CELLS = 128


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


def _row(row):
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
    except (zipfile.BadZipFile, KeyError, ET.ParseError) as exc:
        raise ValueError("XLSX fayli o‘qilmadi.") from exc


def parse_import(filename, blob, scope=None):
    if not isinstance(blob, bytes) or not 0 < len(blob) <= MAX_INPUT:
        raise ValueError("Import fayli 1 bayt–20 MiB oralig‘ida bo‘lishi kerak.")
    filename = Path(str(filename).replace("\\", "/")).name[:200]
    extension = Path(filename).suffix.casefold()
    findings = []
    if extension == ".xlsx":
        rows, findings = _spreadsheet(blob)
    elif extension == ".xml":
        rows, findings = _nmap(_text(blob))
    elif extension == ".json":
        try:
            parsed = json.loads(_text(blob))
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError("JSON o‘qilmadi.") from exc
        rows = parsed.get("devices", parsed.get("assets")) if isinstance(parsed, dict) else parsed
        findings = parsed.get("findings", []) if isinstance(parsed, dict) else []
        if not isinstance(rows, list) or not isinstance(findings, list):
            raise ValueError("JSON qurilmalar ro‘yxati yoki {devices:[...]} bo‘lishi kerak.")
    elif extension == ".csv":
        text = _text(blob)
        try:
            dialect = csv.Sniffer().sniff(text[:8192], delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(io.StringIO(text), dialect=dialect)
        if not reader.fieldnames or len(reader.fieldnames) > MAX_CELLS:
            raise ValueError("CSV sarlavhasi yo‘q yoki ustunlar juda ko‘p.")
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
    if scope:
        tokens = _tokens(scope)
        if not tokens or any(_interval(token, usable_hosts=False) is None for token in tokens):
            raise ValueError("Import filtri DNS so‘rovisiz IP/CIDR/oraliq bo‘lishi kerak.")
    accepted, invalid, duplicates, out_of_scope = {}, [], 0, 0
    source_hash = hashlib.sha256(blob).hexdigest()
    for position, original in enumerate(rows, 1):
        try:
            if not isinstance(original, dict) or len(canonical(original)) > 256 * 1024:
                raise ValueError("Qator obyekt emas yoki juda katta.")
            row = _row(original)
            address = ipaddress.ip_address(str(row.get("ip", "")).strip())
            if address.is_unspecified or address.is_multicast or str(address) == "255.255.255.255":
                raise ValueError("Yaroqsiz qurilma IP manzili.")
            address = str(address)
            if scope and not address_in_scope(address, scope):
                out_of_scope += 1
                continue
            services = _services(row)
            if address in accepted:
                duplicates += 1
                previous = accepted[address]
                merged = {(s["protocol"], s["port"]): s for s in previous["services"] + services}
                previous["services"] = list(merged.values())
                continue
            value = {"id": "asset-" + hashlib.sha256(address.encode()).hexdigest()[:20], "ip": address,
                     "name": str(row.get("name") or address)[:253], "mac": None, "vendor": None,
                     "type": str(row.get("type") or "Noma’lum")[:80], "category": str(row.get("category") or "other")[:40],
                     "status": "unreachable" if str(row.get("status", "")).lower() in {"down", "unreachable", "no_response"} else "limited",
                     "coverageReason": "Import dalili; ushbu ilova real vaqt tekshiruvini bajarmagan.",
                     "services": services, "findings": [], "checks": [], "source": "import", "demo": False,
                     "provenance": {"filename": filename, "sha256": source_hash, "row": position, "verifiedByScanner": False}}
            for field in ("mac", "vendor", "os", "version", "owner", "location", "criticality", "model", "serialNumber"):
                if row.get(field) is not None:
                    value[field] = str(row[field])[:512]
            if value.get("mac") and not re.fullmatch(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", value["mac"]):
                raise ValueError("MAC formati noto‘g‘ri.")
            for item in row.get("findings", []) if isinstance(row.get("findings"), list) else []:
                if isinstance(item, dict):
                    findings.append({**item, "ip": address})
            accepted[address] = value
        except (ValueError, TypeError, OverflowError, RecursionError) as exc:
            invalid.append({"row": position, "reason": str(exc)[:200]})
    if not accepted:
        raise ValueError(f"Yaroqli qurilma topilmadi: {len(invalid)} xato, {out_of_scope} scope tashqarisida.")
    if len(findings) > 50000:
        raise ValueError("Import topilmalari 50000 dan katta.")
    normalized_findings, finding_ids = [], set()
    for item in findings:
        if not isinstance(item, dict):
            continue
        address = str(item.get("ip") or item.get("deviceIp") or "")
        if address not in accepted:
            continue
        finding = {"id": "import-f-" + hashlib.sha256(canonical(item)).hexdigest()[:20], "deviceId": accepted[address]["id"],
                   "ip": address, "title": str(item.get("title") or item.get("name") or "Import topilmasi")[:512],
                   "severity": str(item.get("severity") or "unknown")[:40], "status": "suspected", "outcome": "suspected",
                   "source": "import", "verified": False, "description": str(item.get("description") or "")[:10000],
                   "evidence": item.get("evidence", "Import manbasi tomonidan taqdim etilgan; qayta tekshirish kerak."),
                   "recommendation": str(item.get("recommendation") or item.get("remediation") or "Dalilni qayta tekshiring.")[:10000],
                   "provenance": {"filename": filename, "sha256": source_hash, "verifiedByScanner": False}}
        if len(canonical(finding)) <= 65536 and finding["id"] not in finding_ids:
            normalized_findings.append(finding)
            finding_ids.add(finding["id"])
            accepted[address]["findings"].append(finding)
    now = utcnow()
    devices = list(accepted.values())
    unreachable = sum(item["status"] == "unreachable" for item in devices)
    return {"schemaVersion": "2.0", "auditId": "import-" + uuid4().hex, "scope": scope or ", ".join(accepted),
            "source": "import", "demo": False, "networkRequests": False, "startedAt": now, "finishedAt": now,
            "elapsedMs": 0, "progress": 100, "phase": {"key": "imported", "label": "Import yakunlandi", "index": 7},
            "devices": devices, "findings": normalized_findings, "events": [{"at": now, "level": "info", "message": f"{len(devices)} qurilma import qilindi; real vaqt auditi bajarilmadi."}],
            "coverage": {"planned": len(devices), "discovered": len(devices) - unreachable, "checked": 0,
                         "limited": len(devices) - unreachable, "unreachable": unreachable, "pending": 0},
            "modules": [], "partial": False, "complete": True, "coverageComplete": False, "resultStatus": "complete",
            "provenance": {"filename": filename, "sha256": source_hash, "importedAt": now, "verifiedByScanner": False},
            "importSummary": {"totalRows": len(rows), "imported": len(devices), "invalid": len(invalid), "duplicates": duplicates,
                              "outOfScope": out_of_scope, "errors": invalid[:200], "errorsTruncated": len(invalid) > 200},
            "limitations": ["Import skan yoki xavfsizlik muvofiqligi isboti emas.", "Qurilmalar va topilmalar tashqi manbadan olingan; import topilmalari tasdiqlanmagan."]}
