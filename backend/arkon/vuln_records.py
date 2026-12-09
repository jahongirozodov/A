"""VUL-11, VUL-12, VUL-13, VUL-20: one vulnerability record per device and issue, merged from every evidence source of an audit.

A *record* is a derived view of one audit snapshot: findings (checks that found a deviation) and CVE candidates
(inventory, banner, firmware and Nuclei matches) that describe the same issue on the same device are merged into
one record. The issue key is the CVE id when there is one (so the same CVE seen by the package inventory, a banner
and a reviewed template is one record), otherwise the semantic check id plus the service port, otherwise the
normalised title of an imported claim. The device identity is the inventory asset identity (address plus observed
MAC), never the address alone and never a fuzzy name match: an unclear identity is not merged.

Merging never hides anything: the record's severity is the highest of its sources (each source keeps its own), the
evidence of every source is listed, exact duplicates are counted but not counted twice, and the confidence is
derived from the strongest source by ``vuln_confidence``. Records are not findings: they add no entry to the finding
list and do not change the risk counts; they exist so one issue is read, reviewed and retested once.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re

from .candidate_risk import technical_severity
from .configuration_evidence import is_configuration_snapshot
from .inventory_identity import inventory_id
from .vuln_confidence import LABELS, assess, source_level, valid_hash

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}", re.IGNORECASE)
SEVERITIES = ("Kritik", "Yuqori", "O‘rta", "Past", "Ma’lumot")
_SEVERITY_NAMES = {"critical": "Kritik", "kritik": "Kritik", "high": "Yuqori", "yuqori": "Yuqori", "medium": "O‘rta", "o‘rta": "O‘rta", "o'rta": "O‘rta",
                   "orta": "O‘rta", "low": "Past", "past": "Past", "info": "Ma’lumot", "informational": "Ma’lumot", "ma’lumot": "Ma’lumot", "none": "Ma’lumot"}
MAX_RECORDS = 5000
MAX_SOURCES = 50
SELF_REPORTED = frozenset({"web-banner", "camera-firmware", "printer-firmware", "iot-firmware", "windows-software"})
# Findings built from a firmware, model or support date the device announced about itself (compared with the signed base): never above "likely".
SELF_REPORTED_CHECKS = frozenset({"NET-02", "NET-14", "CAM-04", "CAM-21"})
SOURCE_LABELS = {
    "config_read": "Sozlama to‘g‘ridan-to‘g‘ri o‘qildi", "offline_config": "Oflayn konfiguratsiya dalili (operator fayli)",
    "check": "Audit tekshiruvi natijasi", "import_claim": "Tashqi import (tasdiqlanmagan da’vo)", "vendor_fix": "Ishlab chiqaruvchi tuzatma chegarasi (aniq build)",
    "version": "Versiya mosligi (imzolangan baza)", "self_reported": "Qurilmaning o‘zi e’lon qilgan versiya", "v2_check": "Xavfsiz tasdiqlash (V2) shabloni",
    "template": "Nuclei shabloni (V2 ruxsatsiz)", "undecided": "Aniq solishtirilmagan moslik",
}


def normalise_severity(value) -> str | None:
    return _SEVERITY_NAMES.get(" ".join(str(value or "").casefold().split()))


def severity_rank(value) -> int:
    return SEVERITIES.index(value) if value in SEVERITIES else len(SEVERITIES)


def cve_ids(*values) -> list[str]:
    found = set()
    for value in values:
        if isinstance(value, str):
            found.update(match.upper() for match in _CVE.findall(value))
        elif isinstance(value, (list, tuple)):
            found.update(item for entry in value for item in cve_ids(entry))
    return sorted(found)


def _details(item) -> dict:
    proof = item.get("evidence")
    details = proof.get("details") if isinstance(proof, dict) else None
    return details if isinstance(details, dict) else {}


def _proof(item) -> dict:
    return item["evidence"] if isinstance(item.get("evidence"), dict) else {}


def _candidate_severity(item) -> str | None:
    """CVSS-derived severity first (as the candidate priority does), then the severity the source itself named; never invented."""
    return technical_severity(item) or normalise_severity(item.get("severity"))


def _normal_title(value) -> str:
    return " ".join(str(value or "").casefold().split())[:200]


def device_asset(device: dict) -> str:
    """The inventory identity of a device: the same ``asset-…`` identity the device inventory uses (address plus observed MAC)."""
    try:
        address = str(ipaddress.ip_address(device.get("ip")))
    except ValueError:
        return "device-" + hashlib.sha256(str(device.get("id") or device.get("ip") or "?").encode()).hexdigest()[:20]
    return inventory_id(address, device.get("mac"))


def device_context(device: dict) -> dict:
    """Vendor, model, OS and build facts of a device, as the audit observed them (they help a reviewer judge a version match)."""
    inventory = device.get("inventory") if isinstance(device.get("inventory"), dict) else {}
    facts = {"vendor": device.get("vendor") or inventory.get("vendor"), "model": device.get("model") or inventory.get("model"),
             "os": device.get("os") or inventory.get("osName"), "build": inventory.get("osBuild") or inventory.get("windowsBuild") or inventory.get("build"),
             "type": device.get("type")}
    return {key: " ".join(value.split())[:120] for key, value in facts.items() if isinstance(value, str) and value.strip()}


def _origin(snapshot: dict) -> str:
    if snapshot.get("demo") or snapshot.get("source") == "demo":
        return "demo"
    if is_configuration_snapshot(snapshot):
        return "offline_config"
    return "import" if snapshot.get("source") == "import" else "live"


def _truncated(details) -> bool:
    return any(details.get(key) is True for key in ("truncated", "evidenceTruncated", "outputTruncated"))


def _finding_source(item, origin):
    proof, details = _proof(item), _details(item)
    claim = item.get("source") == "import" and item.get("verified") is not True and origin == "import" and not item.get("confidence")
    facts = {"type": "finding", "origin": origin, "demo": origin == "demo" or item.get("demo") is True, "importClaim": claim,
             "selfReported": str(item.get("checkId") or "").upper() in SELF_REPORTED_CHECKS,
             "findingConfidence": item.get("confidence"), "evidenceSha256": proof.get("sha256"), "truncated": _truncated(details)}
    judged = source_level(facts)
    if claim:
        kind = "import_claim"
    elif origin == "offline_config":
        kind = "offline_config"
    elif judged["rule"] == "R-CONFIG-READ":
        kind = "config_read"
    elif judged["rule"] == "R-SELF-REPORTED":
        kind = "self_reported"
    else:
        kind = "check"
    return facts, judged, kind


def _candidate_source(item, origin):
    proof, details = _proof(item), _details(item)
    kind_name = item.get("evidenceKind")
    ambiguity = item.get("ambiguity")
    facts = {"type": "candidate", "origin": origin, "demo": origin == "demo" or item.get("demo") is True, "source": item.get("source"),
             "matchBasis": item.get("matchBasis"), "evidenceKind": kind_name, "evidenceSha256": proof.get("sha256"), "truncated": _truncated(details),
             "ambiguous": isinstance(ambiguity, dict) and bool(ambiguity), "fixed": bool(item.get("fixedVersion") or item.get("fixedBuild")),
             "exactInstalled": bool(item.get("installedSourceVersion") or item.get("installedBuild")), "vendorAdvisory": item.get("vendorAdvisory"),
             "inventoryEvidenceSha256": details.get("inventoryEvidenceSha256"),
             "contextEvidenceSha256": item.get("contextEvidenceSha256") or details.get("contextEvidenceSha256"),
             "selfReported": kind_name in SELF_REPORTED, "templateSha256": details.get("templateSha256"), "reviewer": details.get("reviewer"),
             "templateId": details.get("templateId") or item.get("templateId"), "exploited": details.get("exploited"),
             "v2": details.get("safeConfirmation") if details.get("verificationLevel") == "V2" and isinstance(details.get("safeConfirmation"), dict) else None}
    judged = source_level(facts)
    rule = judged["rule"]
    kind = {"R-V2-SAFE-CHECK": "v2_check", "R-TEMPLATE": "template", "R-VENDOR-FIX": "vendor_fix", "R-UNDECIDED": "undecided"}.get(rule)
    if kind is None:
        kind = "self_reported" if facts["selfReported"] else "version"
    return facts, judged, kind


def _fact_key(item, type_):
    if type_ == "finding":
        return f"finding|{str(item.get('checkId') or '').upper()}|{item.get('port') or 0}|{_normal_title(item.get('title'))}"
    return "|".join(["candidate", str(item.get("advisoryId") or "").upper(), _normal_title(item.get("observedProduct")), str(item.get("observedVersion") or ""),
                     str(item.get("matchBasis") or ""), str(item.get("fixedVersion") or item.get("fixedBuild") or ""),
                     str(item.get("installedBuild") or item.get("installedSourceVersion") or ""), str(_details(item).get("templateId") or "")])


def _issue_keys(item, type_, origin):
    """(issue key, instance) pairs of one item: one per CVE it names, otherwise one semantic key."""
    details = _details(item)
    if type_ == "candidate":
        ids = cve_ids(item.get("cve"), item.get("advisoryId"), details.get("cve"))
        if ids:
            return [("cve:" + value, "") for value in ids]
        return [("advisory:" + str(item.get("advisoryId") or item.get("templateId") or item.get("id")).casefold(), "")]
    ids = cve_ids(item.get("cve"), item.get("cves"), details.get("cve"), details.get("cves"),
                  item.get("title") if origin == "import" else None)
    if ids:
        return [("cve:" + value, "") for value in ids]
    code = str(item.get("checkId") or item.get("ruleId") or "").strip().upper()
    if code:
        port = item.get("port")
        return [("check:" + code, str(port) if isinstance(port, int) and port > 0 else "")]
    return [("title:" + _normal_title(item.get("title") or item.get("name") or item.get("id")), "")]


def is_web_code(code) -> bool:
    code = str(code or "").upper()
    return code.startswith("WEB-") or code == "NET-HTTP-CLEARTEXT"


def _web_port(item, type_, device):
    """The web service port a record's source belongs to (0 when the source names no port), or None when it is not about a web service."""
    port = item.get("port")
    if type_ == "finding":
        if not is_web_code(item.get("checkId")):
            return None
        return port if isinstance(port, int) and port > 0 else 0
    if item.get("source") == "nuclei":
        matched = _details(item).get("matchedAt")
        match = re.match(r"(https?)://[^/:?#]+(?::([0-9]{1,5}))?(?:[/?#]|$)", matched) if isinstance(matched, str) else None
        if not match:
            return 0
        return int(match.group(2)) if match.group(2) else (443 if match.group(1) == "https" else 80)
    if item.get("evidenceKind") == "web-banner":
        sha = _details(item).get("inventoryEvidenceSha256")
        for check in device.get("checks") or []:
            if (isinstance(check, dict) and str(check.get("id", "")).startswith("WEB-") and isinstance(check.get("port"), int)
                    and valid_hash(sha) and _proof(check).get("sha256") == sha):
                return check["port"]
        return 0
    return None


def _record_id(asset, issue, instance):
    return "vuln-" + hashlib.sha256(f"{asset}\0{issue}\0{instance}".encode()).hexdigest()[:20]


def _contradictions(device, cve):
    """Vendor fix thresholds the device's own package/build evidence reached for this CVE (the vendor says it is fixed)."""
    rows = []
    for check in device.get("checks") or []:
        if isinstance(check, dict) and check.get("id") == "KNOWLEDGE-MATCH":
            for row in _details(check).get("fixThresholds") or []:
                if isinstance(row, dict) and str(row.get("id", "")).upper() == cve:
                    rows.append({"kind": "vendor_fix_threshold_reached", "provider": row.get("provider"), "product": row.get("observedProduct"),
                                 "fixed": row.get("fixedVersion") or row.get("fixedBuild"), "installed": row.get("installedSourceVersion") or row.get("installedBuild"),
                                 "evidenceSha256": _proof(check).get("sha256"),
                                 "text": "Ishlab chiqaruvchi tuzatma chegarasiga yetgan paket yoki build qayd etilgan: bu CVE shu qurilmada tuzatilgan bo‘lishi mumkin."})
    return rows[:5]


def _collect(snapshot):
    devices = {str(d.get("id")): d for d in snapshot.get("devices") or [] if isinstance(d, dict)}
    items, seen = [], set()
    for device in devices.values():
        for finding in device.get("findings") or []:
            if isinstance(finding, dict) and finding.get("id") not in seen:
                seen.add(finding.get("id"))
                items.append(("finding", finding, device))
    for finding in snapshot.get("findings") or []:
        if isinstance(finding, dict) and finding.get("id") not in seen:
            seen.add(finding.get("id"))
            items.append(("finding", finding, devices.get(str(finding.get("deviceId"))) or {"id": finding.get("deviceId"), "ip": finding.get("ip")}))
    candidates = [(item, device) for device in devices.values() for item in device.get("advisories") or []]
    candidates += [(item, devices.get(str(item.get("deviceId"))) or {"id": item.get("deviceId"), "ip": item.get("ip")}) for item in snapshot.get("advisories") or [] if isinstance(item, dict)]
    for item, device in candidates:
        if isinstance(item, dict) and item.get("matchStatus") == "candidate" and ("c", item.get("id")) not in seen:
            seen.add(("c", item.get("id")))
            items.append(("candidate", item, device))
    return items


def _title(type_, item, issue):
    if type_ == "finding":
        return str(item.get("title") or item.get("name") or issue)[:512]
    product = " ".join(part for part in (item.get("observedProduct"), item.get("observedVersion")) if isinstance(part, str) and part)
    label = str(item.get("advisoryId") or issue)
    return f"{label}: {product}"[:512] if product else label[:512]


def build_records(snapshot: dict) -> list[dict]:
    """The merged vulnerability records of one snapshot, most severe first. Pure: nothing in the snapshot is changed."""
    if not isinstance(snapshot, dict):
        return []
    origin = _origin(snapshot)
    groups: dict[tuple, dict] = {}
    for type_, item, device in _collect(snapshot):
        asset = device_asset(device)
        facts, judged, kind = (_finding_source if type_ == "finding" else _candidate_source)(item, origin)
        proof = _proof(item)
        severity = normalise_severity(item.get("severity")) if type_ == "finding" else _candidate_severity(item)
        for issue, instance in _issue_keys(item, type_, origin):
            key = (asset, issue, instance)
            group = groups.get(key)
            if group is None:
                if len(groups) >= MAX_RECORDS:
                    continue
                group = groups[key] = {"asset": asset, "issue": issue, "instance": instance, "device": device, "items": [], "dups": {}}
            # The severity is part of the marker: two items with one evidence hash but different severities are two sources, so a higher severity is never folded away as a "duplicate".
            # Imports are untrusted: a list, dict or number in evidence.sha256 (or in an id) is invalid evidence, never an unhashable marker.
            sha = proof.get("sha256") if valid_hash(proof.get("sha256")) else None
            marker = (type_, sha or str(item.get("id")), str(item.get("advisoryId")), None if sha else str(item.get("id")), severity)
            if marker in group["dups"]:
                group["dups"][marker] += 1
                continue
            group["dups"][marker] = 0
            group["items"].append({"type": type_, "item": item, "kind": kind, "facts": facts, "judged": judged, "severity": severity,
                                   "marker": marker, "factKey": _fact_key(item, type_), "webPort": _web_port(item, type_, device)})
    records = []
    for (asset, issue, instance), group in groups.items():
        device, entries = group["device"], group["items"]
        sources = []
        for entry in entries[:MAX_SOURCES]:
            item, proof = entry["item"], _proof(entry["item"])
            sources.append({"type": entry["type"], "itemId": item.get("id"), "origin": origin, "kind": entry["kind"], "label": SOURCE_LABELS[entry["kind"]],
                            "checkId": item.get("checkId"), "advisoryId": item.get("advisoryId"), "product": item.get("observedProduct"),
                            "version": item.get("observedVersion"), "templateId": _details(item).get("templateId") or item.get("templateId"),
                            "method": proof.get("method"), "evidenceSource": proof.get("source"), "observedAt": proof.get("observedAt"),
                            "evidenceSha256": proof.get("sha256") if valid_hash(proof.get("sha256")) else None, "severity": entry["severity"],
                            "webPort": entry["webPort"] or None,
                            "level": entry["judged"]["level"], "levelLabel": entry["judged"]["label"], "rule": entry["judged"]["rule"],
                            "reason": entry["judged"]["reason"], "duplicates": group["dups"][entry["marker"]], "factKey": entry["factKey"]})
        cve = issue[4:] if issue.startswith("cve:") else None
        contradictions = _contradictions(device, cve) if cve else []
        severities = [entry["severity"] for entry in entries if entry["severity"]]
        highest = min(severities, key=severity_rank) if severities else None
        finding_ids = [entry["item"].get("id") for entry in entries if entry["type"] == "finding"]
        candidate_ids = [entry["item"].get("id") for entry in entries if entry["type"] == "candidate"]
        web_ports = [entry["webPort"] for entry in entries if entry["webPort"] is not None]
        first = entries[0]
        record_id = _record_id(asset, issue, instance)
        merged = len(entries) + sum(group["dups"].values())
        record = {"id": record_id, "assetId": asset, "deviceId": device.get("id"), "ip": device.get("ip"), "device": device.get("name") or device.get("ip"),
                  "issue": issue, "issueId": cve or (str(first["item"].get("checkId")) if issue.startswith("check:") else _title(first["type"], first["item"], issue)),
                  "instance": instance, "title": next((_title("finding", entry["item"], issue) for entry in entries if entry["type"] == "finding"),
                                                       _title("candidate", first["item"], issue)),
                  "kind": "finding" if finding_ids else "candidate", "severity": highest, "severityBySource": [{"itemId": src["itemId"], "severity": src["severity"]} for src in sources],
                  "findingIds": finding_ids, "candidateIds": candidate_ids, "workflowId": finding_ids[0] if finding_ids else record_id,
                  "sources": sources, "sourcesTruncated": len(entries) > MAX_SOURCES, "mergedCount": merged, "duplicateEvidence": sum(group["dups"].values()),
                  "merge": _merge_text(sources, merged, highest, sorted({port for port in web_ports if port})), "contradictions": contradictions, "context": device_context(device),
                  "evidenceFingerprint": hashlib.sha256("\n".join(sorted({entry["factKey"] for entry in entries})).encode()).hexdigest()[:32],
                  "origin": origin,
                  "webService": {"ports": sorted({port for port in web_ports if port}), "portUnknown": 0 in web_ports} if web_ports else None}
        record["confidence"] = assess(sources, contradictions=contradictions)
        records.append(record)
    records.sort(key=lambda r: (severity_rank(r["severity"]), r["issueId"] or "", r["id"]))
    return records


def _merge_text(sources, merged, highest, ports=()):
    if merged <= 1:
        return "Bitta dalil manbasi; birlashtirilmagan."
    kinds = sorted({src["label"] for src in sources})
    duplicates = merged - len(sources)
    text = f"{merged} ta yozuv bitta topilmaga birlashtirildi (bir qurilma va bir xil zaiflik/tekshiruv kaliti). Dalil manbalari: {'; '.join(kinds)}."
    if len(ports) > 1:
        text += f" Bir xil CVE shu qurilmaning bir nechta veb-xizmat portida ({', '.join(str(port) for port in ports)}) topildi: ular alohida emas, bitta yozuvda ko‘rsatiladi; har bir manbaning porti jadvalda yoziladi."
    if duplicates > 0:
        text += f" {duplicates} ta aynan takroriy dalil bir marta hisoblandi."
    if highest:
        text += f" Eng yuqori daraja saqlandi: {highest}."
    return text


def apply_workflow(records: list[dict], workflow: dict | None) -> list[dict]:
    """Attach the finding workflow (status, owner, retests) and the operator's false-positive decision; the derived confidence is kept under ``automatic``."""
    workflow = workflow if isinstance(workflow, dict) else {}
    result = []
    for record in records:
        value = {**record}
        entry = workflow.get(record.get("workflowId"))
        if isinstance(entry, dict):
            value["workflow"] = entry
            mark = entry.get("falsePositive") if entry.get("status") == "false_positive" else None
            if isinstance(mark, dict) and mark.get("reason"):
                value["confidence"] = assess(record["sources"], contradictions=record.get("contradictions"), operator=mark)
        result.append(value)
    return result


def summarize(records: list[dict]) -> dict:
    """Counts of records by confidence and how many merged several sources. They are not finding counts and never change them."""
    counts = {level: 0 for level in LABELS}
    for record in records:
        counts[record["confidence"]["level"]] += 1
    return {"total": len(records), "byConfidence": counts, "merged": sum(1 for record in records if record["mergedCount"] > 1),
            "withFindings": sum(1 for record in records if record["kind"] == "finding"), "candidateOnly": sum(1 for record in records if record["kind"] == "candidate"),
            "note": "Yozuvlar topilmalar emas: bir xil qurilma va zaiflikning barcha dalillarini birlashtiruvchi ko‘rinish. Topilmalar soni o‘zgarmaydi."}
