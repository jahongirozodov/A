"""Hand-made snapshots and operator records for the risk tests (RISK-01..06, 14..16). Nothing here touches the network."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone

from arkon.analysis import enrich
from arkon.knowledge_scores import ScoreCatalogue
from arkon.risk_inputs import build_inputs
from arkon.vuln_records import device_asset
from backend.tests.package_fixtures import cvss_document, day, epss_document, kev_document, metric

CVE = "CVE-2026-99001"
OTHER_CVE = "CVE-2026-99002"
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


def when(days=0.0, *, now=NOW) -> str:
    return (now + timedelta(days=days)).isoformat(timespec="seconds").replace("+00:00", "Z")


def scores(cve=CVE, *, kev=True, epss=0.5, epss_age=1, cvss=True):
    """A pinned KEV/EPSS/CVSS view of one CVE exactly as the knowledge package pins it into a candidate."""
    catalogue = ScoreCatalogue()
    if cvss:
        catalogue.add_cvss(cvss_document([{"id": cve, "metrics": [metric()]}]))
    if kev is not None:
        records = [{"cveID": cve, "dateAdded": day(20), "dueDate": day(-1), "knownRansomwareCampaignUse": "Known"}] if kev else []
        catalogue.add_kev(kev_document(records, released=1))
    if epss is not None:
        catalogue.add_epss(epss_document([[cve, epss, 0.9]] if epss is not False else [], model_age=epss_age))
    return catalogue.lookup(cve)


def device(ident="host-1", ip="192.0.2.4", **extra):
    return {"id": ident, "ip": ip, "mac": "00:11:22:33:44:55" if ip == "192.0.2.4" else None, "name": ident, "category": "server", "type": "Server",
            "status": "ok", "responsive": True, "services": [], "checks": [], "findings": [], "advisories": [], **extra}


def finding(ident="f-1", severity="Yuqori", device_id="host-1", ip="192.0.2.4", cve=None, **extra):
    return {"id": ident, "deviceId": device_id, "ip": ip, "checkId": "WIN-TEST", "title": "Sinov topilmasi " + ident, "severity": severity,
            **({"cve": cve} if cve else {}), **extra}


def candidate(pinned, ident="cand-1", cve=CVE, device_id="host-1", ip="192.0.2.4"):
    return {"id": ident, "advisoryId": cve, "deviceId": device_id, "ip": ip, "matchStatus": "candidate", "source": "offline_knowledge", "confidence": "tentative",
            "manualValidationRequired": True, "observedProduct": "fixture-tool", "observedVersion": "1.0", **({"scores": pinned} if pinned is not None else {})}


def snapshot(findings=None, candidates=None, devices=None, **extra):
    devices = deepcopy(devices) if devices is not None else [device()]
    findings = findings if findings is not None else [finding()]
    for item in devices:
        item["findings"] = [deepcopy(f) for f in findings if f.get("deviceId") == item["id"]]
        item["advisories"] = [deepcopy(c) for c in (candidates or []) if c.get("deviceId") == item["id"]]
    return {"auditId": extra.pop("auditId", "audit-1"), "source": "network", "demo": False, "complete": True, "resultStatus": "complete", "partial": False,
            "startedAt": when(-1), "finishedAt": when(-1 + 0.01), "scope": "192.0.2.0/24", "devices": devices, "findings": deepcopy(findings),
            "advisories": deepcopy(candidates or []), "coverage": {"planned": len(devices), "discovered": len(devices), "checked": len(devices)}, **extra}


def inputs(*, devices=None, groups=None, exposure=None, mitigations=None, at=None):
    """Operator inputs as ``Store.risk_inputs`` builds them, with the instant the mitigations are judged at."""
    value = {"criticality": {"devices": devices or {}, "groups": groups or {}}, "exposure": exposure or {}, "mitigations": mitigations or []}
    return {**value, **({"at": at} if at else {})}


def criticality(level, by="operator", at=None):
    return {"level": level, "by": by, "at": at or when(-2), "reason": "Sinov uchun belgilandi"}


def mitigation(record_id, *, ident="mit-1", created=-1, expires=30, revoked=None, evidence="https://wiki.invalid/change/42", by="admin", description="Tarmoq ekrani orqali yopilgan"):
    return {"id": ident, "recordId": record_id, "assetId": "asset-x", "issueId": "", "title": "", "description": description, "evidenceRef": evidence, "by": by,
            "createdAt": when(created), "expiresAt": when(expires), "revokedAt": when(revoked) if revoked is not None else None, "revokedBy": None, "revokeReason": None}


def enriched(snap, settings=None, risk_inputs=None):
    return enrich(snap, settings or {}, risk_inputs)


def asset_of(item=None):
    return device_asset(item or device())


def stored_inputs(**kwargs):
    return build_inputs([], []) if not kwargs else inputs(**kwargs)
