"""Deterministic context risk, honest coverage and versioned compliance mapping."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone

from .camera_links import apply_camera_links
from .risk_assess import assess_snapshot
from .risk_model import ALGORITHM, DEFAULT_REMEDIATION_DAYS, LEVELS, MATRIX, assess as risk_for, fingerprint as risk_model_fingerprint
from .device_policy_links import apply_device_links
from .knowledge_age import base_state, compact as compact_base, stale_days
from .network_policy import apply_network_policy, validate_network_policy
from .platform_policy import apply_platform_thresholds, validate_platform_thresholds
from .web_policy import apply_web_policy, validate_web_access
from .linux_policy import apply_linux_policy, validate_linux_policy
from .windows_policy import apply_windows_policy, validate_windows_policy
from .ad_org_policy import apply_ad_policy, validate_ad_policy
from .policy_versions import assert_no_secrets, used_block
from .risk_settings import validate_risk_settings
from .software_lists import apply_software_lists, validate_software_lists
from .vuln_records import summarize as summarize_records
from .vuln_web import web_services

RISK_VERSION = ALGORITHM  # the algorithm id stored with every assessment (RISK-18); the formula itself lives in risk_model
DEFAULT_POLICY = {
    "version": 1, "name": "ARKON asosiy siyosati",
    "riskVersion": RISK_VERSION,
    "remediationDays": dict(DEFAULT_REMEDIATION_DAYS),
    "assetCriticality": {}, "allowedServices": [], "forbiddenSoftware": [], "platformThresholds": {},
    "webAccess": {}, "approvedInventory": [], "serviceAllowlist": {}, "segmentation": {}, "windowsPolicy": {}, "linuxPolicy": {}, "adPolicy": {},
    "riskSettings": {}, "softwareLists": {},
    "exclusions": [], "notes": "Chegaralar tashkilot siyosati asosida tasdiqlanadi.",
}
DEFAULT_COMPLIANCE = {"version": 1, "documents": [], "requirements": []}


def check_metrics(snapshot):
    checks = [check for device in snapshot.get("devices", []) for check in device.get("checks", [])]
    states = [str(c.get("status", c.get("outcome", "not_checked"))).lower() for c in checks]
    if snapshot.get("source") == "import":
        states = ["not_checked"] * len(states)
    not_applicable = states.count("not_applicable")
    applicable = len(states) - not_applicable
    known_names = {"compliant", "passed", "pass", "finding", "failed", "fail", "non_compliant"}
    known = sum(s in known_names for s in states)
    executed = sum(s in known_names or s in {"observed", "tentative"} for s in states)
    compliant = sum(s in {"compliant", "passed", "pass"} for s in states)
    return {"planned": len(states), "applicable": applicable, "known": known,
            "notApplicable": not_applicable, "unknown": applicable - known,
            "executed": executed,
            "coveragePercent": round(100 * executed / applicable, 1) if applicable else None,
            "compliancePercent": round(100 * compliant / known, 1) if known else None,
            "compliant": compliant, "failed": known - compliant}


def compliance_for(snapshot, specification):
    results = []
    for requirement in specification.get("requirements", []):
        identifiers = set(requirement.get("checkIds", []))
        selected = set(requirement.get("deviceIds", []))
        targets = [d for d in snapshot.get("devices", []) if not selected or d.get("id") in selected]
        observed = [c for d in targets for c in d.get("checks", []) if c.get("id", c.get("code")) in identifiers]
        missing = [{"deviceId": d.get("id"), "checkId": ident} for d in targets for ident in identifiers
                   if not any(c.get("id", c.get("code")) == ident for c in d.get("checks", []))]
        missing.extend({"deviceId": ident, "checkId": "*"} for ident in selected if ident not in {d.get("id") for d in targets})
        missing_targets = 0 if selected else max(0, snapshot.get("coverage", {}).get("planned", len(targets)) - len(targets))
        states = {str(c.get("status", c.get("outcome", "not_checked"))).lower() for c in observed}
        if requirement.get("applicable") is False:
            status = "not_applicable"
        elif states & {"finding", "failed", "fail"}:
            status = "finding"
        elif not observed or not identifiers or missing or missing_targets or not states <= {"compliant", "passed", "pass", "finding", "failed", "fail", "not_applicable"}:
            status = "not_checked"
        elif states and states <= {"not_applicable"}:
            status = "not_applicable"
        else:
            status = "compliant"
        results.append({**requirement, "status": status, "observations": len(observed),
                        "missingChecks": missing, "unobservedTargets": missing_targets,
                        "coverageComplete": bool(observed) and not missing and not missing_targets
                        and states <= {"compliant", "passed", "pass", "finding", "failed", "fail", "not_applicable"}})
    known = sum(r["status"] in {"compliant", "finding"} for r in results)
    passed = sum(r["status"] == "compliant" for r in results)
    return {"version": specification.get("version", 1), "documents": specification.get("documents", []),
            "requirements": results, "known": known, "compliant": passed,
            "percentage": round(passed / known * 100, 1) if known else None,
            "note": "Faqat kiritilgan va dalil bilan tekshirilgan bandlar. Sertifikatlash xulosasi emas."}


def _inputs_summary(inputs):
    """What operator records the assessment used, without their free text: counts and a hash, so a later reader can tell whether they changed."""
    if not isinstance(inputs, dict):
        return {"applied": False}
    from .risk_inputs import inputs_digest
    criticality = inputs.get("criticality") if isinstance(inputs.get("criticality"), dict) else {}
    exposure = inputs.get("exposure") if isinstance(inputs.get("exposure"), dict) else {}
    return {"applied": True, "at": inputs.get("at"), "sha256": inputs_digest(inputs),
            "criticalityDevices": len(criticality.get("devices") or {}), "criticalityGroups": len(criticality.get("groups") or {}),
            "internetFacing": sum(1 for entry in exposure.values() if isinstance(entry, dict) and entry.get("internetFacing") is True),
            "mitigations": len(inputs.get("mitigations") or [])}


def _basis(inputs, policy, knowledge, at):
    """What this assessment stood on, so a later re-assessment can tell whether anything it depends on changed (RISK-16)."""
    from .risk_inputs import basis
    empty = {"criticality": {"devices": {}, "groups": {}}, "exposure": {}, "mitigations": [], "at": at}
    sequence = knowledge.get("sequence") if isinstance(knowledge, dict) else None
    return basis(inputs if isinstance(inputs, dict) else empty, policy_version=policy.get("version", 1), knowledge_sequence=sequence, policy=policy)


def enrich(snapshot, settings, risk_inputs=None):
    result = deepcopy(snapshot)
    policy = settings.get("policy", DEFAULT_POLICY)
    apply_platform_thresholds(result, policy)
    apply_web_policy(result, policy)
    apply_windows_policy(result, policy)
    apply_linux_policy(result, policy)
    apply_software_lists(result, policy)
    apply_ad_policy(result, policy)
    apply_network_policy(result, policy)
    apply_camera_links(result)
    apply_device_links(result)
    at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    inputs = {**risk_inputs, "at": at} if isinstance(risk_inputs, dict) else None
    # RISK-01/04/06: one assessment pass. KEV and EPSS reach a finding through its vulnerability record; operator records (criticality, exposure,
    # mitigation) are applied only when the caller gives them, and the result says which it used.
    assessed = assess_snapshot(result, policy, inputs)
    for finding, risk in assessed["findingItems"]:
        finding["contextRisk"] = risk
    for item, risk in assessed["candidateItems"] + assessed["flatCandidateItems"]:
        item["candidateRisk"] = risk
    findings = result.get("findings", [])
    summary = assessed["summary"]
    result["risk"] = {"version": RISK_VERSION, "policyVersion": policy.get("version", 1),
                      "highest": summary["highest"], "counts": summary["counts"], "provisional": summary["provisional"],
                      "mitigated": summary["mitigated"], "candidates": summary["candidates"],
                      "algorithm": {"id": RISK_VERSION, "fingerprint": risk_model_fingerprint()}, "inputs": _inputs_summary(inputs),
                      "basis": _basis(inputs, policy, result.get("knowledgeVersion"), at),
                      "note": "Topilma yo‘qligi barcha tekshiruvlar bajarilganini anglatmaydi."}
    result["checkMetrics"] = check_metrics(result)
    # VUL-13/19/20: one merged record per device and issue, the age of the CVE base, and the internal web services view.
    records = assessed["records"]
    by_finding = {ident: record for record in records for ident in record["findingIds"]}
    for finding in findings:
        record = by_finding.get(finding.get("id"))
        if record is not None:
            finding["vulnerabilityId"] = record["id"]
            finding["confidenceLevel"] = record["confidence"]["level"]
    for record in records:
        if record["id"] in assessed["recordRisks"]:
            record["risk"] = assessed["recordRisks"][record["id"]]
    result["vulnerabilities"] = records
    result["risk"]["vulnerabilities"] = summarize_records(records)
    base = base_state(result.get("knowledgeVersion"), threshold_days=stale_days(settings), at=result.get("startedAt"))
    result["knowledgeBase"] = base
    result["risk"]["knowledgeBase"] = compact_base(base)
    result["checkMetrics"]["knowledgeBase"] = compact_base(base)
    result["webServices"] = web_services(result, records)
    result["policy"] = deepcopy(policy)
    result["policyUsed"] = used_block(policy)  # SET-09: which version of the policy this result was judged with
    result["compliance"] = compliance_for(result, settings.get("compliance", DEFAULT_COMPLIANCE))
    return result


def compare_runs(older, newer):
    """No automatic resolution from absence: negative comparable evidence required."""
    def key(f):
        return (f.get("assetId", f.get("deviceId", f.get("ip"))),
                f.get("checkId", f.get("ruleId", f.get("title"))), f.get("port"))
    old = {key(f): f for f in older.get("findings", [])}
    new = {key(f): f for f in newer.get("findings", [])}
    resolved, insufficient = [], []
    for k, finding in old.items():
        if k in new:
            continue
        # Negative evidence must explicitly name the original semantic finding,
        # stable asset and service instance. Mere absence / another port is not a fix.
        checks = [c for d in newer.get("devices", [])
                  if d.get("id") == finding.get("deviceId") for c in d.get("checks", [])]
        positive = any(c.get("resolvesFindingId") == finding.get("id")
                       and c.get("port") == finding.get("port")
                       and c.get("protocol", "tcp") == finding.get("protocol", "tcp")
                       and c.get("status", c.get("outcome")) in {"compliant", "passed", "pass"}
                       and c.get("evidence") for c in checks)
        (resolved if positive else insufficient).append(finding)
    return {"olderId": older.get("auditId"), "newerId": newer.get("auditId"),
            "new": [v for k, v in new.items() if k not in old],
            "persistent": [v for k, v in new.items() if k in old],
            "resolved": resolved, "insufficientEvidence": insufficient,
            "sameScope": older.get("scope") == newer.get("scope")}


def validate_policy(policy):
    if not isinstance(policy, dict):
        raise ValueError("Siyosat JSON obyekti bo‘lishi kerak.")
    result = deepcopy(DEFAULT_POLICY)
    result.update(policy)
    if type(result.get("version")) is not int or not 1 <= result["version"] <= 1000000:
        raise ValueError("Siyosat versiyasi musbat butun son bo‘lsin.")
    if not isinstance(result.get("name"), str) or not 1 <= len(result["name"]) <= 200:
        raise ValueError("Siyosat nomi 1–200 belgi bo‘lsin.")
    if not isinstance(result.get("assetCriticality"), dict) or any(type(v) is not int or v not in {1, 2, 3, 4} for v in result["assetCriticality"].values()):
        raise ValueError("Aktiv muhimligi 1–4 oralig‘ida bo‘lsin.")
    if not isinstance(result.get("remediationDays"), dict):
        raise ValueError("Tuzatish muddatlari obyekt ko‘rinishida bo‘lsin.")
    for field in ("allowedServices", "forbiddenSoftware", "exclusions"):
        if not isinstance(result.get(field), list) or len(result[field]) > 1000:
            raise ValueError(field + " ro‘yxat bo‘lishi kerak (1000 tagacha).")
    for level in LEVELS:
        days = result.get("remediationDays", {}).get(level)
        if type(days) is not int or not 1 <= days <= 3650:
            raise ValueError("Tuzatish muddatlari 1–3650 kun oralig‘ida bo‘lsin.")
    validate_platform_thresholds(result["platformThresholds"])
    validate_web_access(result["webAccess"])
    validate_windows_policy(result["windowsPolicy"])
    validate_linux_policy(result["linuxPolicy"])
    validate_ad_policy(result["adPolicy"])
    validate_network_policy(result)
    validate_risk_settings(result["riskSettings"])
    result["softwareLists"] = validate_software_lists(result["softwareLists"]) if result["softwareLists"] != {} else {}
    assert_no_secrets(result)
    return result


def validate_compliance(value):
    if not isinstance(value, dict) or not isinstance(value.get("requirements", []), list) or not isinstance(value.get("documents", []), list):
        raise ValueError("Hujjatlar va talablar ro‘yxat ko‘rinishida beriladi.")
    if len(value.get("requirements", [])) > 2000 or len(value.get("documents", [])) > 100:
        raise ValueError("Muvofiqlik katalogi juda katta.")
    if type(value.get("version", 1)) is not int or not 1 <= value.get("version", 1) <= 1000000:
        raise ValueError("Muvofiqlik versiyasi musbat butun son bo‘lsin.")
    for document in value.get("documents", []):
        if not isinstance(document, dict) or any(not isinstance(v, (str, int, bool, type(None))) for v in document.values()):
            raise ValueError("Normativ hujjat maydonlari oddiy matn bo‘lishi kerak.")
    ids = set()
    for r in value.get("requirements", []):
        if not isinstance(r, dict) or not isinstance(r.get("id"), str) or not 1 <= len(r["id"]) <= 128 or not isinstance(r.get("title"), str) or not 1 <= len(r["title"]) <= 1000 or r["id"] in ids:
            raise ValueError("Har bir bandning yagona ID va nomi bo‘lishi kerak.")
        for field in ("checkIds", "deviceIds"):
            if not isinstance(r.get(field, []), list) or len(r.get(field, [])) > 1000 or any(not isinstance(x, str) or not 1 <= len(x) <= 128 for x in r.get(field, [])):
                raise ValueError(field + " qisqa matnlar ro‘yxati bo‘lishi kerak.")
        if "applicable" in r and type(r["applicable"]) is not bool:
            raise ValueError("applicable true yoki false bo‘lishi kerak.")
        ids.add(r["id"])
    return deepcopy(value)
