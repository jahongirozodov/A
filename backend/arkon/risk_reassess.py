"""RISK-03, RISK-16: the current risk of a stored audit, and its stored re-assessment versions.

An audit snapshot is immutable: its ``contextRisk`` is the assessment made when the audit was saved, with the operator records and the
score data that existed then (the snapshot says which, under ``risk.inputs`` and ``risk.basis``). Operator records change later (a person sets a
criticality, records a mitigation, a mitigation expires), and the algorithm or policy can change. Two things follow, and neither touches the snapshot:

* ``current_view`` computes, on every read, what the *same evidence* gives now with the records as they stand now. It is a view; nothing is saved.
* ``build_version`` is the explicit operator action: it saves that computation as a new, numbered version next to the original, with the algorithm
  and policy versions, the basis it stood on, the reason, and the list of changes against the previous version (or the original). A version
  is refused when its basis equals the basis of the one before it, so identical assessments are not stored again.

Scores (KEV, EPSS, CVSS) keep the values the audit pinned unless the caller passes a lookup into a newer, signed knowledge package; then the version says
so, and which package.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .analysis import DEFAULT_POLICY
from .risk_assess import assess_snapshot, compact
from .risk_inputs import basis as risk_basis, criticality_level, inputs_digest, mitigation_state, suggest_criticality
from .risk_model import ALGORITHM, fingerprint, instant, resolve_criticality
from .vuln_records import build_records, device_asset

TERMINAL = {"complete", "stopped", "failed", "interrupted"}
MAX_CHANGES = 500
MAX_ITEMS = 20000
COMPARED = ("level", "impact", "likelihood", "provisional", "mitigated", "unmitigatedLevel", "priority")


def is_terminal(run) -> bool:
    return isinstance(run, dict) and (bool(run.get("complete")) or run.get("resultStatus") in TERMINAL)


def stamp(now=None) -> str:
    """The instant an assessment is judged at, as ISO text. ``now`` may be a datetime or ISO text; None means the real clock."""
    moment = instant(now) or datetime.now(timezone.utc)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _policy(settings) -> dict:
    policy = settings.get("policy") if isinstance(settings, dict) else None
    return policy if isinstance(policy, dict) else DEFAULT_POLICY


def _records_of(run):
    stored = run.get("vulnerabilities")
    return stored if isinstance(stored, list) else build_records(run)


def device_rows(run, policy, inputs) -> list:
    """Per device: the asset identity the operator's records are kept under, the criticality that applies (and from where), the internet-facing flag and a proposal."""
    rows = []
    flags = inputs.get("exposure") if isinstance(inputs.get("exposure"), dict) else {}
    for device in run.get("devices") or []:
        if not isinstance(device, dict):
            continue
        asset = device_asset(device)
        resolved = resolve_criticality(device, policy, inputs)
        flag = flags.get(asset) if isinstance(flags.get(asset), dict) else None
        rows.append({"deviceId": device.get("id"), "assetId": asset, "ip": device.get("ip"), "name": device.get("name") or device.get("ip"),
                     "category": device.get("category"),
                     "criticality": {"level": resolved["level"], "name": resolved["name"] or "belgilanmagan", "source": resolved["source"], "by": resolved["by"],
                                     "at": resolved["at"], "reason": resolved["reason"], "group": resolved["group"]},
                     "internetFacing": ({"value": flag.get("internetFacing"), "by": flag.get("by"), "at": flag.get("at"), "reason": flag.get("reason")}
                                        if flag is not None else None),
                     "suggestion": suggest_criticality(device) if resolved["level"] is None else None})
    return rows


def _knowledge_sequence(run, catalogue_status):
    if isinstance(catalogue_status, dict) and catalogue_status.get("installed") and catalogue_status.get("sequence") is not None:
        return catalogue_status["sequence"]
    knowledge = run.get("knowledgeVersion")
    return knowledge.get("sequence") if isinstance(knowledge, dict) else None


def _risks(run, settings, inputs, scores_lookup):
    policy = _policy(settings)
    assessed = assess_snapshot(run, policy, inputs, records=_records_of(run), scores_lookup=scores_lookup)
    findings = {ident: compact(risk) for ident, risk in list(assessed["findings"].items())[:MAX_ITEMS]}
    records = {ident: compact(risk) for ident, risk in list(assessed["recordRisks"].items())[:MAX_ITEMS]}
    return policy, assessed, findings, records


def _moved(stored, current) -> bool:
    """Whether the assessment of a finding really differs from the one the audit stored.

    Only what the audit stored is compared: an audit saved under an older algorithm has no ``mitigated`` key, and a missing key is not a
    change (it reads as "no mitigation applied", the same as a stored ``False``). A level, likelihood or impact the audit did store must be equal."""
    if any(key in stored and stored.get(key) != current.get(key) for key in ("level", "likelihood", "impact")):
        return True
    return bool(stored.get("mitigated")) != bool(current.get("mitigated"))


def current_view(run, settings, inputs, *, now=None, scores_lookup=None, catalogue_status=None) -> dict:
    """What the stored evidence of ``run`` gives now. Pure; ``run`` is not changed."""
    at = stamp(now)
    live = {**inputs, "at": at}
    policy, assessed, findings, records = _risks(run, settings, live, scores_lookup)
    summary = assessed["summary"]
    base = risk_basis(live, policy_version=policy.get("version", 1), policy=policy,
                      knowledge_sequence=_knowledge_sequence(run, catalogue_status if scores_lookup else None))
    stored = run.get("risk") if isinstance(run.get("risk"), dict) else {}
    differs = sum(1 for finding in run.get("findings") or []
                  if isinstance(finding, dict) and isinstance(finding.get("contextRisk"), dict) and finding.get("id") in findings
                  and _moved(finding["contextRisk"], findings[finding["id"]]))
    return {"algorithm": {"id": ALGORITHM, "fingerprint": fingerprint()}, "policyVersion": policy.get("version", 1), "at": at,
            "inputs": {"sha256": inputs_digest(live), "criticalityDevices": len(live["criticality"]["devices"]), "criticalityGroups": len(live["criticality"]["groups"]),
                       "internetFacing": sum(1 for entry in live["exposure"].values() if entry.get("internetFacing") is True),
                       "mitigations": len(live["mitigations"]),
                       "activeMitigations": sum(1 for item in live["mitigations"] if mitigation_state(item, at) == "active")},
            "basis": base, "storedAlgorithm": (stored.get("algorithm") or {}).get("id") or stored.get("version"),
            "storedInputs": stored.get("inputs"), "differsFromStored": differs, "findings": findings, "records": records,
            "summary": {key: summary[key] for key in ("highest", "counts", "provisional", "mitigated", "candidates")},
            "devices": device_rows(run, policy, live),
            "note": "Joriy ko‘rinish: audit dalili o‘zgarmagan, operator yozuvlari hozirgi holatda qo‘llangan. Audit paytidagi baho snapshot ichida o‘zgarmaydi."}


def _brief(risk) -> dict:
    return {key: risk.get(key) for key in COMPARED}


def _changed_factors(before, after) -> list:
    old = {factor["id"]: (factor.get("state"), factor.get("weight")) for factor in (before or {}).get("factors") or []}
    new = {factor["id"]: (factor.get("state"), factor.get("weight")) for factor in (after or {}).get("factors") or []}
    return sorted(key for key in set(old) | set(new) if old.get(key) != new.get(key))


def diff(before: dict, after: dict, titles: dict, kind: str) -> list:
    """The items whose assessment differs between two result maps (id -> compact risk). An item with no earlier assessment is listed as ``assessed``, one with no later one as ``dropped``."""
    changes = []
    for ident in sorted(set(before) | set(after)):
        old, new = before.get(ident), after.get(ident)
        if old is None or new is None:
            changes.append({"id": ident, "kind": kind, "title": titles.get(ident), "change": "assessed" if old is None else "dropped",
                            "from": _brief(old) if old else None, "to": _brief(new) if new else None, "factors": []})
        elif _brief(old) != _brief(new):
            changes.append({"id": ident, "kind": kind, "title": titles.get(ident), "change": "changed", "from": _brief(old), "to": _brief(new),
                            "factors": _changed_factors(old, new)})
    return changes


def _original(run) -> dict:
    """The original snapshot's assessment as the same kind of maps, taken from what the audit stored (never recomputed)."""
    findings = {item["id"]: compact(item["contextRisk"]) for item in run.get("findings") or []
                if isinstance(item, dict) and isinstance(item.get("contextRisk"), dict) and item.get("id") is not None}
    records = {item["id"]: compact(item["risk"]) for item in run.get("vulnerabilities") or []
               if isinstance(item, dict) and isinstance(item.get("risk"), dict)}
    stored = run.get("risk") if isinstance(run.get("risk"), dict) else {}
    return {"findings": findings, "records": records, "basis": stored.get("basis") if isinstance(stored.get("basis"), dict) else None}


def _comparable(base) -> dict | None:
    return {key: base.get(key) for key in ("algorithm", "fingerprint", "policyVersion", "policy", "knowledgeSequence", "criticality", "exposure", "mitigations")} if isinstance(base, dict) else None


def build_version(run, versions, settings, inputs, reason, *, now=None, scores_lookup=None, catalogue_status=None) -> dict:
    """The record of a new version, or ValueError when nothing it stands on changed since the previous one. ``versions`` are the stored versions (oldest first)."""
    text = " ".join(reason.split()) if isinstance(reason, str) else ""
    if not 10 <= len(text) <= 500 or not text.isprintable():
        raise ValueError("Qayta baholash sababi 10–500 belgilik oddiy matn bo‘lishi kerak.")
    if not is_terminal(run):
        raise ValueError("Qayta baholash faqat yakunlangan audit uchun bajariladi.")
    view = current_view(run, settings, inputs, now=now, scores_lookup=scores_lookup, catalogue_status=catalogue_status)
    previous = versions[-1] if versions else None
    original = _original(run)
    before_basis = _comparable(previous["basis"]) if previous else _comparable(original["basis"])
    if before_basis is not None and before_basis == _comparable(view["basis"]):
        raise ValueError("Qayta baholash uchun asos o‘zgarmagan: algoritm, siyosat versiyasi, bilim paketi, muhimlik, ochiqlik va amaldagi himoya choralari avvalgi baho bilan bir xil. "
                         "Avval ularni o‘zgartiring.")
    before = ({"findings": previous["findings"], "records": previous["records"]} if previous else original)
    titles = {record["id"]: record.get("title") for record in _records_of(run)}
    titles.update({item.get("id"): item.get("title") for item in run.get("findings") or [] if isinstance(item, dict)})
    changes = (diff(before["findings"], view["findings"], titles, "finding") + diff(before["records"], view["records"], titles, "record"))
    refreshed = scores_lookup is not None
    return {"reason": text, "algorithm": view["algorithm"], "policyVersion": view["policyVersion"], "basis": view["basis"], "inputs": view["inputs"],
            "assessedAt": view["at"], "scoresRefreshed": refreshed,
            "scoresFrom": ({"sequence": catalogue_status.get("sequence"), "sha256": catalogue_status.get("sha256")} if refreshed and isinstance(catalogue_status, dict) else None),
            "against": {"kind": "version", "version": previous["version"]} if previous else {"kind": "original", "algorithm": original["basis"] and original["basis"].get("algorithm")
                                                                                              or (run.get("risk") or {}).get("version")},
            "summary": view["summary"], "findings": view["findings"], "records": view["records"],
            "changeCount": len(changes), "changes": changes[:MAX_CHANGES], "changesTruncated": len(changes) > MAX_CHANGES}


def version_summary(version: dict) -> dict:
    """A version without its per-item maps (for lists)."""
    return {key: version.get(key) for key in ("auditId", "version", "at", "by", "reason", "algorithm", "policyVersion", "inputs", "assessedAt", "scoresRefreshed",
                                              "scoresFrom", "against", "summary", "changeCount", "changesTruncated", "basis")}
