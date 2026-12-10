"""RISK-01, RISK-04, RISK-06, RISK-16: the risk of every finding, CVE candidate and vulnerability record of one snapshot.

``assess_snapshot`` is pure: it reads a snapshot (and, for a re-assessment, the operator's records and a newer score lookup) and
returns the explained risk of each item; it never changes the snapshot. ``analysis.enrich`` writes the result into the copy
it makes while an audit is saved, and the read paths (current view, re-assessment, register) call it on a stored snapshot.

KEV and EPSS reach the risk of a *finding* through its vulnerability record: when a finding and a CVE candidate are merged into one
record (same device, same CVE) the finding takes the pinned KEV/EPSS block of that candidate, with the same rules as the candidate
priority (a dataset the package did not carry is unknown, an EPSS value older than 30 days is shown but not used). A finding with no
CVE has no such data and stays provisional; nothing is looked up from the network.
"""
from __future__ import annotations

from copy import deepcopy

from .candidate_risk import candidate_risk, summarize as summarize_candidates
from .risk_model import ALGORITHM, LEVELS, assess as risk_for
from .vuln_records import build_records


def _candidate_items(snapshot):
    """(item, device) pairs of the CVE candidates, each object once. The per-device lists are the source of truth; the flat list is used only when they carry none."""
    devices = {str(d.get("id")): d for d in snapshot.get("devices") or [] if isinstance(d, dict)}
    seen, rated = set(), []
    for device in devices.values():
        for item in device.get("advisories") or []:
            if isinstance(item, dict) and item.get("matchStatus") == "candidate" and id(item) not in seen:
                seen.add(id(item))
                rated.append((item, device))
    if rated:
        return rated
    return [(item, devices.get(str(item.get("deviceId")))) for item in snapshot.get("advisories") or []
            if isinstance(item, dict) and item.get("matchStatus") == "candidate"]


def _record_scores(record, candidates_by_id, scores_lookup):
    """The pinned score block of the first CVE candidate of a record, replaced by ``scores_lookup(cve)`` when a newer base gives one."""
    for ident in record.get("candidateIds") or []:
        item = candidates_by_id.get(ident)
        if item is None:
            continue
        cve = record["issue"][4:] if str(record.get("issue", "")).startswith("cve:") else None
        fresh = scores_lookup(cve) if scores_lookup is not None and cve else None
        scores = fresh if isinstance(fresh, dict) else item.get("scores")
        if isinstance(scores, dict):
            return scores
    return None


def _record_risk(record, findings, candidates):
    options = [findings[ident] for ident in record.get("findingIds") or [] if ident in findings]
    kind = "finding"
    if not options:
        options = [candidates[ident] for ident in record.get("candidateIds") or [] if ident in candidates]
        kind = "candidate"
    if not options:
        return None
    best = max(options, key=lambda risk: (LEVELS.index(risk["level"]), risk.get("likelihood", 0)))
    return {"kind": kind, "candidateOnly": kind == "candidate", "level": best["level"], "priority": best["priority"], "impact": best["impact"],
            "likelihood": best["likelihood"], "provisional": best["provisional"], "recommendedDays": best.get("recommendedDays"), "unmitigatedLevel": best.get("unmitigatedLevel", best["level"]),
            "mitigated": bool(best.get("mitigated")), "factors": best["factors"]}


def assess_snapshot(snapshot, policy, inputs=None, *, records=None, scores_lookup=None) -> dict:
    """The risk of every finding (by id), candidate (list of (item, risk)) and record (by id) of ``snapshot``, plus the summary."""
    records = build_records(snapshot) if records is None else records
    devices = {str(d.get("id")): d for d in snapshot.get("devices") or [] if isinstance(d, dict)}
    by_finding = {ident: record for record in records for ident in record.get("findingIds") or []}
    by_candidate = {ident: record for record in records for ident in record.get("candidateIds") or []}
    candidate_items = _candidate_items(snapshot)
    candidates_by_id = {item.get("id"): item for item, _device in candidate_items}
    for item in snapshot.get("advisories") or []:
        if isinstance(item, dict) and item.get("matchStatus") == "candidate":
            candidates_by_id.setdefault(item.get("id"), item)
    finding_risks, finding_items = {}, []
    for finding in snapshot.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        record = by_finding.get(finding.get("id"))
        scores = _record_scores(record, candidates_by_id, scores_lookup) if record else None
        risk = risk_for(finding, devices.get(str(finding.get("deviceId"))), policy, inputs, record_id=record["id"] if record else None, scores=scores)
        finding_risks[finding.get("id")] = risk
        finding_items.append((finding, risk))
    rated = []
    candidate_risks = {}
    for item, device in candidate_items:
        record = by_candidate.get(item.get("id"))
        view = item
        if scores_lookup is not None and record is not None and str(record.get("issue", "")).startswith("cve:"):
            fresh = scores_lookup(record["issue"][4:])
            if isinstance(fresh, dict):
                view = {**item, "scores": fresh}
        risk = candidate_risk(view, device, policy, risk_for, inputs=inputs, record_id=record["id"] if record else None)
        rated.append((item, risk))
        candidate_risks[item.get("id")] = risk
    # the flat list of the snapshot carries copies of the same candidates; each gets the risk of the one with its id, or is rated on its own
    flat = []
    for item in snapshot.get("advisories") or []:
        if not isinstance(item, dict) or item.get("matchStatus") != "candidate" or any(item is other for other, _risk in rated):
            continue
        risk = candidate_risks.get(item.get("id"))
        if risk is None:
            record = by_candidate.get(item.get("id"))
            risk = candidate_risk(item, devices.get(str(item.get("deviceId"))), policy, risk_for, inputs=inputs, record_id=record["id"] if record else None)
        flat.append((item, risk))
    record_risks = {}
    for record in records:
        value = _record_risk(record, finding_risks, candidate_risks)
        if value is not None:
            record_risks[record["id"]] = value
    levels = [risk["level"] for _finding, risk in finding_items]
    summary = {"version": ALGORITHM, "highest": max(levels, key=LEVELS.index) if levels else None,
               "counts": {level: levels.count(level) for level in LEVELS},
               "provisional": any(risk["provisional"] for _finding, risk in finding_items),
               "mitigated": sum(1 for _finding, risk in finding_items if risk.get("mitigated")),
               "candidates": summarize_candidates([{"candidateRisk": risk} for _item, risk in rated])}
    return {"records": records, "findings": finding_risks, "findingItems": finding_items, "candidates": candidate_risks, "candidateItems": rated, "flatCandidateItems": flat,
            "recordRisks": record_risks, "summary": summary}


def compact(risk: dict) -> dict:
    """A stored copy of one risk result: what a later reader needs to show and compare it (the factor texts stay)."""
    keep = ("version", "level", "impact", "likelihood", "provisional", "priority", "recommendedDays", "unmitigatedLevel", "mitigated", "kind", "candidateOnly")
    value = {key: risk[key] for key in keep if key in risk}
    # ``value`` and ``source`` stay: a candidate's criticality factor carries the level only there (REP-02 names the asset criticality next to the impact).
    value["factors"] = [{key: factor[key] for key in ("id", "label", "state", "axis", "mode", "weight", "value", "source", "text") if key in factor} for factor in risk.get("factors") or []]
    return deepcopy(value)
