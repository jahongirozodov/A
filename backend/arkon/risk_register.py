"""RISK-14, RISK-15: the risk register of one audit and the risk history across stored audits.

Both are views. They keep nothing of their own and invent nothing: the register joins the vulnerability records of one stored audit, their
current assessment (``risk_reassess.current_view``), the finding workflow (owner, due date, status, risk acceptance) and the operator's mitigation
records; the history reads the assessments the audits stored (and the stored re-assessment versions), per device and for the organisation.

Honesty rules that the tests pin:

* A record that is *accepted*, *mitigated* or *resolved* is shown with exactly that status and who/when/until; an accepted record whose expiry has
  passed is open again. A mitigated record is shown with its unmitigated level next to the level it has now.
* Candidates (a CVE version match that nobody confirmed) are listed in the register as candidates, counted apart from findings.
* A missing owner or due date is shown as missing; nothing is filled in. ``recommendedDays`` is the policy's period for the level, not a due date.
* The history has one series per origin (live, import, offline configuration); sample data is not part of it. A device that an audit did not
  list has no point in that audit (a gap, never zero), and a point says whether the device was only partly checked.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .risk_assess import compact
from .risk_inputs import mitigation_state
from .risk_model import LEVELS, instant
from .vuln_history import _origin as history_origin, _usable as history_usable
from .vuln_records import _origin as record_origin, device_asset

STATUS_LABELS = {"open": "Ochiq", "in_progress": "Bartaraf etilmoqda", "mitigated": "Himoya chorasi amalda",
                 "accepted": "Xavf qabul qilingan", "accepted_expired": "Qabul muddati tugagan (ochiq)", "resolved": "Yopilgan",
                 "false_positive": "Soxta topilma"}
LOWERED_LABEL = "Himoya chorasi bilan pasaytirilgan"
UNCHANGED_LABEL = "Himoya chorasi amalda, daraja o‘zgarmagan"
MITIGATION_STATE_LABELS = {"active": "Amalda", "expired": "Muddati o‘tgan", "revoked": "Bekor qilingan", "not_started": "Hali boshlanmagan", "invalid": "Yaroqsiz"}
ORIGIN_LABELS = {"live": "Jonli audit", "import": "Import qilingan natija", "offline_config": "Oflayn konfiguratsiya"}
OPEN_STATUSES = {"open", "in_progress", "accepted_expired"}
# A mitigated item is still an unresolved risk: it is counted by its current level next to the open ones.
UNRESOLVED_STATUSES = OPEN_STATUSES | {"mitigated"}
IN_PROGRESS = {"reviewed", "remediation", "retest"}
LEVEL_RANK = {name: index for index, name in enumerate(LEVELS)}
MAX_ROWS = 5000
MAX_POINTS = 200
COLUMNS = ("Qurilma", "IP", "Zaiflik / topilma", "Tur", "Joriy daraja", "Himoyasiz daraja", "Ustuvorlik", "Dastlabki baho", "Holat", "Mas’ul", "Muddat",
           "Kechikkan", "Tavsiya etilgan muddat (kun)", "Himoya chorasi", "Xavf qabul qilish muddati", "Ishonchlilik")


def _now(value):
    return instant(value) or datetime.now(timezone.utc)


def _status(workflow, mitigations, now):
    status = workflow.get("status") or "discovered"
    accepted = None
    if status == "risk_accepted":
        until = instant(workflow.get("riskExpiresAt"))
        accepted = {"until": workflow.get("riskExpiresAt"), "expired": until is None or until <= now, "note": workflow.get("note"),
                    "by": next((event.get("actor") for event in reversed(workflow.get("history") or []) if (event.get("changes") or {}).get("status") == "risk_accepted"), None)}
    active = [item for item in mitigations if item["state"] == "active"]
    if status == "resolved":
        return "resolved", accepted
    if status == "false_positive":
        return "false_positive", accepted
    if accepted is not None:
        return ("accepted_expired" if accepted["expired"] else "accepted"), accepted
    if active:
        return "mitigated", accepted
    return ("in_progress" if status in IN_PROGRESS else "open"), accepted


def _mitigations_of(record_id, stored, now):
    rows = []
    for item in stored:
        if isinstance(item, dict) and item.get("recordId") == record_id:
            rows.append({"id": item.get("id"), "state": mitigation_state(item, now), "description": item.get("description"), "evidenceRef": item.get("evidenceRef"),
                         "by": item.get("by"), "createdAt": item.get("createdAt"), "expiresAt": item.get("expiresAt"), "revokedAt": item.get("revokedAt"),
                         "revokedBy": item.get("revokedBy"), "revokeReason": item.get("revokeReason")})
    return sorted(rows, key=lambda row: str(row["createdAt"]), reverse=True)


def mitigations_by_record(run, stored, at) -> dict:
    """Every stored mitigation of a record of this audit, with its state at ``at``, by record id."""
    moment = _now(at)
    result = {}
    for record in run.get("vulnerabilities") or []:
        if isinstance(record, dict) and record.get("id"):
            rows = _mitigations_of(record["id"], stored, moment)
            if rows:
                result[record["id"]] = rows
    return result


def build_register(run, view, mitigations, *, now=None) -> dict:
    """The register of one stored audit. ``run`` carries the finding workflow overlay; ``view`` is ``risk_reassess.current_view`` of it (or None: the audit's own stored risk is used)."""
    moment = _now(now)
    records = [item for item in run.get("vulnerabilities") or [] if isinstance(item, dict)] if isinstance(run.get("vulnerabilities"), list) else []
    items, current = [], (view or {}).get("records") or {}
    for record in records[:MAX_ROWS]:
        risk = current.get(record["id"])
        basis = "current"
        if risk is None and isinstance(record.get("risk"), dict):
            risk, basis = compact(record["risk"]), "stored"
        workflow = record.get("workflow") if isinstance(record.get("workflow"), dict) else {}
        rows = _mitigations_of(record["id"], mitigations, moment)
        status, accepted = _status(workflow, rows, moment)
        lowered = bool(status == "mitigated" and risk and risk.get("mitigated") and risk.get("unmitigatedLevel") != risk.get("level"))
        label = (LOWERED_LABEL if lowered else UNCHANGED_LABEL) if status == "mitigated" else STATUS_LABELS[status]
        due = workflow.get("dueDate") or None
        due_at = instant(due) if due else None
        overdue = (due_at < moment) if (due_at is not None and status in OPEN_STATUSES) else (None if due and due_at is None else False)
        items.append({
            "recordId": record["id"], "assetId": record.get("assetId"), "deviceId": record.get("deviceId"), "ip": record.get("ip"), "device": record.get("device"),
            "title": record.get("title"), "issueId": record.get("issueId"), "kind": record.get("kind"), "candidateOnly": record.get("kind") == "candidate",
            "severity": record.get("severity"), "confidence": (record.get("confidence") or {}).get("level"), "confidenceLabel": (record.get("confidence") or {}).get("label"),
            "risk": ({key: risk.get(key) for key in ("level", "unmitigatedLevel", "priority", "impact", "likelihood", "provisional", "mitigated", "recommendedDays")} if risk else None),
            "riskBasis": basis if risk else None, "factors": risk.get("factors") if risk else None,
            "status": status, "statusLabel": label, "levelLowered": lowered, "workflowStatus": workflow.get("status") or "discovered",
            "owner": workflow.get("owner") or None, "ownerMissing": not workflow.get("owner"), "dueDate": due, "overdue": overdue,
            "accepted": accepted, "mitigations": rows, "workflowId": record.get("workflowId"),
            "recommendedDays": risk.get("recommendedDays") if risk else None})
    items.sort(key=lambda item: (item["status"] not in UNRESOLVED_STATUSES, -LEVEL_RANK.get((item["risk"] or {}).get("level"), -1),
                                 item["overdue"] is not True, str(item["device"] or ""), str(item["title"] or ""), item["recordId"]))
    open_items = [item for item in items if item["status"] in OPEN_STATUSES]
    unresolved = [item for item in items if item["status"] in UNRESOLVED_STATUSES]
    summary = {"total": len(items), "findings": sum(1 for item in items if not item["candidateOnly"]), "candidates": sum(1 for item in items if item["candidateOnly"]),
               "byStatus": {key: sum(1 for item in items if item["status"] == key) for key in STATUS_LABELS},
               "openByLevel": {level: sum(1 for item in unresolved if (item["risk"] or {}).get("level") == level) for level in LEVELS},
               "openUnassessed": sum(1 for item in unresolved if not item["risk"]),
               "overdue": sum(1 for item in items if item["overdue"] is True), "ownerMissing": sum(1 for item in open_items if item["ownerMissing"]),
               "provisional": sum(1 for item in items if (item["risk"] or {}).get("provisional")),
               "mitigated": sum(1 for item in items if item["status"] == "mitigated"), "mitigatedLowered": sum(1 for item in items if item["levelLowered"]),
               "accepted": sum(1 for item in items if item["status"] == "accepted")}
    return {"audit": {"auditId": run.get("auditId"), "startedAt": run.get("startedAt"), "finishedAt": run.get("finishedAt"), "resultStatus": run.get("resultStatus"),
                      "partial": bool(run.get("partial")), "origin": record_origin(run), "scope": run.get("scope")},
            "asOf": moment.isoformat(timespec="seconds").replace("+00:00", "Z"), "algorithm": (view or {}).get("algorithm"), "policyVersion": (view or {}).get("policyVersion"),
            "items": items, "summary": summary, "truncated": len(records) > MAX_ROWS,
            "note": ("Registr shu auditda topilgan yozuvlarni ko‘rsatadi. Yozuvning yo‘qligi uning tuzatilganini isbotlamaydi. "
                     "Nomzodlar tasdiqlanmagan CVE versiya mosligi, topilmalardan alohida sanaladi. Mas’ul va muddat kiritilmagan bo‘lsa, shunday ko‘rsatiladi.")}


def register_rows(register: dict) -> list:
    """Flat rows (same order as ``COLUMNS``) for the CSV/XLSX/HTML export of a register."""
    rows = []
    for item in register.get("items") or []:
        risk = item.get("risk") or {}
        active = next((row for row in item["mitigations"] if row["state"] == "active"), None)
        rows.append([item.get("device"), item.get("ip"), item.get("title"), "Nomzod (tasdiqlanmagan)" if item.get("candidateOnly") else "Topilma",
                     risk.get("level") or "baholanmagan", risk.get("unmitigatedLevel") if risk.get("mitigated") else "—", risk.get("priority") or "—",
                     "Ha" if risk.get("provisional") else "Yo‘q", item["statusLabel"], item.get("owner") or "tayinlanmagan", item.get("dueDate") or "belgilanmagan",
                     {True: "Ha", False: "Yo‘q", None: "Sana noto‘g‘ri"}[item.get("overdue")], risk.get("recommendedDays") if risk else "—",
                     (f"{active['description']} (dalil: {active['evidenceRef']}; {active['by']}; {str(active['expiresAt'])[:10]} gacha)" if active else "—"),
                     (str((item.get("accepted") or {}).get("until") or "—")[:10] if item.get("accepted") else "—"), item.get("confidenceLabel") or "—"])
    return rows


def _device_points(run):
    """Per device asset: the levels this audit stored for its findings (never recomputed)."""
    devices = {str(device.get("id")): device for device in run.get("devices") or [] if isinstance(device, dict)}
    points = {}
    for finding in run.get("findings") or []:
        if not isinstance(finding, dict) or str(finding.get("deviceId")) not in devices:
            continue
        risk = finding.get("contextRisk") if isinstance(finding.get("contextRisk"), dict) else None
        if risk is None or risk.get("level") not in LEVEL_RANK:
            continue
        asset = device_asset(devices[str(finding["deviceId"])])
        entry = points.setdefault(asset, {"counts": {level: 0 for level in LEVELS}, "provisional": False, "mitigated": 0})
        entry["counts"][risk["level"]] += 1
        entry["provisional"] = entry["provisional"] or bool(risk.get("provisional"))
        entry["mitigated"] += 1 if risk.get("mitigated") else 0
    return devices, points


def _highest(counts):
    return next((level for level in reversed(LEVELS) if counts.get(level)), None)


def build_risk_history(runs, versions_by_audit=None, *, asset_id=None, limit=MAX_POINTS) -> dict:
    """The stored risk of every usable audit, per origin, for the organisation and for each device. Sample data and neighbour captures are left out.

    ``series`` always lists the audits (the organisation's points). With ``asset_id`` only ``devices`` is narrowed to that one device; ``series`` stays
    whole, because it is what lets a client show an audit that did not list the device as a gap instead of leaving it out."""
    versions_by_audit = versions_by_audit or {}
    ordered = sorted((run for run in runs if history_usable(run)), key=lambda run: (str(run.get("startedAt") or ""), str(run.get("auditId"))))
    series = {"live": [], "import": [], "offline_config": []}
    devices = {}
    for run in ordered:
        origin = history_origin(run)
        stored = run.get("risk") if isinstance(run.get("risk"), dict) else {}
        counts = stored.get("counts") if isinstance(stored.get("counts"), dict) else None
        at = run.get("finishedAt") or run.get("startedAt")
        coverage = run.get("coverage") if isinstance(run.get("coverage"), dict) else {}
        algorithm = (stored.get("algorithm") or {}).get("id") or stored.get("version")
        versions = [{"version": item.get("version"), "at": item.get("at"), "reason": item.get("reason"), "by": item.get("by"),
                     "counts": (item.get("summary") or {}).get("counts"), "highest": (item.get("summary") or {}).get("highest"),
                     "algorithm": (item.get("algorithm") or {}).get("id")} for item in versions_by_audit.get(run.get("auditId"), [])]
        point = {"auditId": run.get("auditId"), "at": at, "origin": origin, "algorithm": algorithm, "policyVersion": stored.get("policyVersion"),
                 "counts": counts, "highest": stored.get("highest"), "provisional": stored.get("provisional"), "mitigated": stored.get("mitigated"),
                 "findings": len(run.get("findings") or []), "devices": len(run.get("devices") or []), "partial": bool(run.get("partial")) or not run.get("complete"),
                 "coverage": {key: coverage.get(key) for key in ("planned", "discovered", "checked", "limited", "unreachable")}, "reassessments": versions}
        series[origin].append(point)
        found, points = _device_points(run)
        for asset, device in ((device_asset(device), device) for device in found.values()):
            if asset_id and asset != asset_id:
                continue
            entry = points.get(asset) or {"counts": {level: 0 for level in LEVELS}, "provisional": False, "mitigated": 0}
            track = devices.setdefault(asset, {"assetId": asset, "ip": device.get("ip"), "name": device.get("name") or device.get("ip"), "origins": {"live": [], "import": [], "offline_config": []}})
            track["ip"], track["name"] = device.get("ip"), device.get("name") or device.get("ip")
            limited = device.get("status") == "limited" or device.get("responsive") is False
            track["origins"][origin].append({"auditId": run.get("auditId"), "at": at, "counts": entry["counts"], "highest": _highest(entry["counts"]),
                                             "findings": sum(entry["counts"].values()), "provisional": entry["provisional"], "mitigated": entry["mitigated"],
                                             "algorithm": algorithm, "partial": bool(limited or run.get("partial") or not run.get("complete")),
                                             "note": ("Qurilma to‘liq tekshirilmagan: topilma yo‘qligi xavfsizlikni anglatmaydi." if limited else None)})
    for name in series:
        series[name] = series[name][-limit:]
    for track in devices.values():
        for name in track["origins"]:
            track["origins"][name] = track["origins"][name][-limit:]
    items = sorted(devices.values(), key=lambda item: (str(item.get("ip")), item["assetId"]))
    return {"series": series, "devices": items, "audits": len(ordered), "excluded": {"demo": sum(1 for run in runs if isinstance(run, dict) and (run.get("demo") or run.get("source") == "demo"))},
            "note": ("Tarix saqlangan audit snapshotlaridagi baholardan olinadi, hech narsa qayta hisoblanmaydi. Nuqtalar orasidagi chiziq kuzatuvlar o‘rtasidagi taxminiy yo‘nalish emas: "
                     "audit ro‘yxatga olmagan qurilma uchun nuqta yo‘q. Baholash algoritmi nuqtalarda farq qilsa, ular to‘liq solishtirib bo‘lmaydi. "
                     "Namuna (demo) ma’lumotlar kiritilmaydi; live, import va oflayn konfiguratsiya alohida ko‘rsatiladi.")}
