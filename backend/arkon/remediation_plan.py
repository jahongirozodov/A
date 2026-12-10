"""REP-07: the remediation plan of one audit: what to fix, who is responsible, how urgent, by when, and where it stands.

The plan is a view of the risk register (``risk_register``: vulnerability records, their current assessment, the finding workflow and the mitigations)
joined with the finding's own recommendation. It stores nothing and invents nothing:

* the owner and the due date are the ones the operator entered in the finding workflow; a missing one is shown as missing and counted;
* when no due date was entered, the policy's period for the risk level (SET-14, ``remediationDays``) counted from the end of the audit is shown *as a
  suggestion*, with its source, and is never mixed up with a date somebody committed to;
* the priority is the risk engine's (P0 Kritik, P1 Yuqori, P2 O‘rta, P3 Past); an unassessed record has none;
* a CVE candidate (a version match nobody confirmed) is a "verify" task, never listed as a confirmed fix;
* a record that is resolved, accepted (with its expiry), mitigated or marked as a false positive keeps exactly that status;
* the business impact is the stored assessment's impact level and the criticality of the asset it rests on (``business_impact``); an item the risk engine did
  not assess, or whose asset has no criticality, says so and is never given a value.
"""
from __future__ import annotations

from datetime import timedelta

from .risk_model import LEVELS, instant
from .risk_register import LEVEL_RANK, OPEN_STATUSES, UNRESOLVED_STATUSES, build_register

COLUMNS = ("№", "Ustuvorlik", "Xavf darajasi", "Qurilma", "IP", "Topilma / zaiflik", "Tur", "Mas’ul", "Muddat", "Muddat manbasi", "Holat", "Kechikkan",
           "Bajariladigan qadamlar", "Ishonchlilik")
DUE_SOURCES = {"operator": "Operator belgilagan muddat", "policy": "Siyosat muddati (SET-14) bo‘yicha tavsiya", None: "Belgilanmagan"}
NO_RECOMMENDATION = "Tavsiya kiritilmagan: topilmaning dalilini ko‘rib, tuzatish usulini belgilang."


def _findings_by_id(run):
    found = {}
    for device in run.get("devices") or []:
        for item in device.get("findings") or [] if isinstance(device, dict) else []:
            if isinstance(item, dict):
                found[str(item.get("id"))] = item
    for item in run.get("findings") or []:
        if isinstance(item, dict):
            found.setdefault(str(item.get("id")), item)
    return found


def _advisories_by_id(run):
    found = {}
    for device in run.get("devices") or []:
        for item in device.get("advisories") or [] if isinstance(device, dict) else []:
            if isinstance(item, dict):
                found[str(item.get("id"))] = item
    for item in run.get("advisories") or []:
        if isinstance(item, dict):
            found.setdefault(str(item.get("id")), item)
    return found


def _steps(record, findings, advisories):
    """What to do for one record, taken from the stored finding recommendation or the candidate's fixed version; nothing is invented."""
    texts = []
    for ident in record.get("findingIds") or []:
        item = findings.get(str(ident)) or {}
        text = item.get("recommendation") or item.get("remediation")
        if isinstance(text, str) and text.strip() and text.strip() not in texts:
            texts.append(" ".join(text.split())[:600])
    if texts:
        return " ".join(texts)
    if record.get("kind") == "candidate":
        for ident in record.get("candidateIds") or []:
            item = advisories.get(str(ident)) or {}
            fixed = item.get("fixedVersion") or item.get("fixedBuild")
            advisory = item.get("vendorAdvisory")
            if fixed:
                return (f"Mahsulotni {fixed} yoki undan yangi versiyaga yangilashni rejalashtiring" + (f" (ishlab chiqaruvchi xabarnomasi: {advisory})" if advisory else "")
                        + ". Bu tasdiqlanmagan nomzod: avval versiya mosligini ishlab chiqaruvchi ma’lumoti bilan tekshiring.")
        return "Bu tasdiqlanmagan nomzod: versiya mosligini ishlab chiqaruvchi ma’lumoti va tuzatma dalili bilan tekshiring."
    return NO_RECOMMENDATION


# Public names for the report builders (the technical report lists the same steps next to each finding).
findings_by_id, advisories_by_id, steps_for = _findings_by_id, _advisories_by_id, _steps


def _level_number(value):
    """A criticality or impact given as 1..4 (a bool, 0, 7 or text is not one)."""
    return value if type(value) is int and 1 <= value <= len(LEVELS) else None


def business_impact(risk, factors) -> dict:
    """REP-02: what the item means for the business, read from the stored assessment only.

    ``level`` is the impact level of the risk assessment (the technical severity, raised to the criticality of the asset when the operator, the policy or a
    stated category default gave one); ``criticality`` is that asset criticality when the assessment really used one. A value that is not a level 1..4, a
    criticality factor that is not in the state ``used`` and a missing assessment give no level and no criticality: the text then says "baholanmagan" /
    "belgilanmagan" and the report never invents either. A category default is named as such, because it is not a confirmed value for the device."""
    risk = risk if isinstance(risk, dict) else {}
    impact = _level_number(risk.get("impact"))
    level = LEVELS[impact - 1] if impact else None
    criticality = source = None
    for factor in factors if isinstance(factors, list) else []:
        if isinstance(factor, dict) and factor.get("id") == "criticality":
            number = _level_number(factor.get("value")) or _level_number(factor.get("weight"))
            if factor.get("state") == "used" and number:
                criticality, source = LEVELS[number - 1], factor.get("source")
            break
    if level is None:
        text = "Baholanmagan: xavf bahosi saqlanmagan."
    elif criticality is not None:
        text = f"{level}. Aktivning muhimligi: {criticality}" + (" (turi bo‘yicha standart qiymat, qurilma uchun tasdiqlanmagan)." if source == "default" else ".")
    else:
        text = f"{level} (aktivning muhimligi belgilanmagan: faqat topilma jiddiyligidan olingan)."
    if level is not None and risk.get("provisional") is True:
        text += " Baho dastlabki."
    return {"level": level, "criticality": criticality, "criticalityKnown": criticality is not None, "assessed": level is not None, "text": text}


def _due(item, run, moment):
    explicit = item.get("dueDate")
    if explicit:
        at = instant(explicit)
        return explicit, "operator", at
    days = item.get("recommendedDays")
    base = instant(run.get("finishedAt") or run.get("startedAt"))
    if type(days) is int and base is not None:
        at = base + timedelta(days=days)
        return at.date().isoformat(), "policy", at
    return None, None, None


def build_plan(run, register=None, *, now=None) -> dict:
    """The plan of ``run`` (a stored audit with its workflow overlay). ``register`` is the risk register of the audit when the caller has it (it knows the mitigations)."""
    register = register if isinstance(register, dict) else build_register(run, None, [], now=now)
    moment = instant(register.get("asOf")) or instant(now)
    findings, advisories = _findings_by_id(run), _advisories_by_id(run)
    records = {record["id"]: record for record in run.get("vulnerabilities") or [] if isinstance(record, dict) and record.get("id")}
    rows = []
    for item in register.get("items") or []:
        risk = item.get("risk") or {}
        due, source, due_at = _due(item, run, moment)
        status = item["status"]
        open_item = status in OPEN_STATUSES
        overdue = (due_at < moment) if (open_item and due_at is not None and moment is not None) else (None if (open_item and due_at is None) else False)
        record = records.get(item["recordId"], item)
        rows.append({"recordId": item["recordId"], "priority": risk.get("priority") or None, "level": risk.get("level") or None, "device": item.get("device"), "ip": item.get("ip"),
                     "title": item.get("title"), "kind": "candidate" if item.get("candidateOnly") else "finding", "owner": item.get("owner"), "ownerMissing": not item.get("owner"),
                     "dueDate": due, "dueSource": source, "dueSourceLabel": DUE_SOURCES[source], "overdue": overdue, "status": status, "statusLabel": item.get("statusLabel"),
                     "workflowStatus": item.get("workflowStatus"), "steps": _steps(record, findings, advisories), "confidence": item.get("confidenceLabel"),
                     "provisional": bool(risk.get("provisional")), "recommendedDays": risk.get("recommendedDays"), "accepted": item.get("accepted"), "mitigations": item.get("mitigations") or [],
                     "businessImpact": business_impact(risk, item.get("factors"))})
    rows.sort(key=lambda row: (row["status"] not in UNRESOLVED_STATUSES, -LEVEL_RANK.get(row["level"], -1), row["overdue"] is not True, row["dueDate"] or "9999", str(row["device"] or ""),
                               str(row["title"] or ""), row["recordId"]))
    open_rows = [row for row in rows if row["status"] in OPEN_STATUSES]
    summary = {"total": len(rows), "open": len(open_rows), "findings": sum(1 for row in rows if row["kind"] == "finding"), "candidates": sum(1 for row in rows if row["kind"] == "candidate"),
               "ownerMissing": sum(1 for row in open_rows if row["ownerMissing"]), "operatorDue": sum(1 for row in open_rows if row["dueSource"] == "operator"),
               "suggestedDue": sum(1 for row in open_rows if row["dueSource"] == "policy"), "noDue": sum(1 for row in open_rows if row["dueSource"] is None),
               "overdue": sum(1 for row in rows if row["overdue"] is True),
               "byPriority": {name: sum(1 for row in open_rows if row["priority"] == name) for name in ("P0", "P1", "P2", "P3")},
               "unassessed": sum(1 for row in open_rows if not row["priority"])}
    return {"audit": register.get("audit"), "asOf": register.get("asOf"), "rows": rows, "summary": summary, "truncated": bool(register.get("truncated")),
            "note": ("Reja shu auditdagi yozuvlardan tuzilgan. Mas’ul va muddat operator kiritganidek ko‘rsatiladi; kiritilmagan bo‘lsa «tayinlanmagan» yoki «belgilanmagan» deb yoziladi. "
                     "«Siyosat muddati» — SET-14 bo‘yicha xavf darajasiga mos tavsiya etilgan muddat (audit yakunidan boshlab), operator va’dasi emas. "
                     "Nomzodlar tasdiqlanmagan CVE mosligi: ular uchun reja — tekshirish.")}


def table_rows(plan) -> list:
    """The plan as flat table rows (same order as ``COLUMNS``) for every export format."""
    rows = []
    for index, row in enumerate(plan.get("rows") or [], 1):
        rows.append([index, row["priority"] or "baholanmagan", row["level"] or "baholanmagan", row["device"], row["ip"], row["title"],
                     "Nomzod (tasdiqlanmagan)" if row["kind"] == "candidate" else "Topilma", row["owner"] or "Tayinlanmagan", row["dueDate"] or "Belgilanmagan",
                     row["dueSourceLabel"], row["statusLabel"], {True: "Ha", False: "Yo‘q", None: "Muddat yo‘q"}[row["overdue"]], row["steps"], row["confidence"] or "—"])
    return rows
