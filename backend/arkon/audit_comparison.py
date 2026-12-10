"""REP-06: the comparison of two audits: new, fixed, persisting, reappeared (and "not observed": not proven fixed).

A comparison is a view of stored audits. It keeps nothing of its own and invents nothing:

* Only comparable audits are compared. A sample (demo) audit, a neighbour-table capture, or two audits of different origin (live, import, offline
  configuration) are refused with the reason; fixture, imported and real evidence are never mixed. A different scope, a partial audit, another risk
  algorithm, policy or knowledge base are not a reason to refuse, but every such difference is stated next to the result.
* The same issue is the same *record* in both audits (device identity plus normalised issue key, see ``vuln_records``). Findings and CVE candidates are
  counted apart: a candidate is never a finding.
* ``new``: in the newer audit only and never seen in an earlier audit of the same origin. ``reappeared``: in the newer audit, not in the older one, but seen in an
  earlier audit. ``persisting``: in both.
* ``fixed``: in the older audit and not in the newer one, *and* a retest or the newer audit's own fresh evidence closed it (``vuln_history``). Absence alone is
  ``not_observed``: it is not proof (the device may not have been reached, the scope may differ, or the evidence is missing).
"""
from __future__ import annotations

from .risk_model import LEVELS
from .vuln_history import _origin as origin_of, _records, _usable, build_history
from .vuln_records import device_asset, severity_rank

CATEGORIES = ("new", "fixed", "persisting", "reappeared", "not_observed")
LABELS = {"new": "Yangi", "fixed": "Tuzatilgan", "persisting": "Saqlanib qolgan", "reappeared": "Qayta paydo bo‘lgan", "not_observed": "Kuzatilmadi (tuzatilgani isbotlanmagan)"}
ORIGIN_LABELS = {"live": "jonli audit", "import": "import qilingan natija", "offline_config": "oflayn konfiguratsiya"}
MAX_ROWS = 2000


def _text(value):
    return " ".join(str(value or "").split())


def refusal(older, newer):
    """None when the two audits can be compared, otherwise the plain reason why not."""
    for run in (older, newer):
        if not isinstance(run, dict) or not _usable(run):
            return "Namuna (demo) ma’lumotlari, qo‘shnilar jadvali nusxasi yoki yaroqsiz yozuv boshqa audit bilan taqqoslanmaydi."
    if older.get("auditId") == newer.get("auditId"):
        return "Audit o‘zi bilan taqqoslanmaydi: ikkita har xil audit tanlang."
    if origin_of(older) != origin_of(newer):
        return (f"Turli kelib chiqishdagi auditlar taqqoslanmaydi: {ORIGIN_LABELS[origin_of(older)]} va {ORIGIN_LABELS[origin_of(newer)]}. "
                "Jonli audit, import va oflayn konfiguratsiya dalili aralashtirilmaydi.")
    if str(older.get("startedAt") or "") >= str(newer.get("startedAt") or ""):
        return "Taqqoslanadigan audit tanlangan auditdan oldin boshlangan bo‘lishi kerak."
    return None


def differences(older, newer):
    """The ways in which the two audits are not alike, in plain words (an empty list means they are alike in all that is stored)."""
    notes = []
    old_scope, new_scope = _text(older.get("scope")), _text(newer.get("scope"))
    if old_scope != new_scope:
        notes.append(f"Qamrov (scope) farq qiladi: oldingi «{old_scope[:120] or '—'}», joriy «{new_scope[:120] or '—'}». Faqat ikkala auditda kuzatilgan qurilmalar bo‘yicha xulosa to‘liq ishonchli.")
    for label, run in (("Oldingi", older), ("Joriy", newer)):
        if run.get("partial") or not run.get("complete"):
            notes.append(f"{label} audit qisman yoki yakunlanmagan: topilmaslik tuzatilganini bildirmaydi.")
    old_assets = {device_asset(d) for d in older.get("devices", []) if isinstance(d, dict)}
    new_assets = {device_asset(d) for d in newer.get("devices", []) if isinstance(d, dict)}
    if old_assets - new_assets:
        notes.append(f"{len(old_assets - new_assets)} ta qurilma oldingi auditda bor, joriy auditda kuzatilmagan.")
    if new_assets - old_assets:
        notes.append(f"{len(new_assets - old_assets)} ta qurilma joriy auditda yangi kuzatilgan.")
    old_risk, new_risk = older.get("risk") if isinstance(older.get("risk"), dict) else {}, newer.get("risk") if isinstance(newer.get("risk"), dict) else {}
    old_algorithm = (old_risk.get("algorithm") or {}).get("id") or old_risk.get("version")
    new_algorithm = (new_risk.get("algorithm") or {}).get("id") or new_risk.get("version")
    if old_algorithm != new_algorithm:
        notes.append(f"Xavf baholash algoritmi farq qiladi ({old_algorithm or '—'} va {new_algorithm or '—'}): darajalar to‘g‘ridan-to‘g‘ri solishtirilmaydi.")
    old_policy, new_policy = (older.get("policyUsed") or {}).get("version", (older.get("policy") or {}).get("version")), (newer.get("policyUsed") or {}).get("version", (newer.get("policy") or {}).get("version"))
    if old_policy != new_policy:
        notes.append(f"Siyosat versiyasi farq qiladi ({old_policy or '—'} va {new_policy or '—'}).")
    old_base = (older.get("knowledgeBase") or {}).get("sequence") if isinstance(older.get("knowledgeBase"), dict) else None
    new_base = (newer.get("knowledgeBase") or {}).get("sequence") if isinstance(newer.get("knowledgeBase"), dict) else None
    if old_base != new_base:
        notes.append("CVE bazasi versiyasi farq qiladi: yangi nomzodlar baza yangilangani sababli paydo bo‘lgan bo‘lishi mumkin.")
    return notes


def _levels(run):
    risk = run.get("risk") if isinstance(run.get("risk"), dict) else {}
    counts = risk.get("counts") if isinstance(risk.get("counts"), dict) else None
    return {"auditId": run.get("auditId"), "highest": risk.get("highest"), "counts": {level: counts.get(level, 0) for level in LEVELS} if counts else None,
            "algorithm": (risk.get("algorithm") or {}).get("id") or risk.get("version"), "provisional": bool(risk.get("provisional")),
            "findings": len(run.get("findings") or []), "devices": len(run.get("devices") or [])}


def _trend(older, newer):
    before, after = _levels(older), _levels(newer)
    comparable = bool(before["counts"] and after["counts"] and before["algorithm"] == after["algorithm"])
    delta = {level: after["counts"][level] - before["counts"][level] for level in LEVELS} if comparable else None
    if not comparable:
        note = "Xavf darajalarini solishtirib bo‘lmaydi: biror auditda baho saqlanmagan yoki algoritm farq qiladi."
    elif before["provisional"] or after["provisional"]:
        note = "Baholardan biri dastlabki (qisman ma’lumotga tayanadi); farq taxminiy."
    else:
        note = "Darajalar ikkala auditda saqlangan baholardan olingan, qayta hisoblanmagan."
    return {"older": before, "newer": after, "delta": delta, "comparable": comparable, "note": note}


def _closed_between(history_item, older, newer):
    """The retest or audit that closed the record after the older audit and not later than the newer audit, if any."""
    after = str(older.get("finishedAt") or older.get("startedAt") or "")
    until = str(newer.get("finishedAt") or newer.get("startedAt") or "9999")
    for event in history_item.get("events") or []:
        if event.get("type") == "closed" and after <= str(event.get("at") or "") <= until:
            return event
    return None


def _row(category, record, older_record=None, *, reason, evidence=None, extra=None):
    new_severity = record["severity"] if category != "fixed" and category != "not_observed" else None
    old_severity = (older_record or {}).get("severity") if older_record else None
    change = None
    if older_record and category == "persisting" and new_severity and old_severity and new_severity != old_severity:
        change = "oshdi" if severity_rank(new_severity) < severity_rank(old_severity) else "kamaydi"
    workflow = record.get("workflow") if isinstance(record.get("workflow"), dict) else {}
    return {"category": category, "categoryLabel": LABELS[category], "recordId": record["id"], "assetId": record.get("assetId"), "ip": record.get("ip"), "device": record.get("device"),
            "title": record.get("title"), "issueId": record.get("issueId"), "kind": record.get("kind"), "candidateOnly": record.get("kind") == "candidate",
            "previousSeverity": old_severity if category != "new" and category != "reappeared" else None, "currentSeverity": new_severity, "severityChange": change,
            "confidence": (record.get("confidence") or {}).get("label"), "workflowStatus": workflow.get("status") or ("discovered" if category in {"new", "persisting", "reappeared"} else None),
            "owner": workflow.get("owner") or None, "reason": reason, "evidence": evidence or [], **(extra or {})}


def _evidence_refs(record):
    return [f"{src.get('label')}: {src['evidenceSha256'][:16]}" if src.get("evidenceSha256") else f"{src.get('label')} (xesh yo‘q)" for src in (record.get("sources") or [])[:3]]


def compare(older, newer, runs=None):
    """The comparison of ``older`` and ``newer`` (stored audits with their workflow overlay). ``runs`` are all stored audits, used to tell *new* from *reappeared* and to find proof of a fix."""
    reason = refusal(older, newer)
    if reason:
        raise ValueError(reason)
    origin = origin_of(newer)
    pool = [run for run in (runs or []) if isinstance(run, dict)]
    for run in (older, newer):
        if not any(item.get("auditId") == run.get("auditId") for item in pool):
            pool.append(run)
    pool = [run for run in pool if _usable(run) and origin_of(run) == origin]
    old_records = {record["id"]: record for record in _records(older)}
    new_records = {record["id"]: record for record in _records(newer)}
    earlier_runs = [run for run in pool if run.get("auditId") not in {older.get("auditId"), newer.get("auditId")} and str(run.get("startedAt") or "") < str(newer.get("startedAt") or "")]
    earlier = {}
    for run in sorted(earlier_runs, key=lambda item: str(item.get("startedAt") or "")):
        for record in _records(run):
            earlier.setdefault(record["id"], []).append(run)
    history = build_history(pool)
    history_items = {item["id"]: item for item in history["items"]}
    new_assets = {device_asset(d): d for d in newer.get("devices", []) if isinstance(d, dict)}
    rows = []
    for ident, record in new_records.items():
        if ident in old_records:
            rows.append(_row("persisting", record, old_records[ident], reason="Ikkala auditda ham aniqlangan.", evidence=_evidence_refs(record)))
        elif ident in earlier:
            seen = earlier[ident]
            rows.append(_row("reappeared", record, reason=f"Oldingi auditda yo‘q edi, lekin avval ham aniqlangan ({', '.join(run['auditId'] for run in seen[-3:])}): qayta paydo bo‘ldi.",
                             evidence=_evidence_refs(record), extra={"seenBefore": [{"auditId": run["auditId"], "at": run.get("finishedAt") or run.get("startedAt")} for run in seen[-5:]]}))
        else:
            rows.append(_row("new", record, reason="Faqat joriy auditda aniqlangan; avvalgi auditlarda uchramagan.", evidence=_evidence_refs(record)))
    for ident, record in old_records.items():
        if ident in new_records:
            continue
        proof = _closed_between(history_items.get(ident) or {}, older, newer)
        if proof is not None:
            by = "qayta tekshiruv" if proof.get("closedBy") == "retest" or proof.get("by") else "joriy auditning yangi dalili"
            rows.append(_row("fixed", record, record, reason=f"Yangi yaroqli dalil bilan yopilgan ({by}).", evidence=[f"{item.get('id') or item.get('checkId')}: {str(item.get('sha256') or item.get('evidenceSha256') or '')[:16]}"
                                                                                                                for item in (proof.get("proof") or [])[:3] if isinstance(item, dict)] or [str(proof.get("at") or "")[:19]]))
            continue
        if record["assetId"] not in new_assets:
            why = "Qurilma joriy auditda kuzatilmagan: topilmaslik tuzatilganini isbotlamaydi."
        elif newer.get("partial") or not newer.get("complete"):
            why = "Joriy audit qisman yoki yakunlanmagan: topilmaslik tuzatilganini isbotlamaydi."
        else:
            seen = history_items.get(ident)
            last = next((event for event in reversed((seen or {}).get("events") or []) if event.get("type") == "not_seen"), None)
            why = (last or {}).get("reason") or "Joriy auditda topilmadi, lekin tuzatilgani yangi dalil bilan isbotlanmagan."
        rows.append(_row("not_observed", record, record, reason=why, evidence=_evidence_refs(record)))
    rows.sort(key=lambda row: (CATEGORIES.index(row["category"]), severity_rank(row["currentSeverity"] or row["previousSeverity"]), str(row["device"] or ""), str(row["title"] or ""), row["recordId"]))
    truncated = len(rows) > MAX_ROWS
    rows = rows[:MAX_ROWS]
    counts = {name: sum(1 for row in rows if row["category"] == name and not row["candidateOnly"]) for name in CATEGORIES}
    candidate_counts = {name: sum(1 for row in rows if row["category"] == name and row["candidateOnly"]) for name in CATEGORIES}
    notes = differences(older, newer)
    if history["truncated"]:
        notes.append("Tarix juda katta: ba’zi yozuvlar uchun tuzatilganlik isboti tekshirilmadi va ular «kuzatilmadi» deb ko‘rsatildi.")
    return {"olderId": older.get("auditId"), "newerId": newer.get("auditId"), "origin": origin, "originLabel": ORIGIN_LABELS[origin],
            "older": {"auditId": older.get("auditId"), "startedAt": older.get("startedAt"), "finishedAt": older.get("finishedAt"), "scope": older.get("scope")},
            "newer": {"auditId": newer.get("auditId"), "startedAt": newer.get("startedAt"), "finishedAt": newer.get("finishedAt"), "scope": newer.get("scope")},
            "sameScope": _text(older.get("scope")) == _text(newer.get("scope")), "differences": notes, "rows": rows, "truncated": truncated,
            "counts": counts, "candidateCounts": candidate_counts, "trend": _trend(older, newer),
            "note": ("Taqqoslash saqlangan auditlardan olinadi. Topilmaslik tuzatilganini bildirmaydi: «tuzatilgan» faqat qayta tekshiruv yoki yangi yaroqli dalil bilan yopilgan yozuv. "
                     "Nomzodlar (tasdiqlanmagan CVE mosligi) topilmalardan alohida sanaladi.")}


def previous_comparable(run, runs):
    """The latest earlier audit with the same origin and the same scope (the one an executive trend may use), or None."""
    if not isinstance(run, dict) or not _usable(run):
        return None
    scope = _text(run.get("scope"))
    candidates = [other for other in runs if isinstance(other, dict) and _usable(other) and other.get("auditId") != run.get("auditId") and origin_of(other) == origin_of(run)
                  and str(other.get("startedAt") or "") < str(run.get("startedAt") or "") and _text(other.get("scope")) == scope
                  and (other.get("complete") or other.get("resultStatus") in {"complete"})]
    return max(candidates, key=lambda other: (str(other.get("startedAt") or ""), str(other.get("auditId")))) if candidates else None
