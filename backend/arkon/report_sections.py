"""REP-02, 03, 05, 06, 07, 11: the content tables of a report, built from the stored audit and from nothing else.

Every function takes the report context built by ``reports._context`` and returns ``(title, headers, rows)`` tables. Nothing here makes up a number:
a value that is not stored is shown as missing, coverage and compliance are two separate figures, a CVE candidate is always labelled as unconfirmed, and a trend
exists only when a comparable earlier audit was stored.
"""
from __future__ import annotations

import hashlib

from . import report_template, report_topology
from .topology import KIND_LABELS, KINDS, endpoint_label
from .risk_register import OPEN_STATUSES
from .remediation_plan import advisories_by_id, findings_by_id, steps_for, table_rows as plan_table_rows, COLUMNS as PLAN_COLUMNS
from .storage import canonical

MISSING = "—"
SOURCE_TEXT = {"network": "Jonli tarmoq auditi", "live": "Jonli tarmoq auditi", "import": "Import qilingan natija", "neighbor_cache": "Windows qo‘shnilar jadvali", "demo": "Namuna ma’lumot"}
OUTCOME_GROUPS = (("pass", "mos"), ("finding", "zid"), ("observed", "kuzatuv"), ("not_checked", "tekshirilmagan"), ("permission_denied", "ruxsat yo‘q"), ("error", "xato"),
                  ("unreachable", "javobsiz"), ("not_applicable", "qo‘llanilmaydi"))
_OUTCOME_ALIAS = {"compliant": "pass", "passed": "pass", "failed": "finding", "fail": "finding", "tentative": "observed"}
LEVEL_ORDER = ("Kritik", "Yuqori", "O‘rta", "Past")


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def percent_text(value, empty="hisoblanmaydi (asos bo‘ladigan son yo‘q)"):
    return f"{value}%" if isinstance(value, (int, float)) and not isinstance(value, bool) else empty


def _coverage_share(coverage):
    planned, checked = _number(coverage.get("planned")), _number(coverage.get("checked"))
    return round(100 * checked / planned, 1) if planned and checked is not None else None


def _day(value):
    return str(value)[:10] if value else MISSING


def _compliance(ctx):
    value = ctx.get("complianceResult") if isinstance(ctx.get("complianceResult"), dict) else ctx["snapshot"].get("compliance")
    return value if isinstance(value, dict) and isinstance(value.get("summary"), dict) else None


# -- REP-11: the sections no report may leave out -------------------------------------------------------------------------------------

def scope_table(ctx):
    run = ctx["snapshot"]
    configuration = run.get("configuration") if isinstance(run.get("configuration"), dict) else {}
    scope = run.get("scope")
    exclusions = configuration.get("exclusions") or run.get("exclusions")
    authorization = run.get("authorization") if isinstance(run.get("authorization"), dict) else {}
    rows = [["Audit ID", run.get("auditId") or run.get("id") or MISSING], ["Audit doirasi (scope)", scope if scope else "Saqlanmagan"],
            ["Chiqarib tashlangan manzillar", ", ".join(map(str, exclusions)) if isinstance(exclusions, list) and exclusions else ("Yo‘q" if exclusions is not None else "Saqlanmagan")],
            ["Tekshirilgan portlar", ", ".join(map(str, configuration["ports"])) if isinstance(configuration.get("ports"), list) else MISSING],
            ["Vakolat muddati (audit uchun)", _day(authorization.get("expiresAt")) if authorization else "Saqlanmagan"],
            ["Manba", SOURCE_TEXT.get(run.get("source"), run.get("source") or "Noma’lum")],
            ["Doiradan tashqari", "Topilgan boshqa tarmoqlar va yo‘naltirilgan manzillar auditga qo‘shilmagan; SCADA/ASUTP qamrovdan tashqarida."]]
    return ("Audit doirasi", ["Maydon", "Qiymat"], rows)


def coverage_table(ctx):
    coverage = ctx["coverage"] if isinstance(ctx.get("coverage"), dict) else {}
    compliance = _compliance(ctx)
    summary = compliance["summary"] if compliance else {}
    rows = [["Rejadagi manzillar", coverage.get("planned", MISSING), "Audit boshida scope bo‘yicha rejalashtirilgan manzillar soni."],
            ["Kuzatilgan qurilmalar", coverage.get("discovered", len(ctx["devices"])), "Javob bergan yoki dalili saqlangan qurilmalar."],
            ["To‘liq tekshirilgan", coverage.get("checked", MISSING), "Rejalangan nazoratlar bajarilgan qurilmalar."],
            ["Cheklangan", coverage.get("limited", MISSING), "Ruxsat yoki vosita yetishmagani uchun qisman tekshirilgan."],
            ["Javobsiz", coverage.get("unreachable", MISSING), "Javob olinmagan; xavfsiz deb baholanmaydi."],
            ["Kutilayotgan", coverage.get("pending", MISSING), "Audit yakunlanmagan bo‘lsa, hali tekshirilmagan manzillar."],
            ["Audit qamrovi (tekshirilgan / rejadagi)", percent_text(_coverage_share(coverage)), "Bu muvofiqlik emas: faqat qancha qismi tekshirilganini ko‘rsatadi."],
            ["Normativ qamrov (natijasi aniq bandlar / tatbiq etiladigan bandlar)", percent_text(summary.get("coveragePercent"), "hisoblanmaydi (tatbiq etiladigan band yo‘q)") if compliance else "Normativ katalog hisoblanmagan",
             "Natijasi noma’lum bandlar bu ulushga kirmaydi va «mos» deb sanalmaydi."],
            ["Muvofiqlik (mos bandlar / natijasi aniq bandlar)", percent_text(summary.get("compliancePercent"), "hisoblanmaydi (natijasi aniq band yo‘q)") if compliance else "Normativ katalog hisoblanmagan",
             "Qamrovdan alohida hisoblanadi; tekshirilmagan bandlar maxrajga kirmaydi, lekin yashirilmaydi."]]
    return ("Qamrov ko‘rsatkichlari", ["Ko‘rsatkich", "Qiymat", "Izoh"], rows)


_BASE_STATE_TEXT = {"fresh": "dolzarb", "stale": "ESKIRGAN", "unknown": "noma’lum"}


def knowledge_base_text(base):
    """The CVE base line of the methodology table, built only from the values the audit stored.

    A value that is absent, empty or ``None`` is left out (never printed as a word), and the internal state code is shown as plain Uzbek.
    """
    if not isinstance(base, dict) or not base:
        return "Bu auditda bilim bazasi ma’lumoti saqlanmagan"
    if base.get("state") == "absent":
        return "Bilim bazasi o‘rnatilmagan: zaifliklar (CVE) solishtirilmadi"
    sequence = base.get("sequence")
    sequence = sequence if isinstance(sequence, (int, str)) and not isinstance(sequence, bool) and str(sequence).strip() else None
    date = base.get("date") if isinstance(base.get("date"), str) and base["date"].strip() else None
    code = base.get("state")
    state = f"holat: {_BASE_STATE_TEXT.get(code, 'noma’lum') if isinstance(code, str) else 'noma’lum'}"
    if date is None and sequence is None:
        return f"Bilim bazasi sanasi va ketma-ketligi saqlanmagan · {state}"
    return " · ".join(([f"sanasi {date}"] if date else []) + ([f"ketma-ketlik {sequence}"] if sequence is not None else []) + [state])


def methodology_table(ctx):
    run = ctx["snapshot"]
    risk = run.get("risk") if isinstance(run.get("risk"), dict) else {}
    algorithm = risk.get("algorithm") if isinstance(risk.get("algorithm"), dict) else {}
    policy = run.get("policyUsed") if isinstance(run.get("policyUsed"), dict) else {}
    base = run.get("knowledgeBase") if isinstance(run.get("knowledgeBase"), dict) else {}
    compliance = _compliance(ctx)
    rows = [["Audit usuli", "Faqat o‘qish: tekshiruv qurilma sozlamasini o‘zgartirmaydi, parol tanlamaydi, ekspluatatsiya qilmaydi."],
            ["Natijalar", "Mos, zid, kuzatuv, tekshirilmagan, ruxsat yo‘q, xato, javobsiz, qo‘llanilmaydi. Noma’lum, kesilgan, yaroqsiz yoki takroriy dalil «mos» deb sanalmaydi."],
            ["CVE nomzodlari", "Versiya mosligi ishlab chiqaruvchi ma’lumoti bilan tasdiqlanmaguncha nomzod bo‘lib qoladi va topilma sifatida sanalmaydi."],
            ["Qamrov va muvofiqlik", "Ikkalasi alohida hisoblanadi: qamrov nima tekshirilganini, muvofiqlik tekshirilgan bandlarning qanchasi mosligini ko‘rsatadi."],
            ["Xavf baholash algoritmi", (str(algorithm.get("id") or risk.get("version")) + (f" (model xeshi {str(algorithm['fingerprint'])[:12]})" if algorithm.get("fingerprint") else "")) if (algorithm.get("id") or risk.get("version")) else "Saqlanmagan"],
            ["Siyosat", (f"{policy.get('name') or 'Siyosat'} · versiya {policy.get('version')}" + (f" · SHA-256 {str(policy['sha256'])[:12]}" if policy.get("sha256") else "")) if policy else "Saqlanmagan"],
            ["CVE bilim bazasi", knowledge_base_text(base)],
            ["Normativ katalog", f"versiya {compliance.get('version')}" + (f" · SHA-256 {str(compliance['sha256'])[:12]}" if compliance.get("sha256") else "") if compliance else "Hisoblanmagan"],
            ["ARKON versiyasi", run.get("applicationVersion") or "Saqlanmagan"]]
    return ("Metodologiya", ["Mavzu", "Tavsif"], rows)


def data_date_table(ctx):
    run = ctx["snapshot"]
    base = run.get("knowledgeBase") if isinstance(run.get("knowledgeBase"), dict) else {}
    age = None
    try:
        from datetime import datetime
        finished = datetime.fromisoformat(str(run.get("finishedAt") or run.get("startedAt")).replace("Z", "+00:00"))
        made = datetime.fromisoformat(str(ctx["generatedAt"]).replace("Z", "+00:00"))
        age = max(0, (made - finished).days)
    except (ValueError, TypeError):
        pass
    rows = [["Audit boshlangan", run.get("startedAt") or MISSING], ["Audit yakunlangan", run.get("finishedAt") or "Yakunlanmagan"],
            ["Ma’lumot yoshi", f"{age} kun" if age is not None else "Aniqlanmadi"], ["Hisobot yaratilgan", ctx["generatedAt"]],
            ["CVE bazasi sanasi", base.get("date") or "Saqlanmagan"],
            ["Eslatma", "Hisobot faqat audit paytida yig‘ilgan dalilni ko‘rsatadi; undan keyingi o‘zgarishlar aks etmaydi."]]
    return ("Ma’lumotlar sanasi", ["Maydon", "Qiymat"], rows)


def mandatory_tables(ctx):
    return [scope_table(ctx), coverage_table(ctx), methodology_table(ctx), data_date_table(ctx)]


# -- REP-02: the executive report -----------------------------------------------------------------------------------------------------

def _open_plan_rows(ctx, limit=None):
    rows = [row for row in (ctx.get("plan") or {}).get("rows", []) if row["status"] in OPEN_STATUSES]
    return rows[:limit] if limit else rows


UNASSESSED_IMPACT = {"level": None, "criticality": None, "criticalityKnown": False, "assessed": False, "text": "Baholanmagan: xavf bahosi saqlanmagan."}


def _impact_of(row):
    """The stored business impact of a plan row (``remediation_plan.business_impact``); a row that carries none is unassessed, never guessed."""
    value = row.get("businessImpact") if isinstance(row, dict) else None
    return value if isinstance(value, dict) and isinstance(value.get("text"), str) else UNASSESSED_IMPACT


def business_impact_text(ctx):
    """One plain sentence on the business impact of the open risks: how many were assessed, the highest impact, and for how many the asset criticality is known."""
    if ctx.get("plan") is None:
        return "Bartaraf etish rejasi hisoblanmadi: biznes ta’siri ko‘rsatilmaydi."
    rows = _open_plan_rows(ctx)
    if not rows:
        return "Ochiq xavf yozuvi yo‘q, shuning uchun biznes ta’siri baholanadigan narsa yo‘q. Bu faqat tekshirilgan qism haqida."
    assessed = [impact for impact in map(_impact_of, rows) if impact.get("assessed") is True]
    if not assessed:
        return f"Ochiq {len(rows)} ta xavfning birortasi uchun ta’sir baholanmagan: biznes ta’siri haqida xulosa berilmaydi."
    known = sum(1 for impact in assessed if impact.get("criticalityKnown") is True)
    highest = next((name for name in LEVEL_ORDER if any(impact.get("level") == name for impact in assessed)), None)
    return (f"Ochiq {len(rows)} ta xavfning {len(assessed)} tasi uchun ta’sir baholangan; eng yuqori ta’sir: {highest or 'aniqlanmadi'}. "
            f"Aktivning muhimligi {known} tasida belgilangan, {len(assessed) - known} tasida belgilanmagan (u yerda ta’sir faqat topilma jiddiyligidan olingan). "
            f"{len(rows) - len(assessed)} tasi baholanmagan.")


def executive_summary_table(ctx):
    run, coverage = ctx["snapshot"], ctx["coverage"] if isinstance(ctx.get("coverage"), dict) else {}
    risk = run.get("risk") if isinstance(run.get("risk"), dict) else {}
    compliance = _compliance(ctx)
    summary = compliance["summary"] if compliance else {}
    candidates = len(ctx["candidates"])
    counts = risk.get("counts") if isinstance(risk.get("counts"), dict) else None
    level = risk.get("highest") or "Baholanmagan"
    level_text = level + (" (dastlabki baho: ma’lumot to‘liq emas)" if risk.get("provisional") and risk.get("highest") else "")
    partial = bool(run.get("partial") or not run.get("complete"))
    share = _coverage_share(coverage)
    sentence = (f"Audit {_day(run.get('finishedAt') or run.get('startedAt'))} sanasida «{run.get('scope') or 'scope saqlanmagan'}» bo‘yicha "
                f"{'to‘liq yakunlandi' if not partial else 'qisman yoki yakunlanmasdan to‘xtatildi'}. Umumiy xavf darajasi: {level}. "
                f"{len(ctx['findings'])} ta topilma va {candidates} ta tasdiqlanmagan CVE nomzodi qayd etildi.")
    rows = [["Qisqa xulosa", sentence], ["Umumiy xavf darajasi", level_text], ["Biznes ta’siri", business_impact_text(ctx)],
            ["Topilmalar darajalar bo‘yicha", ", ".join(f"{name}: {counts.get(name, 0)}" for name in LEVEL_ORDER) if counts else "Daraja bo‘yicha taqsimot saqlanmagan"],
            ["Tasdiqlanmagan CVE nomzodlari", f"{candidates} (topilma sifatida sanalmaydi; versiya mosligi tasdiqlanishi kerak)"],
            ["Audit qamrovi", f"{coverage.get('checked', MISSING)} / {coverage.get('planned', MISSING)} qurilma tekshirilgan ({percent_text(share, 'foiz hisoblanmaydi')}); cheklangan {coverage.get('limited', MISSING)}, javobsiz {coverage.get('unreachable', MISSING)}, kutilayotgan {coverage.get('pending', MISSING)}"],
            ["Normativ muvofiqlik (qamrovdan alohida)",
             (f"{percent_text(summary.get('compliancePercent'), 'hisoblanmaydi')}: natijasi aniq {summary.get('known', 0)} ta bandning {summary.get('compliant', 0)} tasi mos; "
              f"zid {summary.get('byState', {}).get('finding', 0)}, tekshirilmagan {summary.get('byState', {}).get('not_checked', 0)}, tatbiq etilmaydi {summary.get('byState', {}).get('not_applicable', 0)}") if compliance else "Normativ katalog hisoblanmagan"],
            ["Cheklov", "Qamrov to‘liq emas: tekshirilmagan qismlar xavfsiz deb baholanmagan." if partial or (share is not None and share < 100) else "Qamrov to‘liq, lekin tekshirilmagan bandlar va noma’lum natijalar xavfsiz deb sanalmaydi."]]
    return ("Umumiy xulosa", ["Ko‘rsatkich", "Qiymat"], rows)


def top_risks_table(ctx, limit=10):
    rows, headers = [], ["№", "Daraja", "Biznes ta’siri", "Qurilma", "Nima topildi", "Ishonchlilik", "Nima qilish kerak"]
    open_rows = _open_plan_rows(ctx)
    for index, row in enumerate(open_rows[:limit], 1):
        title = str(row.get("title") or "Nomi saqlanmagan") + (" (tasdiqlanmagan nomzod)" if row.get("kind") == "candidate" else "")
        rows.append([index, row["level"] or "baholanmagan", _impact_of(row)["text"], f"{row['device'] or MISSING} ({row['ip'] or MISSING})", title, row["confidence"] or MISSING, row["steps"]])
    if not rows:
        rows = [[MISSING, MISSING, MISSING, MISSING, "Ochiq xavf yozuvi yo‘q", MISSING, "Bu faqat tekshirilgan qism haqida: qamrov bo‘shliqlari quyida alohida ko‘rsatilgan."]]
    elif len(open_rows) > limit:
        rows.append([MISSING, MISSING, MISSING, MISSING, f"Yana {len(open_rows) - limit} ta ochiq xavf bu jadvalda ko‘rsatilmagan", MISSING,
                     "To‘liq ro‘yxat chora-tadbirlar rejasida va texnik hisobotda."])
    return ("Asosiy xavflar", headers, rows)


def trend_table(ctx):
    comparison = ctx.get("comparisonResult")
    headers = ["Ko‘rsatkich", "Oldingi audit", "Joriy audit", "O‘zgarish"]
    if not isinstance(comparison, dict):
        note = ctx.get("comparisonNote") or "Taqqoslash mumkin bo‘lgan (xuddi shu turdagi va doiradagi, yakunlangan) oldingi audit saqlanmagan."
        return ("Oldingi audit bilan dinamika", ["Izoh"], [["Dinamika ko‘rsatilmaydi: " + note + " Son yoki yo‘nalish o‘ylab topilmaydi."]])
    counts = comparison["counts"]
    rows = [["Audit", f"{comparison['older']['auditId']} ({_day(comparison['older'].get('finishedAt') or comparison['older'].get('startedAt'))})",
             f"{comparison['newer']['auditId']} ({_day(comparison['newer'].get('finishedAt') or comparison['newer'].get('startedAt'))})", MISSING],
            ["Yangi topilmalar", MISSING, counts["new"], f"+{counts['new']}"], ["Tuzatilgan (qayta tekshiruv yoki yangi dalil bilan)", counts["fixed"], MISSING, f"-{counts['fixed']}"],
            ["Saqlanib qolgan", counts["persisting"], counts["persisting"], "0"], ["Qayta paydo bo‘lgan", MISSING, counts["reappeared"], f"+{counts['reappeared']}"],
            ["Kuzatilmadi (tuzatilgani isbotlanmagan)", counts["not_observed"], MISSING, MISSING]]
    trend = comparison["trend"]
    if trend["comparable"]:
        for level in LEVEL_ORDER:
            delta = trend["delta"][level]
            rows.append([f"Xavf darajasi: {level}", trend["older"]["counts"][level], trend["newer"]["counts"][level], f"{delta:+d}"])
    rows.append(["Izoh", trend["note"], "; ".join(comparison["differences"]) or "Audit sozlamalari bir xil.", MISSING])
    return ("Oldingi audit bilan dinamika", headers, rows)


def gaps_table(ctx):
    coverage = ctx["coverage"] if isinstance(ctx.get("coverage"), dict) else {}
    rows = []
    for device in ctx["devices"]:
        status = device.get("status")
        if status in {"limited", "unreachable"} or (status not in {"checked", None} and device.get("coverageReason")):
            rows.append([device.get("ip"), device.get("name"), {"limited": "Cheklangan", "unreachable": "Javobsiz"}.get(status, status), device.get("coverageReason") or "Sabab saqlanmagan"])
    pending = _number(coverage.get("pending"))
    if pending:
        rows.append([MISSING, MISSING, "Kutilayotgan", f"{pending} ta rejalangan manzil hali tekshirilmagan."])
    if not rows and (ctx["snapshot"].get("partial") or not ctx["snapshot"].get("complete")):
        rows.append([MISSING, MISSING, "Audit yakunlanmagan", "Audit to‘liq yakunlanmagan: tekshirilmagan qismlar xavfsiz deb baholanmagan."])
    if not rows:
        rows.append([MISSING, MISSING, "Bo‘shliq qayd etilmagan", "Rejalangan qurilmalarning hammasi tekshirilgan. Bu normativ bandlar yoki tekshirilmagan nazoratlar haqida xulosa emas."])
    return ("Qamrovdagi bo‘shliqlar", ["IP", "Qurilma", "Holat", "Sabab"], rows)


def executive_tables(ctx):
    return [executive_summary_table(ctx), top_risks_table(ctx), trend_table(ctx), gaps_table(ctx)]


# -- REP-03: the detailed technical report ----------------------------------------------------------------------------------------------

def _outcome_counts(device):
    counts = {key: 0 for key, _ in OUTCOME_GROUPS}
    for check in device.get("checks") or []:
        if isinstance(check, dict):
            raw = str(check.get("outcome") or check.get("status") or "not_checked")
            raw = _OUTCOME_ALIAS.get(raw, raw)
            counts[raw if raw in counts else "not_checked"] += 1
    return counts


def devices_table(ctx):
    advisories = [item for item in ctx["candidates"]]
    rows = []
    for device in ctx["devices"]:
        counts = _outcome_counts(device)
        mine = [item for item in ctx["findings"] if str(item.get("deviceId") or "") == str(device.get("id") or "") or (item.get("ip") and item.get("ip") == device.get("ip"))]
        mine_candidates = [item for item in advisories if str(item.get("deviceId") or "") == str(device.get("id") or "") or (item.get("ip") and item.get("ip") == device.get("ip"))]
        order = {name: index for index, name in enumerate(("critical", "kritik", "high", "yuqori", "medium", "o‘rta", "low", "past"))}
        highest = min((str(item.get("severity") or "").lower() for item in mine), key=lambda value: order.get(value, 99), default=None)
        mine_highest = next((item.get("severity") for item in mine if str(item.get("severity") or "").lower() == highest), None)
        rows.append([device.get("ip"), device.get("name"), device.get("type"), device.get("status") or MISSING,
                     ", ".join(f"{label} {counts[key]}" for key, label in OUTCOME_GROUPS if counts[key]) or "Nazorat natijasi saqlanmagan",
                     len(mine), len(mine_candidates), mine_highest or MISSING, device.get("coverageReason") or MISSING])
    return ("Qurilmalar bo‘yicha xulosa", ["IP", "Nomi", "Turi", "Holat", "Nazorat natijalari", "Topilmalar", "CVE nomzodlari (tasdiqlanmagan)", "Eng yuqori daraja", "Qamrov izohi"], rows)


def _record_of(finding, records):
    return next((record for record in records if finding.get("id") in (record.get("findingIds") or [])), None)


def _evidence_refs(finding, record):
    refs = []
    if record:
        for source in record.get("sources") or []:
            if isinstance(source, dict):
                refs.append(f"{source.get('label')} [{source.get('levelLabel')}]" + (f" SHA-256 {str(source['evidenceSha256'])[:16]}" if source.get("evidenceSha256") else " (xesh yo‘q)"))
    evidence = finding.get("evidence") or finding.get("proof")
    if not refs and evidence:
        refs.append("Dalil matni SHA-256 " + hashlib.sha256(canonical(evidence)).hexdigest()[:16])
    return "; ".join(refs) or "Dalil ko‘rsatilmagan"


def finding_details_table(ctx):
    run = ctx["snapshot"]
    records = [item for item in run.get("vulnerabilities") or [] if isinstance(item, dict)] if isinstance(run.get("vulnerabilities"), list) else []
    findings, advisories = findings_by_id(run), advisories_by_id(run)
    rows = []
    for item in ctx["findings"]:
        record = _record_of(item, records)
        confidence = (record or {}).get("confidence") or {}
        candidate_text = "; ".join(f"{advisories[str(ident)].get('advisoryId') or ident} (nomzod, tasdiqlanmagan)" for ident in (record or {}).get("candidateIds") or [] if str(ident) in advisories) or MISSING
        steps = steps_for(record, findings, advisories) if record else (item.get("recommendation") or item.get("remediation") or "Tavsiya kiritilmagan: topilmaning dalilini ko‘rib, tuzatish usulini belgilang.")
        rows.append([item["id"], item.get("ip") or item.get("deviceIp"), item.get("title") or item.get("name") or "Topilma", item.get("severity"),
                     confidence.get("label") or "Baholanmagan", f"{confidence.get('rule')}: {confidence.get('reason')}" if confidence.get("reason") else "Ishonchlilik sababi saqlanmagan",
                     _evidence_refs(item, record), candidate_text, steps])
    return ("Topilma tafsilotlari", ["ID", "IP", "Topilma", "Daraja", "Ishonchlilik", "Ishonchlilik sababi", "Dalil havolalari", "CVE nomzodlari", "Bartaraf etish qadamlari"], rows)


MAX_TOPOLOGY_ADDRESSES = 20
NO_LINKS_NOTE = ("Qurilmalar orasidagi ulanishlar bu auditda kuzatilmagan: ular chizilmaydi va taxmin qilinmaydi. Jadval faqat kuzatilgan qurilmalarni turi bo‘yicha guruhlaydi; "
                 "xaritaning o‘zi SVG va PNG fayl sifatida alohida eksport qilinadi.")
SOME_LINKS_NOTE = ("Dalili bor bog‘lanishlar keyingi jadvalda alohida ko‘rsatilgan; boshqa qurilmalar orasidagi ulanishlar kuzatilmagan va taxmin qilinmaydi. "
                   "Jadval kuzatilgan qurilmalarni turi bo‘yicha guruhlaydi; xaritaning o‘zi SVG va PNG fayl sifatida alohida eksport qilinadi.")
MAX_LINK_ROWS = 300


def _links_of(ctx):
    view = ctx.get("topology") if isinstance(ctx.get("topology"), dict) else None
    return (view, [link for link in view.get("links", []) if isinstance(link, dict)]) if view else (None, [])


def topology_table(ctx):
    """REP-03: what the audit observed of the network structure: the devices grouped by kind with how far each group was checked. It says in the table itself that
    no link between two devices was observed, so it is never read as a wiring plan; a link is never inferred from addresses."""
    groups = {name: [] for name in report_topology.CATEGORY_ORDER}
    for device in ctx["devices"]:
        if isinstance(device, dict):
            category = str(device.get("category") or "")
            groups[category if category in groups else "other"].append(device)
    rows = []
    for name in report_topology.CATEGORY_ORDER:
        members = sorted(groups[name], key=report_topology.ip_key)
        if not members:
            continue
        status = {key: sum(1 for item in members if item.get("status") == key) for key in ("checked", "limited", "unreachable")}
        other = len(members) - sum(status.values())
        addresses = [str(item.get("ip") or MISSING) for item in members]
        shown = ", ".join(addresses[:MAX_TOPOLOGY_ADDRESSES]) + (f" … va yana {len(addresses) - MAX_TOPOLOGY_ADDRESSES} ta" if len(addresses) > MAX_TOPOLOGY_ADDRESSES else "")
        rows.append([report_topology.CATEGORY_LABELS[name], len(members), status["checked"], status["limited"], status["unreachable"], other, shown])
    if not rows:
        rows = [["Kuzatilgan qurilma yo‘q", 0, 0, 0, 0, 0, MISSING]]
    rows.append(["Ulanishlar", MISSING, MISSING, MISSING, MISSING, MISSING, SOME_LINKS_NOTE if _links_of(ctx)[1] else NO_LINKS_NOTE])
    return ("Tarmoq tuzilishi (topologiya)", ["Guruh", "Qurilmalar", "To‘liq tekshirilgan", "Cheklangan", "Javobsiz", "Boshqa holat", "Manzillar / izoh"], rows)


def _matrix_tables(view):
    """The zone matrix of the organization's forbidden ports: one row per cell with its service, source segment, time, evidence and result. A clean answer reads «Ochiq kuzatilmadi», never «mos»."""
    matrix = view.get("matrix") if isinstance(view, dict) else None
    cells = [cell for cell in (matrix or {}).get("cells", []) if isinstance(cell, dict)]
    if not cells:
        return []
    states = {item["state"]: item["label"] for item in matrix.get("states", [])}
    rows = []
    for cell in cells[:MAX_LINK_ROWS]:
        proof = [ref for ref in cell.get("evidence", []) if isinstance(ref, dict)]
        shown = ", ".join(f"{ref.get('checkId')}:{str(ref.get('sha256') or '')[:12]}" for ref in proof[:3]) or MISSING
        rows.append([cell.get("from"), cell.get("to"), cell.get("service"), states.get(cell.get("state"), MISSING), str(cell.get("observedAt") or MISSING)[:19], shown, cell.get("reason") or MISSING])
    rows.append(["«Mos» va «Bloklangan»", MISSING, MISSING, "Berilmaydi", MISSING, MISSING, (matrix.get("compliant") or {}).get("reason", MISSING) + " " + (matrix.get("blocked") or {}).get("reason", "")])
    return [("Zonalararo matritsa (taqiqlangan portlar)", ["Manba zona", "Maqsad zona", "Xizmat", "Holat", "Kuzatuv vaqti", "Dalil (tekshiruv:SHA-256)", "Natija"], rows)]


def topology_link_tables(ctx):
    """TZ 6.1: the links the audit has evidence for, each kind apart (confirmed physical, logical, estimated, unknown) with its basis and the evidence it comes from.
    No table when there is no link: the topology table already says so. A link is never inferred from addresses."""
    view, links = _links_of(ctx)
    tables = _matrix_tables(view)
    if not links:
        return tables
    order = {kind: index for index, kind in enumerate(KINDS)}
    rows = []
    for link in sorted(links, key=lambda item: (order.get(item.get("kind"), 9), str(item.get("a")), str(item.get("b"))))[:MAX_LINK_ROWS]:
        proof = [ref for ref in link.get("evidence", []) if isinstance(ref, dict)]
        shown = ", ".join(f"{ref.get('checkId') or ref.get('source') or MISSING}:{str(ref.get('sha256') or '')[:12] or MISSING}" for ref in proof[:3]) or MISSING
        rows.append([KIND_LABELS.get(link.get("kind"), MISSING), endpoint_label(view, link.get("a")), link.get("portA") or MISSING, endpoint_label(view, link.get("b")), link.get("portB") or MISSING,
                     link.get("basisText") or MISSING, shown, SOURCE_TEXT.get(link.get("source"), link.get("source") or MISSING)])
    counts = view.get("counts", {}).get("links", {})
    summary = [[KIND_LABELS[kind], counts.get(kind, 0)] for kind in KINDS]
    tables = [("Bog‘lanishlar soni (turi bo‘yicha)", ["Tur", "Soni"], summary),
              ("Dalili bor bog‘lanishlar", ["Tur", "Qurilma A", "Port A", "Qurilma B", "Port B", "Asos", "Dalil (tekshiruv:SHA-256)", "Manba"], rows)] + tables
    if len(links) > MAX_LINK_ROWS:
        tables.append(("Bog‘lanishlar jadvali qisqartirildi", ["Izoh"], [[f"Jadvalda {MAX_LINK_ROWS} ta bog‘lanish ko‘rsatildi; qolgani audit JSON eksportida."]]))
    return tables


# -- REP-05: the compliance report ------------------------------------------------------------------------------------------------------

def _legacy_requirements(ctx):
    """An audit stored before the four-state catalogue kept only a flat list of clause results: shown as it was stored, with no state invented."""
    stored = ctx["snapshot"].get("compliance") if isinstance(ctx["snapshot"].get("compliance"), dict) else {}
    rows = [[item.get("id"), item.get("title"), item.get("documentId") or item.get("document"), item.get("status") or "not_checked", item.get("observations", 0), item.get("checkIds", []),
             item.get("reason") or item.get("notes") or "—"] for item in stored.get("requirements", []) if isinstance(item, dict)]
    return rows


def compliance_tables(ctx):
    compliance = _compliance(ctx)
    legacy = None if compliance else _legacy_requirements(ctx)
    if legacy:
        return [("Hujjatlar bo‘yicha muvofiqlik", ["Izoh"], [["Bu audit hujjatlar bo‘yicha jamlanma saqlanmasdan oldin yakunlangan: faqat band natijalari saqlangan holda ko‘rsatiladi, yangi holatlar o‘ylab topilmaydi."]]),
                ("Tashkilot talablari", ["Band ID", "Talab", "Hujjat", "Holat", "Kuzatuvlar", "Nazorat IDlari", "Izoh"], legacy)]
    if not compliance:
        return [("Hujjatlar bo‘yicha muvofiqlik", ["Izoh"], [["Normativ katalog hisoblanmagan: muvofiqlik tasdiqlanmaydi."]]),
                ("Tashkilot talablari", ["Band ID", "Hujjat", "Band", "Talab", "Holat", "Qamrov", "Sabab", "Manba", "Tekshiruvlar"],
                 [["—", "—", "—", "Tashkilot talablari kiritilmagan", "Tekshirilmagan", "—", "Talablar xaritasi bo‘lmasa normativ muvofiqlik tasdiqlanmaydi.", "—", "—"]])]
    summary = compliance["summary"]
    states = {"compliant": "Mos", "finding": "Zid", "not_checked": "Tekshirilmagan", "not_applicable": "Tatbiq etilmaydi"}
    docs = []
    for row in summary["documents"]:
        by = row["byState"]
        docs.append([row["name"], row.get("number") or MISSING, _day(row.get("date")), row.get("version") or MISSING, by["compliant"], by["finding"], by["not_checked"], by["not_applicable"],
                     percent_text(row["coveragePercent"], "hisoblanmaydi"), percent_text(row["compliancePercent"], "hisoblanmaydi")])
    by = summary["byState"]
    docs.append(["JAMI", MISSING, MISSING, f"katalog v{compliance.get('version')}", by["compliant"], by["finding"], by["not_checked"], by["not_applicable"],
                 percent_text(summary["coveragePercent"], "hisoblanmaydi"), percent_text(summary["compliancePercent"], "hisoblanmaydi")])
    documents = {item.get("id"): item for item in compliance.get("documents") or [] if isinstance(item, dict)}
    rows = []
    for item in compliance["requirements"]:
        document = documents.get(item.get("documentId", item.get("document"))) or {}
        rows.append([item.get("id"), item.get("documentName") or document.get("name") or item.get("documentId") or MISSING, item.get("clause") or MISSING, item.get("title"),
                     item.get("stateLabel") or states.get(item.get("status"), "Tekshirilmagan"),
                     "Qamrov to‘liq" if item.get("coverageComplete") else "Qamrov to‘liq emas", item.get("reason") or MISSING, item.get("originLabel") or MISSING,
                     ", ".join(item.get("checkIds") or []) or MISSING])
    return [("Hujjatlar bo‘yicha muvofiqlik", ["Hujjat", "Raqami", "Sana", "Versiya", "Mos", "Zid", "Tekshirilmagan", "Tatbiq etilmaydi", "Qamrov (natijasi aniq / tatbiq etiladigan)",
                                              "Muvofiqlik (mos / natijasi aniq)"], docs),
            ("Tashkilot talablari", ["Band ID", "Hujjat", "Band", "Talab", "Holat", "Qamrov", "Sabab", "Manba", "Tekshiruvlar"], rows)]


# -- REP-06 / REP-07: comparison and plan ------------------------------------------------------------------------------------------------

COMPARISON_COLUMNS = ["IP", "MAC", "Topilma", "O‘zgarish", "Oldingi daraja", "Joriy daraja"]


def comparison_rows(result, devices):
    """The rows of a comparison result in the shape of the report's ``comparison`` list (ip, mac, title, change, previous and current severity)."""
    macs = {str(device.get("ip")): device.get("mac") for device in devices if isinstance(device, dict)}
    return [{"ip": row["ip"], "mac": macs.get(str(row["ip"])) or None, "title": row["title"] + (" (nomzod)" if row["candidateOnly"] else ""), "change": row["category"],
             "previousSeverity": row["previousSeverity"], "currentSeverity": row["currentSeverity"], "reason": row["reason"], "categoryLabel": row["categoryLabel"],
             "evidence": row["evidence"], "confidence": row["confidence"]} for row in result["rows"]]


def comparison_tables(ctx):
    result = ctx.get("comparisonResult")
    if not isinstance(result, dict):
        return None
    counts, candidates = result["counts"], result["candidateCounts"]
    labels = {"new": "Yangi", "fixed": "Tuzatilgan", "persisting": "Saqlanib qolgan", "reappeared": "Qayta paydo bo‘lgan", "not_observed": "Kuzatilmadi (tuzatilgani isbotlanmagan)"}
    summary = [[labels[key], counts[key], candidates[key]] for key in labels]
    summary += [["Oldingi audit", f"{result['older']['auditId']} · {_day(result['older'].get('startedAt'))}", result["older"].get("scope") or MISSING],
                ["Joriy audit", f"{result['newer']['auditId']} · {_day(result['newer'].get('startedAt'))}", result["newer"].get("scope") or MISSING],
                ["Kelib chiqishi", result["originLabel"], "Faqat bir xil turdagi auditlar taqqoslanadi."]]
    summary += [["Farq", text, MISSING] for text in result["differences"]]
    detail = [[row["categoryLabel"], row["ip"], row["device"], row["title"], "Nomzod (tasdiqlanmagan)" if row["candidateOnly"] else "Topilma", row["previousSeverity"] or MISSING, row["currentSeverity"] or MISSING,
               row["severityChange"] or MISSING, row["reason"], "; ".join(row["evidence"]) or MISSING] for row in result["rows"]]
    return [("Taqqoslash xulosasi", ["Toifa", "Topilmalar", "CVE nomzodlari (tasdiqlanmagan)"], summary),
            ("O‘zgarishlar ro‘yxati", ["Toifa", "IP", "Qurilma", "Yozuv", "Tur", "Oldingi daraja", "Joriy daraja", "Daraja o‘zgarishi", "Sabab", "Dalil"], detail)]


def plan_tables(ctx):
    plan = ctx.get("plan") or {"rows": []}
    summary = plan.get("summary") or {}
    rows = plan_table_rows(plan)
    lines = [["Jami yozuv", summary.get("total", 0)], ["Ochiq", summary.get("open", 0)], ["Mas’ul tayinlanmagan (ochiq)", summary.get("ownerMissing", 0)],
             ["Operator muddat belgilagan", summary.get("operatorDue", 0)], ["Faqat siyosat tavsiya qilgan muddat", summary.get("suggestedDue", 0)], ["Muddat yo‘q", summary.get("noDue", 0)],
             ["Muddati o‘tgan", summary.get("overdue", 0)], ["Eslatma", plan.get("note") or MISSING]]
    return [("Reja xulosasi", ["Ko‘rsatkich", "Qiymat"], lines), ("Bartaraf etish rejasi", list(PLAN_COLUMNS), rows)]


# The default content of each report type, in order. The operator may choose any subset of it and reorder it; the mandatory sections stay.
KIND_SECTIONS = {
    "management": ("summary", "topRisks", "trend", "gaps", "actions", "exceptions", "findings"),  # the short executive part first; the long findings table is an appendix at the end
    "technical": ("devices", "findingDetails", "assets", "topology", "findings", "checks", "actions", "candidates", "exceptions", "connections", "vulnerabilities"),
    "inventory": ("assets", "exceptions"),
    "compliance": ("complianceDocs", "requirements", "checks", "findings", "exceptions"),
    "comparison": ("comparison", "exceptions"),
    "action_plan": ("actions", "exceptions"),
    "risk_register": (),
}
for _kind, _keys in KIND_SECTIONS.items():
    assert set(_keys) <= set(report_template.CONTENT_KEYS), _kind
