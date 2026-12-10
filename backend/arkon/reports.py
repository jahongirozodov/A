"""Offline, provenance-preserving exports of recorded evidence and coverage."""
from __future__ import annotations

from collections import Counter
import copy
from datetime import datetime, timezone
import base64
import csv
import hashlib
from html import escape
import io
import json
from pathlib import Path
import re
import threading

from .configuration_evidence import DEVICE_CONFIGURATION_FORMAT, configuration_snapshot_format, is_configuration_snapshot
from . import i18n, report_masking, report_sections, report_template, report_topology
from .topology import build_topology
from .inventory_identity import normalize_mac
from .remediation_plan import build_plan
from .storage import canonical, utcnow

REPORT_TYPES = {
    "management": "Rahbariyat uchun xulosa", "technical": "Texnik audit hisoboti",
    "inventory": "Aktivlar inventarizatsiyasi", "compliance": "Tekshiruvlar va muvofiqlik",
    "comparison": "Auditlarni taqqoslash", "action_plan": "Bartaraf etish rejasi", "risk_register": "Xavf registri",
}
FORMATS = {"json", "html", "csv", "xlsx", "docx", "pdf", "svg", "png"}
_font_lock = threading.Lock()
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _plain(value):
    if value is None:
        return "—"
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)
    return _CONTROL.sub("", str(value))


def _safe_cell(value):
    value = _plain(value)
    if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value


def _language(settings, template):
    """REP-10: the language of this report: the request's choice, else the template's default, else Uzbek. An unknown code is refused by the caller, never ignored."""
    return i18n.normalise(settings.get("reportLanguage")) or i18n.normalise(template.get("defaultLanguage")) or i18n.DEFAULT


def _t(ctx, text):
    """A heading, label or fixed sentence of the report in its language (it must have an entry: the tests run with ``i18n.STRICT``)."""
    lang = ctx.get("lang", i18n.DEFAULT)
    return text if lang == i18n.DEFAULT else i18n.tr(text, lang, misses=ctx.get("misses"), required=True)


def _data_t(ctx, value):
    """Text carried from the stored audit (titles, reasons, recommendations): translated when the catalogue knows it, otherwise shown as stored and counted."""
    lang = ctx.get("lang", i18n.DEFAULT)
    return value if lang == i18n.DEFAULT or not isinstance(value, str) else i18n.tr(value, lang, misses=ctx.get("misses"))


def _localize_tables(ctx, tables):
    if ctx.get("lang", i18n.DEFAULT) == i18n.DEFAULT:
        return tables
    return [(_t(ctx, title), [_t(ctx, header) for header in headers], [[_data_t(ctx, cell) for cell in row] for row in rows]) for title, headers, rows in tables]


def _findings(snapshot):
    results = {}
    entries = []
    for device in snapshot.get("devices", []):
        for finding in device.get("findings", []):
            if isinstance(finding, dict):
                entries.append({"ip": device.get("ip"), "deviceId": device.get("id"), **finding})
    entries.extend(snapshot.get("findings", []))
    workflow = snapshot.get("findingWorkflow", {})
    for item in entries:
        if not isinstance(item, dict):
            continue
        ident = str(item.get("id") or item.get("findingId") or hashlib.sha256(canonical(item)).hexdigest()[:20])
        value = {**item, "id": ident}
        if isinstance(workflow, dict) and isinstance(workflow.get(ident), dict):
            value["workflow"] = workflow[ident]
        results[ident] = value
    return list(results.values())


def _comparison_index(devices, findings):
    devices_by_id = {str(device["id"]): device for device in devices if isinstance(device, dict) and device.get("id")}
    index = {}
    for item in findings:
        device_id = str(item.get("deviceId") or "")
        device = devices_by_id.get(device_id, {})
        address = str(item.get("ip") or item.get("deviceIp") or device.get("ip") or device_id)
        mac = normalize_mac(device.get("mac")) or ""
        rule = str(item.get("ruleId") or item.get("checkId") or item.get("title") or item.get("name") or "")
        index[address, mac, rule, str(item.get("port") or ""), str(item.get("protocol") or "tcp")] = item
    return index


def _plan_for(snapshot, settings):
    """The remediation plan (REP-07) of the audit: the one the caller computed with the operator's records, otherwise one from the snapshot alone."""
    plan = settings.get("plan")
    if isinstance(plan, dict):
        return plan, None
    register = settings.get("riskRegister") if isinstance(settings.get("riskRegister"), dict) else snapshot.get("riskRegister") if isinstance(snapshot.get("riskRegister"), dict) else None
    try:
        return build_plan(snapshot, register), None
    except (KeyError, TypeError, ValueError, AttributeError):
        return None, "Bartaraf etish rejasi hisoblanmadi: audit yozuvlari reja uchun yetarli yoki yaroqli emas. Reja jadvali bo‘sh qoldirildi."


def _section_keys(kind, settings, template):
    """The content sections of this report in order (REP-11): the operator's choice, else the template's preferred order over the type's defaults. Mandatory ones are never listed here."""
    forbidden = [item for item in settings.get("exclude") or [] if item in report_template.MANDATORY_KEYS]
    if forbidden:
        raise ValueError("Majburiy bo‘limni yashirib bo‘lmaydi: " + ", ".join(report_template.MANDATORY_LABELS[item] for item in forbidden) + ".")
    unknown = [item for item in settings.get("exclude") or [] if item not in report_template.CONTENT_KEYS]
    requested = settings.get("sections")
    if requested is not None:
        if not isinstance(requested, list) or any(not isinstance(item, str) for item in requested):
            raise ValueError("Bo‘limlar ro‘yxati matnlardan iborat bo‘lishi kerak.")
        unknown += [item for item in requested if item not in report_template.CONTENT_KEYS and item not in report_template.MANDATORY_KEYS]
    if unknown:
        raise ValueError("Noma’lum bo‘lim: " + ", ".join(sorted(set(map(str, unknown)))[:5]) + ".")
    default = list(report_sections.KIND_SECTIONS[kind])
    if requested is not None:
        keys = [item for item in dict.fromkeys(requested) if item in report_template.CONTENT_KEYS]
    else:
        preferred = template.get("sectionOrder") or []
        keys = sorted(default, key=lambda item: (preferred.index(item) if item in preferred else len(preferred), default.index(item)))
    return [item for item in keys if item not in set(settings.get("exclude") or [])]


def _context(snapshot, settings):
    if not isinstance(snapshot, dict):
        raise ValueError("Hisobot uchun audit snapshot’i kerak.")
    kind = settings.get("reportType", "technical")
    if kind not in REPORT_TYPES:
        raise ValueError("Hisobot turi qo‘llanmaydi.")
    template = report_template.effective(settings.get("reportTemplate"))
    section_keys = _section_keys(kind, settings, template)
    raw = copy.deepcopy({key: value for key, value in snapshot.items() if key not in {"findingWorkflow", "snapshotIntegrity", "persistenceWarning", "comparison", "riskRegister"}})
    for finding in raw.get("findings", []):
        if isinstance(finding, dict):
            for overlay_key in ("workflow", "exception", "exceptionExpired"):  # records laid over the stored audit when it is read; not part of its snapshot hash
                finding.pop(overlay_key, None)
    for device in raw.get("devices", []):
        for finding in device.get("findings", []) if isinstance(device, dict) else []:
            if isinstance(finding, dict):
                for overlay_key in ("workflow", "exception", "exceptionExpired"):
                    finding.pop(overlay_key, None)
    digest = hashlib.sha256(canonical(raw)).hexdigest()
    report_data_digest = hashlib.sha256(canonical(snapshot)).hexdigest()
    persisted_digest = snapshot.get("snapshotIntegrity", {}).get("sha256")
    plan, plan_note = _plan_for(snapshot, settings) if kind in {"management", "technical", "action_plan"} or "actions" in section_keys or "topRisks" in section_keys else (None, None)
    baseline = settings.get("comparison") or settings.get("baseline")
    if isinstance(baseline, dict) and isinstance(baseline.get("snapshot"), dict):
        baseline = baseline["snapshot"]
    # REP-17: credentials are scrubbed and, when asked, IPs / device names / account names are replaced in everything the report is built from. The hashes stay those of the real audit.
    masked, masking = report_masking.apply({"topology": _topology_of(snapshot), "snapshot": snapshot, "baseline": baseline if isinstance(baseline, dict) and "devices" in baseline else None, "plan": plan,
                                            "comparisonResult": settings.get("comparisonResult") if isinstance(settings.get("comparisonResult"), dict) else None,
                                            "complianceResult": settings.get("complianceResult") if isinstance(settings.get("complianceResult"), dict) else None,
                                            "exceptions": settings.get("exceptions") if isinstance(settings.get("exceptions"), list) else None},
                                           settings.get("masking") if isinstance(settings.get("masking"), dict) else template.get("masking"))
    masked_digest = hashlib.sha256(canonical(masked["snapshot"])).hexdigest() if any(masking[key] for key in ("ip", "hostname", "username")) else None
    snapshot, plan, baseline = masked["snapshot"], masked["plan"], masked["baseline"] if masked["baseline"] is not None else (baseline if isinstance(baseline, dict) else None)
    devices = [device for device in snapshot.get("devices", []) if isinstance(device, dict)]
    findings = _findings(snapshot)
    checks = []
    for device in devices:
        for check in device.get("checks", []):
            if isinstance(check, dict):
                checks.append({"ip": device.get("ip"), "deviceId": device.get("id"), **check})
    checks.extend(check for check in snapshot.get("checks", []) if isinstance(check, dict))
    limitations = list(snapshot.get("limitations", []))
    if persisted_digest and persisted_digest != digest:
        limitations.append("Hisobotga berilgan snapshot ma’lumotlari saqlangan snapshot xeshi bilan mos emas; eksport ma’lumotlari alohida xeshlangan.")
    if snapshot.get("source") == "import":
        limitations.append("Import ma’lumotlari real vaqt auditi bilan tasdiqlanmagan; checked=0 muvofiqlik isboti emas.")
    if snapshot.get("demo") or snapshot.get("source") == "demo":
        limitations.append("NAMUNA MA’LUMOTLARI — real tarmoq auditi emas.")
    if snapshot.get("partial") or not snapshot.get("complete"):
        limitations.append("Bu qisman/yakunlanmagan audit. Tekshirilmagan qismlar xavfsiz deb baholanmaydi.")
    candidates = [item for item in snapshot.get("advisories", []) if isinstance(item, dict) and
                  item.get("source") in ("offline_knowledge", "nuclei") and item.get("matchStatus") == "candidate"]
    if kind == "technical" and candidates:
        limitations.append("CVE nomzodining versiya mosligini ishlab chiqaruvchi va patch dalili bilan tasdiqlash kerak.")
        if any(item.get("scores") for item in candidates):
            limitations.append("KEV va EPSS faqat CVE nomzodini ko‘rib chiqish tartibini belgilaydi; nomzodni tasdiqlangan topilmaga aylantirmaydi. Har bir ball o‘z manbasi va sanasi bilan ko‘rsatilgan.")
    base = snapshot.get("knowledgeBase") if isinstance(snapshot.get("knowledgeBase"), dict) else None
    if base and (base.get("state") in {"stale", "unknown"} or (base.get("state") == "absent" and kind == "technical")):
        limitations.append(base.get("text") or "CVE bazasi holati noma’lum.")
    if kind == "technical" and isinstance(snapshot.get("vulnerabilities"), list) and snapshot["vulnerabilities"]:
        limitations.append("Ishonchlilik darajasi (tasdiqlangan, yuqori ehtimolli, taxminiy, tekshirib bo‘lmadi, soxta topilma) har bir yozuvda qoidasi va sababi bilan ko‘rsatilgan; "
                           "faqat versiya mosligi hech qachon «taxminiy»dan yuqori bo‘lmaydi.")
    if kind == "technical" and any(isinstance(device.get("connections"), list) and device["connections"] for device in devices):
        limitations.append("Hisob vakolati darajasi (to‘liq, cheklangan, noma’lum) faqat bajarilgan faqat-o‘qish tekshiruvlari natijasidan olinadi; ARKON huquqni oshirishga urinmaydi va "
                           "«to‘liq» hisobning boshqa huquqlari tasdiqlangani degani emas. Ulanish sababi aniqlanmagan bo‘lsa, «Sabab aniqlanmadi» deb ko‘rsatiladi.")
    if kind == "risk_register":
        register = snapshot.get("riskRegister") if isinstance(snapshot.get("riskRegister"), dict) else {}
        limitations.append(register.get("note") or "Xavf registri hisobot so‘rovida berilmagan.")
        limitations.append("Joriy daraja operator yozuvlari (muhimlik, ochiqlik, himoya choralari) hisobot yaratilgan paytdagi holatida qo‘llangan; audit snapshot’idagi baho o‘zgarmagan. "
                           "Noma’lum omil xavfni pasaytirmaydi; faqat yaroqli, muddati o‘tmagan himoya chorasi pasaytiradi.")
    limitations.extend([
        "Ochiq port yoki banner o‘zi zaiflik isboti emas; topilmaning dalili va tekshirish natijasini o‘qing.",
        "Muvofiqlik faqat bajarilgan nazoratlar bo‘yicha ko‘rsatiladi; tekshirilmagan yoki huquq yetishmagan holatlar pass emas.",
        ("Topologiya auditor kuzatuvi, qayd etilgan manzillar va dalili bor bog‘lanishlarni ko‘rsatadi; fizik ulanish faqat ikkala qurilma bir-birini LLDP yoki CDP orqali e’lon qilganda tasdiqlangan hisoblanadi."
         if (masked.get("topology") or {}).get("links") else "Topologiya auditor kuzatuvi va qayd etilgan manzillarni ko‘rsatadi; fizik ulanishlar aniqlangan deb olinmaydi."),
    ])
    if plan_note:
        limitations.append(plan_note)
    if plan is not None and ("actions" in section_keys or "topRisks" in section_keys):
        limitations.append("Bartaraf etish rejasidagi muddat operator kiritganidek ko‘rsatiladi; «siyosat muddati» faqat SET-14 bo‘yicha tavsiya. Mas’ul va muddat kiritilmagan yozuvlar shunday deb belgilangan.")
    limitations.extend(report_masking.describe(masking))
    signing = settings.get("signing") if isinstance(settings.get("signing"), dict) else {}
    limitations.append("Elektron imzo: bu hisobot mahalliy imzo kaliti bilan imzolanadi (hisobot bilan birga beriladigan yaxlitlik ko‘rsatmasida imzo bor). Imzo sertifikat emas: faqat shu ARKON o‘rnatilmasi kalitini ko‘rsatadi."
                       if signing.get("configured") else "Elektron imzo: mahalliy imzo kaliti sozlanmagan, shu sababli hisobot IMZOLANMAGAN. SHA-256 xesh yaxlitlikni tekshiradi, muallifni isbotlamaydi.")
    limitations = list(dict.fromkeys(_plain(item) for item in limitations))
    comparison = []
    result = masked["comparisonResult"]
    if isinstance(result, dict):
        comparison = report_sections.comparison_rows(result, devices)
        limitations.append("Taqqoslashdagi «tuzatilgan» faqat qayta tekshiruv yoki yangi yaroqli dalil bilan yopilgan yozuv; topilmaslik tuzatilganini isbotlamaydi («kuzatilmadi»).")
    elif isinstance(baseline, dict) and "devices" in baseline:
        previous = _comparison_index(baseline["devices"], _findings(baseline))
        current = _comparison_index(devices, findings)
        for identity in sorted(set(previous) | set(current)):
            state = "persisting" if identity in previous and identity in current else "new" if identity in current else "not_observed"
            item = current.get(identity) or previous[identity]
            address, mac, *_ = identity
            comparison.append({"ip": address, "mac": mac or None, "title": item.get("title") or item.get("name"), "change": state,
                               "previousSeverity": previous.get(identity, {}).get("severity"), "currentSeverity": current.get(identity, {}).get("severity")})
        limitations.append("Taqqoslashdagi not_observed holati tuzatilganlikni isbotlamaydi; scope, ruxsat va qamrov farqini hisobga oling.")
    elif kind == "comparison":
        limitations.append(settings.get("comparisonNote") or "Taqqoslash uchun oldingi audit tanlanmagan; o‘zgarishlar hisoblanmadi.")
    exception_rows = None
    if isinstance(masked["exceptions"], list):
        from .finding_exceptions import report_rows
        exception_rows = report_rows(findings, masked["exceptions"], datetime.now(timezone.utc))
        if any(row["state"] == "expired" and row["findingCount"] for row in exception_rows):
            limitations.append("Muddati tugagan istisnolar endi amal qilmaydi: ularga mos topilmalar oddiy topilma sifatida hisoblanadi.")
        if any(row["applies"] and row["findingCount"] for row in exception_rows):
            limitations.append("Amaldagi istisno topilmani o‘chirmaydi va sonini kamaytirmaydi: u faqat tashkilot qarorini va muddatini ko‘rsatadi.")
    logo = settings.get("reportLogo") if isinstance(settings.get("reportLogo"), (bytes, bytearray)) and template.get("logo") else None
    confidentiality = settings.get("confidentiality") if isinstance(settings.get("confidentiality"), dict) else template.get("confidentiality") or {}
    marking = _plain(confidentiality.get("marking")).strip() if confidentiality.get("marking") else ""
    organization = _plain(template.get("organizationName") or settings.get("organization") or "Tashkilot ko‘rsatilmagan")
    requisites = [(label, _plain(template["requisites"][key])) for key, (label, _) in report_template.REQUISITES.items() if template.get("requisites", {}).get(key)]
    copy_info = settings.get("copy") if isinstance(settings.get("copy"), dict) else None
    ctx = {"snapshot": snapshot, "kind": kind, "title": REPORT_TYPES[kind], "exceptions": exception_rows,
           "organization": organization, "requisites": requisites,
           "template": template, "logo": bytes(logo) if logo else None, "logoInfo": template.get("logo") if logo else None,
           "marking": marking, "markingNotice": _plain(confidentiality.get("notice")).strip() if confidentiality.get("notice") else "",
           "masking": masking, "maskedDataSha256": masked_digest, "signing": {"configured": bool(signing.get("configured"))},
           "copy": {"id": copy_info.get("id"), "version": copy_info.get("version")} if copy_info else None,
           "generatedAt": utcnow(), "sha256": digest, "reportDataSha256": report_data_digest,
           "devices": devices, "findings": findings, "checks": checks, "candidates": candidates,
           "coverage": snapshot.get("coverage", {}), "limitations": limitations, "comparison": comparison,
           "comparisonResult": result if isinstance(result, dict) else None, "comparisonNote": settings.get("comparisonNote"),
           "plan": plan, "complianceResult": masked["complianceResult"], "sectionKeys": section_keys, "topology": masked.get("topology"),
           "baselineId": baseline.get("auditId") if isinstance(baseline, dict) else (result or {}).get("olderId") if isinstance(result, dict) else None,
           "severity": dict(Counter(str(f.get("severity") or "unknown") for f in findings))}
    if kind != "risk_register" and (settings.get("sections") is not None or settings.get("exclude")):
        chosen = [report_template.CONTENT_LABELS[item] for item in report_sections.KIND_SECTIONS[kind] if item not in section_keys]
        if chosen:  # REP-11: what the operator took out of this report's usual set is named, never silent
            ctx["limitations"].append("Operator tanlovi bo‘yicha bu bo‘limlar hisobotga kiritilmagan: " + ", ".join(chosen)
                                      + ". Ular audit ma’lumotlarida saqlanadi (JSON eksportida to‘liq). Audit doirasi, qamrov, metodologiya, ma’lumotlar sanasi va cheklovlar majburiy bo‘lim sifatida har doim hisobotda qoladi.")
    left_out = report_template.hidden_titles(template, [title for title, *_ in _all_tables(ctx)])  # SET-17: a section the template drops is named, never silent
    if left_out:
        ctx["limitations"].append(report_template.disabled_note(left_out))
    ctx["lang"], ctx["misses"] = _language(settings, template), set()
    if ctx["lang"] != i18n.DEFAULT:
        _localize_context(ctx)
    return ctx


def _localize_context(ctx):
    """REP-10: the report was built in Uzbek (the source of truth, so that every rule that looks at a heading or a number sees what it always saw); here its fixed
    texts are put into the report's language once. Headings and cells of the tables are translated when they are read (``_tables``, ``_summary``)."""
    lang = ctx["lang"]
    ctx["title"] = _t(ctx, ctx["title"])
    ctx["requisites"] = [(_t(ctx, label), value) for label, value in ctx["requisites"]]
    ctx["organization"] = i18n.tr(ctx["organization"], lang)  # only the product's own placeholder text has an entry; the organisation's name is never changed
    ctx["marking"] = i18n.tr(ctx["marking"], lang)  # the markings the product offers; an organisation's own wording has no entry and stays as typed
    ctx["markingNotice"] = i18n.tr(ctx["markingNotice"], lang)
    ctx["limitations"] = [_data_t(ctx, item) for item in ctx["limitations"]]
    _summary(ctx), _tables(ctx)  # one pass to learn which texts have no entry yet; the report then says so itself (never silently Uzbek inside a Russian report)
    if ctx["misses"]:
        ctx["limitations"].append(i18n.fallback_note(len(ctx["misses"]), lang))


def _summary(ctx):
    rows = _summary_rows(ctx)
    if ctx.get("lang", i18n.DEFAULT) == i18n.DEFAULT:
        return rows
    return [(_t(ctx, label), _data_t(ctx, value)) for label, value in rows]


def _summary_rows(ctx):
    run, coverage = ctx["snapshot"], ctx["coverage"]
    evidence_format = configuration_snapshot_format(run)
    source = run.get("source", "unknown")
    if source == "neighbor_cache":
        source = "Windows qo‘shnilar jadvali"
    elif evidence_format == DEVICE_CONFIGURATION_FORMAT:
        source = "Qurilma konfiguratsiyasi · Import"
    elif evidence_format:
        source = "Platforma konfiguratsiyasi · Import"
    imported_rows = [("Fayldagi qurilmalar", len(ctx["devices"]))] if evidence_format else []
    return [
        *_identity_rows(ctx),
        ("Tashkilot", ctx["organization"]), *ctx.get("requisites", []), *_logo_rows(ctx), ("Audit ID", run.get("auditId") or run.get("id")),
        ("Manba", source), ("Holat", run.get("resultStatus") or "unknown"),
        ("Scope", run.get("scope")), ("Boshlangan", run.get("startedAt")), ("Yakunlangan", run.get("finishedAt")),
        ("Qisman natija", "Ha" if run.get("partial") or not run.get("complete") else "Yo‘q"),
        *imported_rows,
        ("Rejadagi manzillar", coverage.get("planned", "—")), ("Kuzatilgan qurilmalar", coverage.get("discovered", len(ctx["devices"]))),
        ("Tekshirilgan", coverage.get("checked", "—")), ("Cheklangan", coverage.get("limited", "—")),
        ("Javobsiz", coverage.get("unreachable", "—")), ("Kutilayotgan", coverage.get("pending", "—")),
        ("Topilmalar", len(ctx["findings"])), ("Hisobot yaratilgan", ctx["generatedAt"]),
        ("Kontekstual risk", run.get("risk", {}).get("highest") or "Baholanmagan"),
        ("Risk dastlabki bahomi", "Ha" if run.get("risk", {}).get("provisional") else "—"),
        *_risk_rows(run),
        *_vulnerability_rows(run),
        ("Snapshot SHA-256", ctx["sha256"]), ("Hisobot ma’lumotlari SHA-256", ctx["reportDataSha256"]),
        *([("Niqoblangan ma’lumotlar SHA-256", ctx["maskedDataSha256"])] if ctx.get("maskedDataSha256") else []),
        ("Elektron imzo", "Mahalliy kalit bilan imzolanadi (imzo yaxlitlik ko‘rsatmasida)" if ctx.get("signing", {}).get("configured") else "Imzolanmagan: mahalliy imzo kaliti sozlanmagan"),
    ]


def _identity_rows(ctx):
    """The confidentiality marking (REP-17) and the copy it is (REP-16) come first in every key/value block."""
    rows = []
    if ctx.get("marking"):
        rows.append(("Maxfiylik belgisi", ctx["marking"] + (f" — {ctx['markingNotice']}" if ctx.get("markingNotice") else "")))
    if ctx.get("copy") and ctx["copy"].get("id"):
        rows.append(("Hisobot nusxasi", f"{ctx['copy']['id']} · versiya {ctx['copy']['version']}"))
    return rows


def _logo_rows(ctx):
    """A format that cannot hold a picture still says which logo the organisation uses (name and SHA-256)."""
    info = ctx.get("logoInfo")
    return [("Logotip", f"{info.get('name')} · SHA-256 {info.get('sha256')}")] if info else []


def _risk_rows(run):
    """RISK-01/16: the algorithm the stored assessment was made with (id and model fingerprint), so a report can be tied to one documented formula."""
    risk = run.get("risk") if isinstance(run.get("risk"), dict) else {}
    algorithm = risk.get("algorithm") if isinstance(risk.get("algorithm"), dict) else {}
    ident = algorithm.get("id") or risk.get("version")
    if not ident:
        return []
    text = str(ident) + (f" (model xeshi {str(algorithm['fingerprint'])[:12]})" if algorithm.get("fingerprint") else "")
    return [("Xavf algoritmi", text)]


def _register_tables(ctx):
    """RISK-14: the risk register of the audit as it stood when the report was made (current assessment, workflow, mitigations)."""
    from .risk_register import COLUMNS, MITIGATION_STATE_LABELS, ORIGIN_LABELS, STATUS_LABELS, register_rows
    register = ctx["snapshot"].get("riskRegister") if isinstance(ctx["snapshot"].get("riskRegister"), dict) else None
    if register is None:
        return [("Xavf registri", ["Izoh"], [["Registr hisoblanmadi: hisobot so‘rovida registr berilmagan."]])]
    summary = register.get("summary") or {}
    rows = [["Jami yozuv", summary.get("total", 0)], ["Topilmalar", summary.get("findings", 0)], ["Nomzodlar (tasdiqlanmagan)", summary.get("candidates", 0)]]
    rows += [[label, (summary.get("byStatus") or {}).get(key, 0)] for key, label in STATUS_LABELS.items()]
    rows += [[f"Ochiq va himoyalangan (joriy daraja): {level}", count] for level, count in (summary.get("openByLevel") or {}).items()]
    rows += [["Muddati o‘tgan", summary.get("overdue", 0)], ["Mas’ul tayinlanmagan (ochiq)", summary.get("ownerMissing", 0)], ["Dastlabki baho", summary.get("provisional", 0)]]
    mitigations = [[item.get("device"), item.get("title"), MITIGATION_STATE_LABELS.get(row.get("state"), "Noma’lum"), row.get("description"), row.get("evidenceRef"), row.get("by"), row.get("createdAt"),
                    row.get("expiresAt"), row.get("revokedAt") or "—"]
                   for item in register.get("items") or [] for row in item.get("mitigations") or []]
    audit = register.get("audit") or {}
    return [("Registr xulosasi", ["Ko‘rsatkich", "Qiymat"], [["Audit", audit.get("auditId")], ["Manba turi", ORIGIN_LABELS.get(audit.get("origin"), audit.get("origin"))], ["Baho vaqti", register.get("asOf")],
                                                           ["Algoritm", (register.get("algorithm") or {}).get("id")], *rows]),
            ("Xavf registri", list(COLUMNS), register_rows(register)),
            ("Himoya choralari", ["Qurilma", "Zaiflik", "Holat", "Tavsif", "Dalil havolasi", "Muallif", "Yaratilgan", "Amal qilish muddati", "Bekor qilingan"], mitigations)]


_STATUS_TEXT = {"connected": "Ulandi", "failed": "Ulanmadi", "not_attempted": "Urinilmadi"}
_ACCOUNT_SOURCE_TEXT = {"operator": "operator belgilagan", "username_form": "foydalanuvchi nomi shaklidan", "protocol": "protokol talabi", "evidence": "qurilma ma’lumotidan",
                        "unresolved": "aniqlanmagan"}
_OUTCOME_TEXT = {"observed": "Kuzatuv", "pass": "Talabga mos", "finding": "Talabga mos emas", "permission_denied": "Ruxsat yetarli emas", "error": "Xatolik",
                 "not_checked": "Tekshirilmagan", "unreachable": "Javob olinmadi", "not_applicable": "Qo‘llanilmaydi"}


def _connection_tables(ctx):
    """CON-02…09: how each stored account connected to each device (method, account type, environment, privilege) and why a connection failed.

    Only what the collectors stored is shown: no user name, password or key, and no invented method for a device that was never read this way."""
    rows, privileges = [], []
    for device in ctx["devices"]:
        for item in device.get("connections") or []:
            if not isinstance(item, dict):
                continue
            failure = item.get("failure") if isinstance(item.get("failure"), dict) else None
            privilege = item.get("privilege") if isinstance(item.get("privilege"), dict) else None
            environment = item.get("environment") if isinstance(item.get("environment"), dict) else None
            environment_text = "—"
            if environment:
                environment_text = (environment.get("label") or "—") + (f" · {environment['name']}" if environment.get("name") else "")
            reason = (f"{failure.get('label')}. {failure.get('cause')} Tavsiya: {failure.get('advice')}" if failure else (item.get("reason") or "—"))
            evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
            rows.append([device.get("ip"), item.get("protocol"), item.get("port"), item.get("methodLabel") or "Tanlanmadi", ", ".join(item.get("allowedMethods") or []) or "—",
                         f"{item.get('accountTypeLabel')} ({_ACCOUNT_SOURCE_TEXT.get(item.get('accountTypeSource'), 'aniqlanmagan')})", environment_text, _STATUS_TEXT.get(item.get("status"), item.get("status")),
                         privilege.get("label") if privilege else "—", reason, evidence.get("sha256") or "—"])
            for check in (privilege or {}).get("affected") or []:
                privileges.append([device.get("ip"), item.get("protocol"), privilege.get("label"), check.get("id"), check.get("title"), _OUTCOME_TEXT.get(check.get("outcome"), "Noma’lum"), check.get("reason")])
    if not rows:
        return [("Ulanish usuli va hisob vakolati", ["Izoh"], [["Bu auditda hisob bilan ulanish bajarilmagan yoki natija saqlanmagan: usul va vakolat haqida ma’lumot yo‘q."]])]
    tables = [("Ulanish usuli va hisob vakolati", ["IP", "Protokol", "Port", "Tanlangan usul", "Ruxsat etilgan usullar", "Hisob turi (manba)", "Muhit", "Holat", "Vakolat darajasi",
                                                    "Sabab va tavsiya", "Dalil SHA-256"], rows)]
    if privileges:
        tables.append(("Vakolat sabab bo‘lgan cheklovlar (ta’sirlangan tekshiruvlar)", ["IP", "Protokol", "Daraja", "Tekshiruv ID", "Tekshiruv", "Natija", "Sabab"], privileges))
    return tables


def _vulnerability_rows(run):
    """Summary rows of the CVE base date (VUL-19), the V2 confirmation (VUL-16) and the confidence of the vulnerability records (VUL-11)."""
    rows = []
    base = run.get("knowledgeBase") if isinstance(run.get("knowledgeBase"), dict) else None
    if base:
        label = {"fresh": "dolzarb", "stale": "ESKIRGAN", "absent": "bazasiz", "unknown": "noma’lum"}.get(base.get("state"), "—")
        def days(value):
            return f"{value} kun" if isinstance(value, int) and not isinstance(value, bool) else "noma’lum"
        rows.append(("CVE bazasi sanasi", f"{base.get('date') or '—'} ({label}; yoshi {days(base.get('ageDays'))}, chegara {days(base.get('staleAfterDays'))})"))
    verification = run.get("verification") if isinstance(run.get("verification"), dict) else None
    if verification:
        v2 = verification.get("v2") if isinstance(verification.get("v2"), dict) else None
        rows.append(("Tasdiqlash darajalari", ", ".join(verification.get("levels") or []) + (f" · V2 ruxsat hujjati: {v2.get('documentRef')}" if v2 else "")))
    summary = (run.get("risk") or {}).get("vulnerabilities") if isinstance(run.get("risk"), dict) else None
    if isinstance(summary, dict) and isinstance(summary.get("byConfidence"), dict):
        names = {"confirmed": "tasdiqlangan", "likely": "yuqori ehtimolli", "tentative": "taxminiy", "unverifiable": "tekshirib bo‘lmadi", "false_positive": "soxta topilma"}
        rows.append(("Zaiflik yozuvlari", f"{summary.get('total', 0)}: " + ", ".join(f"{names[key]} {value}" for key, value in summary["byConfidence"].items() if key in names)))
    return rows


def _vulnerability_tables(ctx):
    run = ctx["snapshot"]
    records = [item for item in run.get("vulnerabilities", []) if isinstance(item, dict)] if isinstance(run.get("vulnerabilities"), list) else []
    tables = []
    if records:
        rows = []
        for item in records:
            confidence = item.get("confidence") or {}
            mark = confidence.get("falsePositive") if isinstance(confidence.get("falsePositive"), dict) else None
            workflow = item.get("workflow") if isinstance(item.get("workflow"), dict) else {}
            sources = "; ".join(f"{src.get('label')} [{src.get('levelLabel')}]" + (f" SHA-256 {src['evidenceSha256'][:12]}" if src.get("evidenceSha256") else "") for src in item.get("sources", []))
            rows.append([item.get("ip"), item.get("issueId"), item.get("severity") or "Noma’lum", confidence.get("label"),
                         f"{confidence.get('rule')}: {confidence.get('reason')}", sources, item.get("merge"),
                         workflow.get("status", "discovered"), len(workflow.get("retests") or []),
                         f"{mark['reason']} ({mark.get('by')}, {str(mark.get('at', ''))[:10]})" if mark else "—"])
        tables.append(("Zaiflik yozuvlari va ishonchlilik", ["IP", "Zaiflik / tekshiruv", "Eng yuqori daraja", "Ishonchlilik", "Qoida va sabab", "Dalil manbalari",
                                                           "Birlashtirish", "Jarayon", "Qayta tekshiruv", "Soxta topilma belgisi"], rows))
        retests = [[item.get("ip"), item.get("issueId"), entry.get("id"), entry.get("at"), entry.get("by"), entry.get("label") or entry.get("outcome"), entry.get("reason"),
                    ", ".join(sha[:12] for source in entry.get("sources", []) for sha in source.get("evidenceSha256", [])) or "—", entry.get("sha256")]
                   for item in records for entry in (item.get("workflow") or {}).get("retests", [])]
        if retests:
            tables.append(("Qayta tekshiruvlar (yangi dalil)", ["IP", "Zaiflik", "Qayta tekshiruv ID", "Vaqt", "Operator", "Natija", "Sabab", "Yangi dalil SHA-256", "Yozuv SHA-256"], retests))
    view = run.get("webServices") if isinstance(run.get("webServices"), dict) else None
    if view and view.get("services"):
        rows = [[row.get("ip"), row.get("port"), row.get("scheme"), "Ha" if row.get("identified") else "Yo‘q",
                 ", ".join(f"{key} {value}" for key, value in row.get("checks", {}).items() if value) or "—",
                 f"topilma {row.get('findings', 0)}, nomzod {row.get('candidates', 0)}, tasdiqlangan {row.get('confirmed', 0)}"] for row in view["services"]]
        tables.append(("Ichki veb-xizmatlar", ["IP", "Port", "Sxema", "Aniqlangan", "WEB-* tekshiruvlar", "Zaiflik yozuvlari"], rows))
        tables.append(("Veb-xizmatlar bo‘yicha qamrab olinmagan", ["Izoh"], [[text] for text in view.get("notCovered", [])]))
    return tables


def _tables(ctx):
    """The tables of this report, without the sections the organisation's template leaves out (SET-17)."""
    tables = _all_tables(ctx)
    hidden = set(report_template.hidden_titles(ctx.get("template"), [title for title, *_ in tables]))
    return _localize_tables(ctx, [item for item in tables if item[0] not in hidden])


def _all_tables(ctx):
    """The mandatory sections (REP-11) first, then the content sections in the order chosen. Nothing in the content selection can remove a mandatory section."""
    tables = report_sections.mandatory_tables(ctx)
    if ctx["kind"] == "risk_register":
        return tables + _register_tables(ctx)
    builders = _builders(ctx)
    for key in ctx["sectionKeys"]:
        tables.extend(builders[key]())
    return tables


def _asset_table(ctx):
    assets = []
    offline = is_configuration_snapshot(ctx["snapshot"])
    for item in ctx["devices"]:
        services = ", ".join(f"{s.get('protocol', 'tcp')}/{s.get('port', '?')} {s.get('name', '')}" for s in item.get("services", []) if isinstance(s, dict))
        assets.append([item.get("ip"), item.get("name"), item.get("type"), item.get("mac"), item.get("vendor"),
                       "Oflayn dalil" if offline else item.get("status"), services or "—", item.get("coverageReason"),
                       item.get("owner"), item.get("location")])
    return ("Aktivlar", ["IP", "Nomi", "Turi", "MAC", "Ishlab chiqaruvchi", "Holat", "Servislar", "Qamrov izohi", "Mas’ul", "Joylashuv"], assets)


def _finding_rows(ctx):
    findings, actions = [], []
    for item in ctx["findings"]:
        workflow = item.get("workflow", {})
        title = item.get("title") or item.get("name") or "Topilma"
        evidence = item.get("evidence") or item.get("proof") or "Dalil ko‘rsatilmagan"
        recommendation = item.get("recommendation") or item.get("remediation") or "—"
        outcome = item.get("outcome") or item.get("status") or "unknown"
        if isinstance(item.get("exception"), dict):
            outcome = f"{outcome} · istisno {item['exception'].get('id')} ({_day(item['exception'].get('expiresAt'))} gacha)"
        elif isinstance(item.get("exceptionExpired"), dict):
            outcome = f"{outcome} · istisno muddati tugagan ({_day(item['exceptionExpired'].get('expiresAt'))}), oddiy topilma"
        findings.append([item["id"], item.get("ip") or item.get("deviceIp"), title, item.get("severity"),
                         outcome, evidence, recommendation])
        actions.append([item["id"], item.get("ip") or item.get("deviceIp"), title, item.get("severity"),
                        workflow.get("status", "discovered"), workflow.get("owner") or "Tayinlanmagan", workflow.get("dueDate"),
                        workflow.get("riskExpiresAt"), workflow.get("note"), workflow.get("evidence"), recommendation])
    return findings, actions


def _check_table(ctx):
    checks = [[item.get("ip"), item.get("id") or item.get("checkId") or item.get("key"), item.get("title") or item.get("name") or item.get("label"),
               item.get("outcome") or item.get("status") or "not_checked", item.get("reason") or item.get("message"), item.get("evidence")] for item in ctx["checks"]]
    if not checks:
        checks = [["—", "—", "Nazorat dalillari yo‘q", "not_checked", "Bajarilgan nazorat qaydlari mavjud emas; muvofiqlik tasdiqlanmaydi.", "—"]]
    return ("Nazoratlar", ["IP", "Nazorat ID", "Nazorat", "Natija", "Sabab", "Dalil"], checks)


def _legacy_comparison_table(ctx):
    comparison = [[row["ip"], row["mac"], row["title"], row["change"], row["previousSeverity"], row["currentSeverity"]] for row in ctx["comparison"]]
    return ("Taqqoslash", report_sections.COMPARISON_COLUMNS, comparison)


def _candidate_table(ctx):
    candidates = []
    for item in ctx["candidates"]:
        bounds = item.get("matchedRange")
        basis = _CANDIDATE_BASIS.get(item.get("matchBasis"), "Aniq versiya")
        if item.get("matchBasis") == "numeric_version_range" and isinstance(bounds, dict):
            lower, upper = bounds.get("minInclusive"), bounds.get("maxExclusive")
            if lower and upper:
                basis = f"≥ {lower}, < {upper}"
        if isinstance(item.get("ambiguity"), dict) and item["ambiguity"].get("text"):
            basis += ". Noaniqlik sababi: " + str(item["ambiguity"]["text"])
        if item.get("vendorAdvisory"):
            basis += f". Vendor xabarnomasi: {item['vendorAdvisory']}"
        if item.get("source") == "nuclei":
            basis += f". Nuclei shabloni: {item.get('templateId')} (ekspluatatsiya qilinmagan)"
        observed = item.get("observedVersion")
        if item.get("installedBuild"):
            observed = f"{observed} (UBR bilan {item['installedBuild']})"
        risk = item.get("candidateRisk") if isinstance(item.get("candidateRisk"), dict) else None
        candidates.append([item.get("ip"), item.get("advisoryId"), item.get("observedProduct"),
                           observed, basis, item.get("fixedVersion") or item.get("fixedBuild"),
                           _score_text(item.get("scores")),
                           f"{risk['priority']} ({risk['level']}), tasdiqlanmagan nomzod" if risk else "Hisoblanmagan",
                           item.get("knowledgeSequence")])
    return ("CVE nomzodlari", ["IP", "CVE", "Mahsulot", "Kuzatilgan versiya", "Moslik asosi",
                              "Tuzatish versiyasi", "Baholar (manba, sana)", "Ko‘rib chiqish ustuvorligi", "Paket ketma-ketligi"], candidates)


_SEVERITY_PRIORITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5, "kritik": 0, "yuqori": 1, "o‘rta": 2, "o'rta": 2, "past": 3}


def _builders(ctx):
    """Every content section of the constructor: key -> function returning the tables (lazy: only the chosen ones are built)."""
    def findings_table():
        findings, _ = _finding_rows(ctx)
        table = ("Topilmalar va dalillar", ["ID", "IP", "Topilma", "Daraja", "Natija", "Dalil", "Tavsiya"], findings)
        if ctx["kind"] == "management":  # the executive export keeps every finding; highest severity first
            table = (table[0], table[1], sorted(findings, key=lambda row: _SEVERITY_PRIORITY.get(str(row[3]).lower(), 5)))
        return [table]

    def actions():
        _, rows = _finding_rows(ctx)
        workflow = ("Topilmalar jarayoni (izoh va yopish dalili)", ["ID", "IP", "Topilma", "Daraja", "Jarayon", "Mas’ul", "Muddat", "Risk muddati", "Izoh", "Yopish dalili", "Tavsiya"], rows)
        return [*report_sections.plan_tables(ctx), workflow]

    def comparison():
        return report_sections.comparison_tables(ctx) or [_legacy_comparison_table(ctx)]

    def vulnerabilities():
        return _vulnerability_tables(ctx)

    def exceptions():
        return [_exception_table(ctx)] if ctx.get("exceptions") else []

    return {"summary": lambda: [report_sections.executive_summary_table(ctx)], "topRisks": lambda: [report_sections.top_risks_table(ctx)],
            "trend": lambda: [report_sections.trend_table(ctx)], "gaps": lambda: [report_sections.gaps_table(ctx)], "findings": findings_table,
            "devices": lambda: [report_sections.devices_table(ctx)], "findingDetails": lambda: [report_sections.finding_details_table(ctx)],
            "assets": lambda: [_asset_table(ctx)], "topology": lambda: [report_sections.topology_table(ctx), *report_sections.topology_link_tables(ctx)], "checks": lambda: [_check_table(ctx)], "actions": actions,
            "candidates": lambda: [_candidate_table(ctx)] if ctx["candidates"] else [], "connections": lambda: _connection_tables(ctx), "vulnerabilities": vulnerabilities,
            "exceptions": exceptions, "complianceDocs": lambda: report_sections.compliance_tables(ctx)[:1], "requirements": lambda: report_sections.compliance_tables(ctx)[1:],
            "comparison": comparison}


def _exception_table(ctx):
    """SET-12: every exception of the organisation with its state, and the findings of this audit it covers (active) or covered (expired)."""
    rows = []
    for item in ctx["exceptions"]:
        target = item.get("object") or {}
        rows.append([item.get("id"), target.get("checkId"), target.get("device") + (f":{target['port']}" if target.get("port") else ""), item.get("stateLabel"), item.get("owner"),
                     item.get("reason"), item.get("expiresAt"), item.get("createdBy"), item.get("revokedAt") or "—",
                     ", ".join(item.get("findingIds") or []) or "Shu auditda mos topilma yo‘q"])
    return ("Istisnolar", ["ID", "Tekshiruv", "Qurilma", "Holat", "Mas’ul", "Sabab", "Amal qilish muddati", "Kiritgan", "Bekor qilingan", "Mos topilmalar"], rows)


_CANDIDATE_BASIS = {"cpe_configuration": "NVD CPE sharti", "cpe_range_undecided": "NVD CPE sharti: versiya oralig‘i aniq solishtirilmadi",
                    "msrc_affected_product": "MSRC mahsuloti", "msrc_build_below_fix": "MSRC tuzatish buildidan past",
                    "debian_package_version": "Debian tuzatish chegarasidan past", "ubuntu_package_version": "Ubuntu tuzatish chegarasidan past",
                    "rpm_package_version": "RPM tuzatish chegarasidan past", "nuclei_template": "Nuclei shabloni javobda belgini topdi"}


def _day(value):
    return str(value)[:10] if value else "sana yo‘q"


def _score_text(scores):
    """CVSS 3.1, CVSS 4.0, KEV and EPSS of one candidate as plain text, each with its source and date; absent data is named, never zero."""
    if not isinstance(scores, dict):
        return "Baho ma’lumoti yo‘q"
    parts = []
    cvss = scores.get("cvss") if isinstance(scores.get("cvss"), dict) else {}
    if cvss.get("state") == "scored":
        for key, label in (("v31", "CVSS 3.1"), ("v40", "CVSS 4.0")):
            metric = cvss.get(key)
            if isinstance(metric, dict) and isinstance(metric.get("baseScore"), (int, float)):
                note = "; ball vektorga mos emas" if metric.get("scoreMatchesVector") is False else ""
                parts.append(f"{label}: {metric['baseScore']} ({cvss.get('source')}, {_day(cvss.get('date'))}{note})")
            else:
                parts.append(f"{label}: yozuv yo‘q")
    else:
        parts.append("CVSS: bazada yo‘q" if cvss.get("state") == "absent" else "CVSS: paketda yo‘q")
    kev = scores.get("kev") if isinstance(scores.get("kev"), dict) else {}
    if kev.get("state") == "listed":
        parts.append(f"KEV: ro‘yxatda, qo‘shilgan {kev.get('dateAdded')}, muddat {kev.get('dueDate')} ({kev.get('source')}, {_day(kev.get('date'))})")
    elif kev.get("state") == "not_listed":
        parts.append(f"KEV: ro‘yxatda yo‘q ({kev.get('source')}, {_day(kev.get('date'))})")
    else:
        parts.append("KEV: ma’lumot yo‘q")
    epss = scores.get("epss") if isinstance(scores.get("epss"), dict) else {}
    if epss.get("state") == "scored":
        stale = "; 30 kundan eski, ustuvorlikka qo‘shilmadi" if epss.get("stale") else ""
        parts.append(f"EPSS: {epss.get('score')} ({epss.get('source')} {epss.get('modelVersion')}, {_day(epss.get('modelDate'))}{stale})")
    elif epss.get("state") == "not_scored":
        parts.append(f"EPSS: bahosi yo‘q ({epss.get('source')}, {_day(epss.get('modelDate'))})")
    else:
        parts.append("EPSS: ma’lumot yo‘q")
    return "; ".join(parts)


def _html_logo(ctx):
    """The organisation's logo as an inline image (the page allows ``img-src data:`` only), or nothing when there is none."""
    if not ctx.get("logo"):
        return ""
    data = base64.b64encode(ctx["logo"]).decode("ascii")
    return f"<img class='org-logo' src='data:image/png;base64,{data}' alt='{escape(ctx['organization'])} {escape(_t(ctx, 'logotipi'))}'>"


def _html(ctx):
    def table(headers, rows):
        return "<div class='table-wrap'><table><thead><tr>" + "".join(f"<th>{escape(_plain(h))}</th>" for h in headers) + "</tr></thead><tbody>" + (
            "".join("<tr>" + "".join(f"<td>{escape(_plain(cell))}</td>" for cell in row) + "</tr>" for row in rows) or f"<tr><td colspan='{len(headers)}'>{escape(_t(ctx, 'Yozuv yo‘q.'))}</td></tr>") + "</tbody></table></div>"
    sections = "".join(f"<section><h2>{escape(title)}</h2>{table(headers, rows)}</section>" for title, headers, rows in _tables(ctx))
    summary = "".join(f"<div><dt>{escape(label)}</dt><dd>{escape(_plain(value))}</dd></div>" for label, value in _summary(ctx))
    limitations = "".join(f"<li>{escape(item)}</li>" for item in ctx["limitations"])
    banner = f"<div class='marking' role='note'>{escape(ctx['marking'])}</div>" if ctx.get("marking") else ""
    requisites = ("<p class='requisites'>" + " · ".join(f"{escape(label)}: {escape(value)}" for label, value in ctx["requisites"]) + "</p>") if ctx.get("requisites") else ""
    copy_line = f"<br>{escape(_t(ctx, 'Hisobot nusxasi'))}: {escape(str(ctx['copy']['id']))} · {escape(_t(ctx, 'versiya'))} {escape(str(ctx['copy']['version']))}" if ctx.get("copy") and ctx["copy"].get("id") else ""
    return ("<!doctype html><html lang='" + ctx["lang"] + "'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">"
            f"<title>ARKON — {escape(ctx['title'])}</title>"
            "<style>:root{color-scheme:light}*{box-sizing:border-box}body{margin:0;background:#edf0f4;color:#172b3d;font:14px/1.55 'Segoe UI',Arial,sans-serif}"
            "main{max-width:1400px;margin:32px auto;background:white;padding:42px;border:1px solid #d6dfe7}header{border-bottom:3px solid #208679;padding-bottom:24px;margin-bottom:28px}"
            "header p{margin:0;color:#536a7b}.org-logo{display:block;max-height:64px;max-width:240px;width:auto;height:auto;margin:0 0 14px}.brand{font-size:14px;font-weight:800;letter-spacing:4px;color:#28796f}h1{font-size:30px;letter-spacing:-.5px;margin:12px 0}h2{font-size:19px;margin:32px 0 12px}"
            "dl{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;margin:0}dt{font-size:11px;color:#65788a;text-transform:uppercase}dd{margin:3px 0;overflow-wrap:anywhere;font-weight:600}"
            "section{margin:20px 0}.table-wrap{overflow:auto}table{border-collapse:collapse;width:100%;font-size:12px}th{text-align:left;background:#edf3f4;color:#234655;vertical-align:top}"
            "td,th{padding:10px 9px;border:1px solid #dce3e7;white-space:pre-wrap;overflow-wrap:anywhere}td{vertical-align:top}tr:nth-child(even){background:#fafbfc}"
            ".limitations{padding:20px;background:#f4f6f8;border-left:3px solid #7d94a6}footer{margin-top:32px;font-size:11px;color:#5a7182;overflow-wrap:anywhere}"
            ".marking{text-align:center;font-weight:800;letter-spacing:3px;text-transform:uppercase;color:#7a3b00;background:#fff4dd;border:1px solid #e4b45a;padding:6px;margin:0 0 18px}"
            ".requisites{margin:8px 0 0;font-size:12px;color:#536a7b}"
            "@media print{body{background:white}main{border:0;margin:0;padding:10mm;max-width:none}thead{display:table-header-group}tr{break-inside:avoid}.table-wrap{overflow:visible}h2{break-after:avoid}}"
            "@media(max-width:700px){main{margin:0;padding:18px}dl{grid-template-columns:1fr 1fr}}</style></head><body><main>"
            f"{banner}<header>{_html_logo(ctx)}<div class='brand'>ARKON / AUDIT</div><h1>{escape(ctx['title'])}</h1><p>{escape(ctx['organization'])} · {escape(ctx['generatedAt'])}</p>{requisites}</header>"
            f"<dl>{summary}</dl>{sections}<section class='limitations'><h2>{escape(_t(ctx, 'Qamrov va cheklovlar'))}</h2><ul>{limitations}</ul></section>"
            f"<footer>{escape(_t(ctx, 'Snapshot SHA-256'))}: {ctx['sha256']}{copy_line}<br>{escape(_t(ctx, 'Hisobot qayd etilgan dalillardan yaratilgan. SHA-256 xesh raqamli imzo yoki sertifikat emas.'))}</footer>{banner}</main></body></html>").encode("utf-8")


def _csv(ctx):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    if ctx.get("marking"):
        writer.writerow([_safe_cell(ctx["marking"])])
    writer.writerow(["ARKON", _safe_cell(ctx["title"])])
    for row in _summary(ctx):
        writer.writerow([_safe_cell(cell) for cell in row])
    for title, headers, rows in _tables(ctx):
        writer.writerow([])
        writer.writerow([_safe_cell(title)])
        writer.writerow(headers)
        for row in rows:
            writer.writerow([_safe_cell(cell) for cell in row])
    writer.writerow([])
    writer.writerow([_t(ctx, "Qamrov va cheklovlar")])
    for item in ctx["limitations"]:
        writer.writerow([_safe_cell(item)])
    if ctx.get("marking"):
        writer.writerow([_safe_cell(ctx["marking"])])
    return b"\xef\xbb\xbf" + stream.getvalue().encode("utf-8")


def _xlsx(ctx):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    workbook = Workbook()
    workbook.remove(workbook.active)
    sheets = [(_t(ctx, "Xulosa"), [_t(ctx, "Maydon"), _t(ctx, "Qiymat")], _summary(ctx))] + _tables(ctx) + [(_t(ctx, "Cheklovlar"), [_t(ctx, "Qamrov va cheklovlar")], [[item] for item in ctx["limitations"]])]
    for title, headers, rows in sheets:
        sheet = workbook.create_sheet(title[:31])
        sheet.append(headers)
        for row in rows:
            sheet.append([_safe_cell(cell)[:32767] for cell in row])
        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = sheet.dimensions
        for cell in sheet[1]:
            cell.fill = PatternFill("solid", fgColor="174E53")
            cell.font = Font(name="Calibri", color="FFFFFF", bold=True)
        for index, _ in enumerate(headers, 1):
            sheet.column_dimensions[get_column_letter(index)].width = 24 if len(headers) > 2 else 42
        for row in sheet.iter_rows(min_row=2):
            for cell in row:
                cell.font = Font(name="Calibri", size=10)
                cell.alignment = Alignment(vertical="top", wrap_text=True)
                # Force string type; imported = formulas never execute in exported workbook.
                cell.data_type = "s"
        sheet.sheet_properties.pageSetUpPr.fitToPage = True
        sheet.page_setup.orientation = "landscape"
        sheet.page_setup.paperSize = sheet.PAPERSIZE_A4
        sheet.print_title_rows = "1:1"
        if ctx.get("marking"):  # REP-17: the marking is printed on every page of every sheet
            sheet.oddHeader.center.text = ctx["marking"]
            sheet.oddFooter.center.text = ctx["marking"]
    output = io.BytesIO()
    workbook.save(output)
    return output.getvalue()


def _docx(ctx):
    from docx import Document
    from docx.shared import Inches, Pt, RGBColor
    document = Document()
    normal = document.styles["Normal"]
    normal.font.name, normal.font.size = "Calibri", Pt(10)
    normal.font.color.rgb = RGBColor.from_string("17344A")
    for section in document.sections:
        section.top_margin = section.bottom_margin = Inches(.65)
        section.left_margin = section.right_margin = Inches(.65)
    if ctx.get("logo"):
        document.add_picture(io.BytesIO(ctx["logo"]), height=Inches(.6))
    if ctx.get("marking"):
        for section in document.sections:  # REP-17: the marking is in the header and the footer of every page
            section.header.paragraphs[0].text = ctx["marking"]
            section.footer.paragraphs[0].text = ctx["marking"]
        document.add_paragraph(ctx["marking"]).runs[0].bold = True
    document.add_paragraph("ARKON / AUDIT", "Subtitle")
    document.add_heading(ctx["title"], 0)
    document.add_paragraph(ctx["organization"])
    if ctx.get("requisites"):
        document.add_paragraph(" · ".join(f"{label}: {value}" for label, value in ctx["requisites"]))
    summary = document.add_table(rows=0, cols=2)
    summary.style = "Light Shading Accent 1"
    for label, value in _summary(ctx):
        cells = summary.add_row().cells
        cells[0].text, cells[1].text = label, _plain(value)
    for title, headers, rows in _tables(ctx):
        document.add_heading(title, 1)
        if not rows:
            document.add_paragraph(_t(ctx, "Yozuv yo‘q."))
            continue
        if len(headers) <= 5:
            table = document.add_table(rows=1, cols=len(headers))
            table.style = "Light Shading Accent 1"
            for cell, label in zip(table.rows[0].cells, headers):
                cell.text = label
            for row in rows:
                for cell, value in zip(table.add_row().cells, row):
                    cell.text = _plain(value)
        else:
            # Per-item blocks keep evidence readable instead of squeezing 11 columns.
            for index, row in enumerate(rows, 1):
                document.add_heading(f"{index}. {_plain(row[1] if len(row) > 1 else row[0])}", 2)
                for label, value in zip(headers, row):
                    paragraph = document.add_paragraph()
                    paragraph.add_run(label + ": ").bold = True
                    paragraph.add_run(_plain(value))
    document.add_heading(_t(ctx, "Qamrov va cheklovlar"), 1)
    for item in ctx["limitations"]:
        document.add_paragraph(item, style="List Bullet")
    document.add_paragraph(_t(ctx, "SHA-256 xesh raqamli imzo yoki sertifikat emas."))
    document.core_properties.title = ctx["title"]
    document.core_properties.author = "ARKON"
    output = io.BytesIO()
    document.save(output)
    return output.getvalue()


def _font_paths():
    project = Path(__file__).resolve().parents[2]
    candidates = [project / "assets/fonts/OpenSans-Regular.ttf", project / "assets/fonts/OpenSans-Regular.ttf",
                  Path("/usr/share/fonts/truetype/open-sans/OpenSans-Regular.ttf"),
                  Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"), Path("C:/Windows/Fonts/segoeui.ttf")]
    for regular in candidates:
        if regular.is_file():
            bold = regular.with_name(regular.name.replace("Regular", "Bold").replace("DejaVuSans.ttf", "DejaVuSans-Bold.ttf").replace("segoeui.ttf", "segoeuib.ttf"))
            return regular, bold if bold.is_file() else regular
    raise RuntimeError("PDF/PNG uchun Unicode TTF shrift topilmadi. OpenSans-Regular.ttf faylini assets/fonts ga qo‘ying.")


def _logo_size(png, max_width, max_height):
    """Width and height (in the caller's units) that fit the box and keep the logo's proportions."""
    from PIL import Image
    with Image.open(io.BytesIO(png)) as image:
        width, height = image.size
    scale = min(max_width / width, max_height / height)
    return width * scale, height * scale


def _pdf(ctx):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
    with _font_lock:
        if "ArkonText" not in pdfmetrics.getRegisteredFontNames():
            regular, bold = _font_paths()
            pdfmetrics.registerFont(TTFont("ArkonText", str(regular)))
            pdfmetrics.registerFont(TTFont("ArkonBold", str(bold)))
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ArkonBody", fontName="ArkonText", fontSize=9, leading=13, textColor=colors.HexColor("#203747"), spaceAfter=5, wordWrap="CJK"))
    styles.add(ParagraphStyle(name="ArkonTitle", fontName="ArkonBold", fontSize=23, leading=29, textColor=colors.HexColor("#14554f"), spaceAfter=16))
    styles.add(ParagraphStyle(name="ArkonH2", fontName="ArkonBold", fontSize=13, leading=17, spaceBefore=16, spaceAfter=8, keepWithNext=True))
    styles.add(ParagraphStyle(name="ArkonSmall", parent=styles["ArkonBody"], fontSize=8, leading=11))
    def paragraph(value, style="ArkonBody"):
        return Paragraph(escape(_plain(value)).replace("\n", "<br/>"), styles[style])
    output = io.BytesIO()
    document = SimpleDocTemplate(output, pagesize=A4, rightMargin=17 * mm, leftMargin=17 * mm,
                                 topMargin=19 * mm, bottomMargin=18 * mm, title=ctx["title"], author="ARKON")
    story = []
    if ctx.get("logo"):
        from reportlab.platypus import Image
        width, height = _logo_size(ctx["logo"], 55 * mm, 16 * mm)
        picture = Image(io.BytesIO(ctx["logo"]), width=width, height=height)
        picture.hAlign = "LEFT"
        story += [picture, Spacer(1, 3 * mm)]
    story += [paragraph("ARKON / AUDIT", "ArkonH2"), paragraph(ctx["title"], "ArkonTitle"), paragraph(ctx["organization"])]
    if ctx.get("requisites"):
        story.append(paragraph(" · ".join(f"{label}: {value}" for label, value in ctx["requisites"]), "ArkonSmall"))
    long_summary = [(k, _plain(v)) for k, v in _summary(ctx) if len(_plain(v)) > 1200]
    summary = [[paragraph(k, "ArkonSmall"), paragraph(_t(ctx, "Ko‘p qiymatli maydon; batafsil qiymat quyida keltirilgan.") if len(_plain(v)) > 1200 else v, "ArkonSmall")] for k, v in _summary(ctx)]
    table = Table(summary, colWidths=[50 * mm, 126 * mm], hAlign="LEFT")
    table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef4f3")),
                               ("BOX", (0, 0), (-1, -1), .4, colors.HexColor("#d1dfdf")),
                               ("INNERGRID", (0, 0), (-1, -1), .3, colors.HexColor("#d1dfdf")),
                               ("LEFTPADDING", (0, 0), (-1, -1), 7), ("TOPPADDING", (0, 0), (-1, -1), 5)]))
    story.append(table)
    for title, text in long_summary:
        story.append(paragraph(title, "ArkonH2"))
        for offset in range(0, len(text), 1800):
            story.append(paragraph(text[offset:offset + 1800]))
    for title, headers, rows in _tables(ctx):
        story.append(paragraph(title, "ArkonH2"))
        if not rows:
            story.append(paragraph(_t(ctx, "Yozuv yo‘q.")))
        for index, row in enumerate(rows, 1):
            story.append(paragraph(f"{index}. {_plain(row[1] if len(row) > 1 else row[0])}", "ArkonH2"))
            for label, value in zip(headers, row):
                text = f"{label}: {_plain(value)}"
                # Split long evidence into independent flowables to avoid oversized rows.
                for offset in range(0, len(text), 1800):
                    story.append(paragraph(text[offset:offset + 1800]))
    story.append(paragraph(_t(ctx, "Qamrov va cheklovlar"), "ArkonH2"))
    for item in ctx["limitations"]:
        story.append(paragraph("• " + item))
    story.append(Spacer(1, 4 * mm))
    story.append(paragraph(_t(ctx, "SHA-256 xesh raqamli imzo yoki sertifikat emas."), "ArkonSmall"))
    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("ArkonText", 7)
        canvas.setFillColor(colors.HexColor("#668090"))
        canvas.drawString(17 * mm, 10 * mm, "ARKON • " + str(ctx["snapshot"].get("auditId", ""))[:70] + (f" • {_t(ctx, 'nusxa')} v{ctx['copy']['version']}" if ctx.get("copy") and ctx["copy"].get("version") else ""))
        canvas.drawRightString(193 * mm, 10 * mm, str(doc.page))
        if ctx.get("marking"):  # REP-17: the marking is on every page, top and bottom
            canvas.setFont("ArkonBold", 8)
            canvas.setFillColor(colors.HexColor("#8a4a00"))
            canvas.drawCentredString(105 * mm, 289 * mm, _plain(ctx["marking"]))
            canvas.drawCentredString(105 * mm, 10 * mm, _plain(ctx["marking"]))
        canvas.restoreState()
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()


def _topology_of(snapshot):
    """The segment and link view of the audit (``topology.py``), derived from the stored evidence; None for a configuration-evidence snapshot or when it cannot be built."""
    if is_configuration_snapshot(snapshot):
        return None
    try:
        return build_topology(snapshot)
    except (TypeError, ValueError, KeyError, AttributeError, IndexError):
        return None  # the map and the table then say no link was read, exactly as before


def _topology_scene(ctx):
    scene_ctx = {**ctx, "masking": report_masking.describe(ctx["masking"])[0] if report_masking.describe(ctx["masking"]) else ""}
    if ctx.get("lang", i18n.DEFAULT) != i18n.DEFAULT:  # REP-10: the drawing's own texts (title, legend, status names, notes) are translated before they are measured
        scene_ctx["tr"] = lambda value: _data_t(ctx, value)
    scene = report_topology.build_scene(scene_ctx)
    scene["label"] = _t(ctx, "Audit kuzatuv xaritasi")
    return scene


def _svg(ctx):
    return report_topology.render_svg(_topology_scene(ctx))


def _png(ctx):
    return report_topology.render_png(_topology_scene(ctx), _font_paths())


def render_with_info(snapshot, fmt, settings=None):
    """``(content, mime, filename, info)``: the report and what a stored copy has to record about it (hashes, marking, masking, sections, versions)."""
    fmt = str(fmt).lower().lstrip(".")
    if fmt not in FORMATS:
        raise ValueError("Hisobot formati qo‘llanmaydi.")
    ctx = _context(snapshot, settings or {})
    if fmt in {"svg", "png"} and is_configuration_snapshot(snapshot):
        raise ValueError("Oflayn konfiguratsiya dalilidan tarmoq topologiyasi shakllanmaydi.")
    if fmt == "json":
        lang = ctx["lang"]
        content = json.dumps({"reportSchemaVersion": "1.1", "reportType": ctx["kind"], "title": ctx["title"], "language": lang,
                              "textLanguages": {"report": lang, "snapshot": "uz"},
                              "generatedAt": ctx["generatedAt"], "organization": ctx["organization"],
                              "requisites": {label: value for label, value in ctx["requisites"]}, "logoSha256": (ctx["logoInfo"] or {}).get("sha256") if ctx.get("logoInfo") else None,
                              "confidentiality": {"marking": ctx["marking"] or None, "notice": ctx["markingNotice"] or None},
                              "masking": i18n.tree(ctx["masking"], lang, misses=ctx["misses"]), "signing": ctx["signing"], "copy": ctx["copy"],
                              "sections": {"mandatory": list(report_template.MANDATORY_KEYS), "content": ctx["sectionKeys"]},
                              "snapshotSha256": ctx["sha256"], "reportDataSha256": ctx["reportDataSha256"], "maskedDataSha256": ctx["maskedDataSha256"],
                              "hashDefinitions": {"snapshotSha256": "SHA-256 of canonical immutable snapshot, excluding workflow/export overlays",
                                                  "reportDataSha256": "SHA-256 of canonical JSON snapshot field as exported, including current workflow and comparison context",
                                                  "maskedDataSha256": "SHA-256 of the canonical snapshot after masking (null when nothing is masked); the other two hashes are of the unmasked audit"},
                              "limitations": ctx["limitations"],
                              "comparison": ctx["comparison"], "baselineId": ctx["baselineId"], "auditComparison": i18n.tree(ctx["comparisonResult"], lang, misses=ctx["misses"]), "comparisonNote": _data_t(ctx, ctx["comparisonNote"]),
                              "remediationPlan": i18n.tree(ctx["plan"], lang, misses=ctx["misses"]),
                              "complianceSummary": (ctx["complianceResult"] or ctx["snapshot"].get("compliance") or {}).get("summary") if isinstance((ctx["complianceResult"] or ctx["snapshot"].get("compliance")), dict) else None,
                              "snapshot": ctx["snapshot"]},
                             ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")
    else:
        content = {"html": _html, "csv": _csv, "xlsx": _xlsx, "docx": _docx, "pdf": _pdf, "svg": _svg, "png": _png}[fmt](ctx)
    mime = {"json": "application/json", "html": "text/html; charset=utf-8", "csv": "text/csv; charset=utf-8",
            "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "pdf": "application/pdf", "svg": "image/svg+xml", "png": "image/png"}[fmt]
    ident = re.sub(r"[^A-Za-z0-9_.-]", "_", str(snapshot.get("auditId") or snapshot.get("id") or "audit"))[:100]
    version = (f"_v{ctx['copy']['version']}" if ctx.get("copy") and ctx["copy"].get("version") else "") + ("" if ctx["lang"] == i18n.DEFAULT else "_" + ctx["lang"])
    compliance = ctx["complianceResult"] or (ctx["snapshot"].get("compliance") if isinstance(ctx["snapshot"].get("compliance"), dict) else None) or {}
    info = {"kind": ctx["kind"], "title": ctx["title"], "organization": ctx["organization"], "snapshotSha256": ctx["sha256"], "reportDataSha256": ctx["reportDataSha256"],
            "maskedDataSha256": ctx["maskedDataSha256"], "marking": ctx["marking"] or None, "notice": ctx["markingNotice"] or None,
            "masking": {key: ctx["masking"][key] for key in ("ip", "hostname", "username")} | {"counts": ctx["masking"]["counts"]}, "sections": ctx["sectionKeys"],
            "logoSha256": (ctx["logoInfo"] or {}).get("sha256"), "normative": {"version": compliance.get("version"), "sha256": compliance.get("sha256")} if compliance else None,
            "baselineId": ctx["baselineId"], "generatedAt": ctx["generatedAt"], "language": ctx["lang"], "untranslated": len(ctx["misses"])}
    return content, mime, f"ARKON_{ident}_{ctx['kind']}{version}.{fmt}", info


def render_report(snapshot, fmt, settings=None):
    return render_with_info(snapshot, fmt, settings)[:3]
