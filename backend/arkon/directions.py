"""TZ 21.1 «Audit yo‘nalishlari»: the result of one stored audit grouped by audit direction (AD, Windows, Linux, antivirus/EDR, camera/NVR, network, printer/IoT, web).

A direction is a *view* of the check results the snapshot already holds, grouped by the catalogue code (``AD-011``, ``WIN-04`` …). Nothing is stored, nothing
is connected to, and an old audit simply shows less. Coverage and compliance are calculated apart, with the same definitions as ``analysis.check_metrics``:

* coverage = executed results (compliant, non-compliant, observed, tentative) out of the applicable ones;
* compliance = compliant results out of those that have a known verdict (compliant or non-compliant). A direction with no known verdict has no compliance
  number: it is ``None``, never ``0`` and never ``100``.

A result that was not checked, is denied, unreachable, duplicated, truncated or invalid never counts as compliant. The view also says *why* the direction
was not fully checked (the most frequent reasons the checks themselves recorded) and *what* a read of this direction needs, in fixed words. An import or an
offline snapshot never counts as a live check: every result of an imported audit is shown as not checked, exactly as the audit metrics do.
"""
from __future__ import annotations

import re
from collections import Counter

SCHEMA = "arkon-directions-1"
COMPLIANT = {"compliant", "passed", "pass"}
NON_COMPLIANT = {"finding", "failed", "fail", "non_compliant"}
EXECUTED_OTHER = {"observed", "tentative"}
_CODE = re.compile(r"^([A-Z]+)-(\d{2,3})$")
_REASON_LIMIT = 220
_REASONS_SHOWN = 3

# key, label, TZ section, catalogue prefixes, what a read of this direction needs.
DIRECTIONS = (
    ("ad", "Active Directory", "TZ 7, 8", ("AD",),
     "Domen kontrolleriga tekshirilgan LDAPS ulanishi va oddiy (faqat o‘qish) domen hisobi kerak; Domain Admin ixtiyoriy."),
    ("windows", "Windows serverlar va ish stansiyalari", "TZ 9", ("WIN",),
     "Qurilmada WinRM (HTTPS) orqali faqat o‘qish huquqli hisob kerak; hisobsiz faqat tarmoq kuzatuvi mumkin."),
    ("linux", "Linux serverlar", "TZ 10", ("LNX",),
     "SSH orqali faqat o‘qish huquqli hisob va mahkamlangan host kaliti kerak."),
    ("endpoint_protection", "Antivirus va EDR", "TZ 10.1", ("WIN-06", "WIN-07", "WIN-08", "WIN-09"),
     "Windows qurilmaga WinRM hisobi kerak; boshqa mahsulotlar uchun ishonchli tizim ma’lumoti yoki oflayn import."),
    ("camera", "Kameralar va NVR/DVR", "TZ 11", ("CAM",),
     "Kamera yoki NVR da ONVIF/veb ma’lumoti o‘qiladigan bo‘lishi, kerak bo‘lsa faqat o‘qish hisobi."),
    ("network", "Tarmoq qurilmalari va segmentlar", "TZ 6", ("NET",),
     "SNMPv3 (faqat o‘qish), RESTCONF yoki oflayn konfiguratsiya dalili; segment qoidalari uchun Sozlamalardagi zonalar."),
    ("printer_iot", "Printer va IT IoT", "TZ 12.1", ("PRN", "IOT"),
     "Qurilmada SNMPv3 standart jadvallari yoki oflayn konfiguratsiya dalili kerak."),
    ("web", "Ichki veb-xizmatlar", "TZ 12.2", ("WEB",),
     "Veb-xizmat topilgan bo‘lishi kerak; qo‘shimcha hisob talab qilinmaydi."),
)
_WINDOWS_ENDPOINT = {"WIN-06", "WIN-07", "WIN-08", "WIN-09"}


def _group(identifier):
    """The direction key of a catalogue code, or None for a raw check id (``WIN-COMPUTER``) and any other text: only catalogue codes are counted."""
    if not isinstance(identifier, str):
        return None
    found = _CODE.match(identifier)
    if found is None:
        return None
    if identifier in _WINDOWS_ENDPOINT:
        return "endpoint_protection"
    for key, _label, _section, prefixes, _needs in DIRECTIONS:
        if key != "endpoint_protection" and found.group(1) in prefixes:
            return key
    return None


def _state(check, imported):
    if imported:
        return "not_checked"
    value = check.get("status", check.get("outcome", "not_checked"))
    return str(value).lower() if isinstance(value, str) and value else "not_checked"


def _short(value):
    if not isinstance(value, str):
        return None
    cleaned = " ".join("".join(char if char.isprintable() else " " for char in value).split())
    return cleaned[:_REASON_LIMIT] or None


def _catalogue_codes(catalogue):
    """{direction key: number of catalogue codes} from the catalogue items, or None when the catalogue is unavailable."""
    if not isinstance(catalogue, list):
        return None
    counts = Counter()
    for item in catalogue:
        key = _group(item.get("id") if isinstance(item, dict) else None)
        if key:
            counts[key] += 1
    return counts if counts else None


def build_directions(snapshot, catalogue=None) -> dict:
    """The per-direction result of a stored snapshot. Pure: it reads ``snapshot`` and returns a new dict.

    ``catalogue`` is the list of catalogue items (``docs/check-catalog.json`` ``items``); it only supplies how many codes each direction has, so the view can
    say how many of them produced a result in this audit. Without it that number is absent, never guessed."""
    snapshot = snapshot if isinstance(snapshot, dict) else {}
    imported = snapshot.get("source") == "import"
    totals = _catalogue_codes(catalogue)
    state = {key: {"devices": set(), "codes": set(), "executedCodes": set(), "results": Counter(), "reasons": Counter()} for key, *_rest in DIRECTIONS}
    devices = snapshot.get("devices") if isinstance(snapshot.get("devices"), list) else []
    for device in devices:
        if not isinstance(device, dict):
            continue
        for check in device.get("checks", []) if isinstance(device.get("checks"), list) else []:
            if not isinstance(check, dict):
                continue
            key = _group(check.get("id"))
            if key is None:
                continue
            bucket = state[key]
            outcome = _state(check, imported)
            bucket["devices"].add(device.get("id") or device.get("ip"))
            bucket["codes"].add(check["id"])
            bucket["results"][outcome] += 1
            if outcome in COMPLIANT | NON_COMPLIANT | EXECUTED_OTHER:
                bucket["executedCodes"].add(check["id"])
            elif outcome not in {"not_applicable"}:
                reason = None if imported else _short(check.get("reason"))
                if reason:
                    bucket["reasons"][reason] += 1
    rows = []
    for key, label, section, _prefixes, needs in DIRECTIONS:
        bucket = state[key]
        results = bucket["results"]
        total = sum(results.values())
        compliant = sum(count for name, count in results.items() if name in COMPLIANT)
        failed = sum(count for name, count in results.items() if name in NON_COMPLIANT)
        observed = sum(count for name, count in results.items() if name in EXECUTED_OTHER)
        not_applicable = results.get("not_applicable", 0)
        applicable = total - not_applicable
        known = compliant + failed
        executed = known + observed
        unknown = applicable - executed
        rows.append({
            "key": key, "label": label, "section": section, "needs": needs,
            "devices": len(bucket["devices"]), "results": total, "outcomes": dict(sorted(results.items())),
            "compliant": compliant, "failed": failed, "observed": observed, "notChecked": unknown, "notApplicable": not_applicable,
            "coveragePercent": round(100 * executed / applicable, 1) if applicable else None,
            "compliancePercent": round(100 * compliant / known, 1) if known else None,
            "catalogCodes": totals.get(key, 0) if totals else None, "codesWithResult": len(bucket["codes"]), "codesExecuted": len(bucket["executedCodes"]),
            "reasons": [{"text": text, "count": count} for text, count in sorted(bucket["reasons"].items(), key=lambda pair: (-pair[1], pair[0]))[:_REASONS_SHOWN]],
            "state": "no_results" if not total else "imported" if imported else "has_results",
        })
    return {"schema": SCHEMA, "auditId": snapshot.get("auditId"), "source": snapshot.get("source"), "snapshotSha256": snapshot.get("sha256"),
            "directions": rows,
            "limits": ["Qamrov va muvofiqlik alohida hisoblanadi: qamrov bajarilgan tekshiruvlar ulushi, muvofiqlik faqat o‘tdi/o‘tmadi aniq bo‘lganlardan.",
                       "Natijasi yo‘q yo‘nalish «mos» degani emas: u tekshirilmagan.",
                       "Faqat katalog kodli natijalar sanaladi; xom o‘qish yozuvlari (masalan, WIN-COMPUTER) sanalmaydi."]
            + (["Bu import qilingan natija: ARKON uni jonli tekshirmagan, shuning uchun barcha natijalar «tekshirilmagan» hisoblanadi."] if imported else [])}
