"""VUL-11 / VUL-12: one explicit confidence scale for a vulnerability record and the deterministic rules behind it.

The scale is exactly the one of TZ 14.1: ``confirmed`` (tasdiqlangan), ``likely`` (yuqori ehtimolli), ``tentative``
(taxminiy), ``unverifiable`` (tekshirib bo‘lmadi) and ``false_positive`` (soxta topilma). The first four are derived
from the evidence by the rules below; the last one is only ever an operator decision and keeps the derived level
next to it. Every level carries its rule code and a plain Uzbek reason, so the interface and the reports can say why.

What each rule does (first match wins for one evidence source):

``R-DEMO``            sample (fixture) data, never real audit evidence                                    -> unverifiable
``R-IMPORT``          a claim from an imported file that ARKON did not verify                              -> tentative
``R-NO-EVIDENCE``     the source has no usable evidence record (missing, not a record, no valid SHA-256)  -> unverifiable
``R-TRUNCATED``       the evidence says it was cut off                                                    -> unverifiable
``R-UNDECIDED``       the base could not order the version against the range, or the binding is ambiguous -> unverifiable
``R-V2-SAFE-CHECK``   a reviewed, hash-verified template matched under a recorded V2 permission            -> confirmed
``R-CONFIG-READ``     a configuration or state value was read directly and stored with its hash           -> confirmed
``R-SELF-REPORTED``   a finding built from a firmware, model or support date the device announced about itself  -> likely, never higher
``R-VENDOR-FIX``      the vendor's own fix threshold, an exact installed build/package and hashed evidence -> likely
``R-CHECK-TENTATIVE`` the check that produced it marked it as needing confirmation                         -> tentative
``R-TEMPLATE``        a template matched, but no V2 permission is recorded for it                           -> tentative
``R-VERSION-ONLY``    a version (inventory, banner, firmware) lies in an affected range                     -> tentative, never higher
``R-UNKNOWN``         the producing check gave a confidence value this scale does not know                 -> unverifiable

A record combines its sources by taking the strongest level a source supports. Two version-only sources are not a
confirmation, and a duplicate of the same evidence adds nothing. Contradicting patch evidence (the device's own
vendor fix table says the fix is installed) turns a version-only record into ``unverifiable``.
"""
from __future__ import annotations

import re

LEVELS = ("confirmed", "likely", "tentative", "unverifiable", "false_positive")
LABELS = {"confirmed": "Tasdiqlangan", "likely": "Yuqori ehtimolli", "tentative": "Taxminiy",
          "unverifiable": "Tekshirib bo‘lmadi", "false_positive": "Soxta topilma"}
RANK = {"confirmed": 4, "likely": 3, "tentative": 2, "unverifiable": 1}
VENDOR_BASES = frozenset({"msrc_build_below_fix", "debian_package_version", "ubuntu_package_version", "rpm_package_version"})
_SHA256 = re.compile(r"[0-9a-f]{64}")


def valid_hash(value) -> bool:
    return isinstance(value, str) and _SHA256.fullmatch(value) is not None


def _hashes(value) -> list:
    return [item for item in (value if isinstance(value, list) else [value]) if valid_hash(item)]


def _result(level, rule, reason):
    return {"level": level, "label": LABELS[level], "rule": rule, "reason": reason}


def source_level(facts: dict) -> dict:
    """The level one evidence source supports, with its rule and reason. ``facts`` is built by ``vuln_records``."""
    kind = facts.get("type")
    if facts.get("demo"):
        return _result("unverifiable", "R-DEMO", "Namuna (fixture) ma’lumot; real audit dalili emas va ishonchlilik baholanmaydi.")
    if facts.get("importClaim"):
        return _result("tentative", "R-IMPORT", "Tashqi fayldan import qilingan da’vo; ARKON uni o‘zi tekshirmagan. Qurilmada qayta tekshiring.")
    if not valid_hash(facts.get("evidenceSha256")):
        return _result("unverifiable", "R-NO-EVIDENCE", "Dalil yozuvi yo‘q yoki yaroqli SHA-256 xeshi bilan saqlanmagan; ishonchlilik baholanmadi.")
    if facts.get("truncated"):
        return _result("unverifiable", "R-TRUNCATED", "Dalil kesilgan (to‘liq o‘qilmagan); u asosida topilma tasdiqlanmaydi.")
    if kind == "candidate":
        return _candidate_level(facts)
    return _finding_level(facts)


def _finding_level(facts):
    confidence = facts.get("findingConfidence")
    if not isinstance(confidence, str):
        confidence = None  # a stored value that is not text (list, number, mapping) is unknown, never a level
    if confidence == "confirmed" and facts.get("selfReported"):
        return _result("likely", "R-SELF-REPORTED",
                       "Qiymat (firmware, model yoki muddat) qurilmaning o‘zi e’lon qilgan matn bo‘lib, imzolangan baza chegarasi bilan solishtirildi; "
                       "qurilma noto‘g‘ri yoki yashirilgan matn bergan bo‘lishi mumkin. Tasdiqlash uchun qurilmada tekshiring.")
    if confidence == "confirmed":
        where = ("operator bergan konfiguratsiya faylidan o‘qildi" if facts.get("origin") == "offline_config"
                 else "audit davomida to‘g‘ridan-to‘g‘ri o‘qildi")
        return _result("confirmed", "R-CONFIG-READ", f"Sozlama yoki holat {where} va dalil xeshi bilan saqlandi.")
    if confidence in {"tentative", "suspected", "observed", "candidate"}:
        return _result("tentative", "R-CHECK-TENTATIVE", "Topilmani yaratgan tekshiruv uni taxminiy deb belgilagan; qo‘lda tasdiqlash kerak.")
    return _result("unverifiable", "R-UNKNOWN", "Topilmaning ishonchlilik qiymati noma’lum yoki ko‘rsatilmagan; tasdiqlanmadi.")


def _candidate_level(facts):
    if facts.get("ambiguous") or facts.get("matchBasis") == "cpe_range_undecided":
        return _result("unverifiable", "R-UNDECIDED",
                       "Versiya zaiflik oralig‘i bilan aniq solishtirilmadi yoki mahsulot nomi bir nechta CPEga bog‘langan; moslik tasdiqlanmadi.")
    if facts.get("source") == "nuclei":
        v2 = facts.get("v2")
        if (isinstance(v2, dict) and v2.get("permissionId") and valid_hash(facts.get("templateSha256")) and facts.get("reviewer")
                and facts.get("exploited") is False):
            return _result("confirmed", "R-V2-SAFE-CHECK",
                           f"Ruxsatli xavfsiz tasdiqlash (V2): ko‘rib chiqilgan shablon ({facts.get('templateId')}) faqat o‘qish so‘rovi bilan belgini topdi; "
                           f"yozma ruxsat {v2.get('documentRef') or v2['permissionId']}. Ekspluatatsiya qilinmagan.")
        return _result("tentative", "R-TEMPLATE", "Nuclei shabloni javobda belgini topdi, lekin bu natija yozma V2 ruxsati bilan qayd etilmagan; taxminiy.")
    if (facts.get("matchBasis") in VENDOR_BASES and facts.get("fixed") and facts.get("exactInstalled")
            and (_hashes(facts.get("inventoryEvidenceSha256")) or _hashes(facts.get("contextEvidenceSha256")))):
        advisory = f" (xabarnoma {facts['vendorAdvisory']})" if facts.get("vendorAdvisory") else ""
        return _result("likely", "R-VENDOR-FIX",
                       f"O‘rnatilgan aniq versiya/build ishlab chiqaruvchining tuzatish chegarasidan past{advisory}; dalil xeshi bilan bog‘langan. "
                       "Zaiflik amalda ishga tushishi tasdiqlanmagan.")
    why = ("qurilmaning o‘zi e’lon qilgan matn (banner/firmware) asosida; soxtalashtirilishi yoki tuzatma versiyani o‘zgartirmasdan kiritilgan bo‘lishi mumkin"
           if facts.get("selfReported") else "faqat versiya mosligi asosida; tuzatma (patch/backport), aniq build va sozlama dalili yo‘q")
    return _result("tentative", "R-VERSION-ONLY", f"Zaiflik {why}.")


def assess(sources: list[dict], *, contradictions: list | None = None, operator: dict | None = None) -> dict:
    """The confidence of one record from its evidence sources, plus the operator's ``soxta topilma`` decision when there is one.

    ``sources`` entries carry a ``level`` (from ``source_level``). ``operator`` is the stored false-positive mark
    (``{"reason", "by", "at"}``); it replaces the displayed level but the derived level stays under ``automatic``.
    """
    contradictions = contradictions or []
    ranked = [item for item in sources if item.get("level") in RANK]
    if not ranked:
        automatic = _result("unverifiable", "R-NO-EVIDENCE", "Topilma uchun dalil manbasi yo‘q; ishonchlilik baholanmadi.")
    else:
        best = max(ranked, key=lambda item: RANK[item["level"]])
        automatic = _result(best["level"], best["rule"], best["reason"])
        if contradictions and best["level"] == "tentative":
            automatic = _result("unverifiable", "R-CONFLICT",
                                "Dalillar bir-biriga zid: qurilmaning o‘z ishlab chiqaruvchi tuzatma jadvali shu zaiflik tuzatilganini ko‘rsatadi, "
                                "ammo versiya e’loni uni mos deydi. Qo‘lda tekshiring.")
        count = len(ranked)
        if count > 1:
            automatic["reason"] += f" Jami {count} ta dalil manbasi; eng kuchlisi hisobga olindi (bir xil turdagi versiya dalillari bir-birini tasdiqlamaydi)."
    result = {**automatic, "automatic": None, "operatorMarked": False, "falsePositive": None}
    if isinstance(operator, dict) and operator.get("reason"):
        result.update(level="false_positive", label=LABELS["false_positive"], rule="R-OPERATOR",
                      reason=f"Operator «soxta topilma» deb belgiladi: {operator['reason']} ({operator.get('by', '—')}, {str(operator.get('at', ''))[:10]}). "
                             "Dalillar o‘chirilmagan va tarixda saqlanadi.",
                      automatic=automatic, operatorMarked=True, falsePositive=dict(operator))
    return result
