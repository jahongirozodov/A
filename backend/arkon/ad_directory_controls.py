"""AD-035, AD-039, AD-040, AD-042 and AD-043: Kerberos, AD CS, LAPS and Group Policy as the directory itself describes them (TZ section 8).

Nothing here opens a connection: the controls read the raw ``AD-DIR-KERBEROS``, ``AD-DIR-ADCS``, ``AD-DIR-LAPS`` and ``AD-DIR-GPO`` sections (and the
account sections of ``ad_directory``) that ``ad_security_read`` stored. Rules:

* **No request has any side effect.** No Kerberos ticket was requested (``DONT_REQ_PREAUTH`` accounts are only *listed*), no certificate was enrolled and
  no LAPS password attribute was read: only per-computer expiry timestamps exist in the evidence.
* **Candidates are not vulnerabilities.** An AD CS template pattern (``ESC1`` ... ``ESC4`` style) is derived from flags and the DACL of the template alone; the
  result is ``tentative`` and the finding says ``tentative``. The certificate authority's own settings (``EDITF_ATTRIBUTESUBJECTALTNAME2``, web enrolment, CA
  permissions) are not read, so the control never passes.
* **A missing LDAP attribute is not "not set".** LAPS coverage counts the computers whose expiry attribute is visible; the others are "not visible" (not set,
  or not readable by this account), and a figure below an organisation criterion is a *suspected* finding, never confirmed.
* **GPO settings are not read.** The Group Policy *objects* and their links are in the directory; the settings are files in SYSVOL, which the audit does not
  read. What a GPO declares comes only from an offline import (``ad_gpo_configuration``), kept apart from what a machine is actually configured with.
* A finding another check already records for the same cause (``AD-020``) is not written a second time.
"""
from __future__ import annotations

from .camera_controls import single

TITLES = {
    "AD-035": "Kerberos autentifikatsiyasi va shifrlash konfiguratsiyasi",
    "AD-039": "AD CS shablonlar va ruxsatlar tahlili",
    "AD-040": "Windows LAPS konfiguratsiyasi (sirlarni yig‘masdan)",
    "AD-042": "GPO xavfsizlik siyosatlari va tatbiq etilish doirasi",
    "AD-043": "GPO orqali Firewall, USB, antivirus, audit jurnali va ekran bloklash talablari",
}
_LISTED = 6
_ADVICE = "Audit hech narsani o‘zgartirmaydi."
_CLASS_NAMES = {"default": "standart (atribut belgilanmagan)", "des": "DES ruxsat etilgan", "rc4_only": "faqat RC4", "aes_and_rc4": "AES va RC4", "aes_only": "faqat AES"}


def _listed(values, limit=_LISTED):
    values = [str(value) for value in values]
    return ", ".join(values[:limit]) + (f" va yana {len(values) - limit} ta" if len(values) > limit else "")


def _usable(found):
    """True when the stored section is complete: observed with nothing truncated."""
    return found is not None and found.item.get("outcome") == "observed" and found.details["complete"] is True


def _outcome(found):
    outcome = found.item.get("outcome")
    return outcome if outcome in {"permission_denied", "error"} else "not_checked"


def _flag(section, name):
    entry = section.details.get("flags", {}).get(name) if section is not None and isinstance(section.details.get("flags"), dict) else None
    return entry if isinstance(entry, dict) and type(entry.get("count")) is int else None


# ---- AD-035: Kerberos ------------------------------------------------------------------------------------------------

def kerberos(ctx):
    found = ctx.section("AD-DIR-KERBEROS")
    if found is None:
        return ctx.unusable("AD-035", "AD-DIR-KERBEROS", "Kerberos sozlamalari")
    d = found.details
    krbtgt = d.get("krbtgt") if isinstance(d.get("krbtgt"), dict) else None
    controllers = [row for row in d.get("controllers") or [] if isinstance(row, dict)]
    services = d.get("services") if isinstance(d.get("services"), dict) else {}
    classes = services.get("classes") if isinstance(services.get("classes"), dict) else {}
    users, computers = ctx.section("AD-DIR-USERS"), ctx.section("AD-DIR-COMPUTERS")
    flags = {}
    for name in ("desOnly", "noPreauth"):
        parts = [_flag(section, name) for section in (users, computers)]
        flags[name] = {"users": parts[0]["count"] if parts[0] else None, "computers": parts[1]["count"] if parts[1] else None,
                       "samples": [item.get("sam") for part in parts if part for item in part.get("samples", [])[:5] if isinstance(item, dict)][:10]}
    des_dcs = [row.get("sam") for row in controllers if row.get("class") == "des"]
    rc4_dcs = [row.get("sam") for row in controllers if row.get("class") == "rc4_only"]
    des_services = classes.get("des") if type(classes.get("des")) is int else 0
    flagged = {name: sum(value for value in (entry["users"], entry["computers"]) if value) for name, entry in flags.items()}
    age = krbtgt.get("ageDays") if krbtgt and type(krbtgt.get("ageDays")) is int else None
    sources = [found.item] + [section.item for section in (users, computers) if section is not None]
    details = {"krbtgt": krbtgt, "krbtgtAgeDays": age, "krbtgtDisabled": krbtgt.get("disabled") if krbtgt else None,
               "controllers": [{"sam": row.get("sam"), "dns": row.get("dns"), "etypes": row.get("etypes"), "class": row.get("class")} for row in controllers][:100],
               "controllerClasses": {name: sum(1 for row in controllers if row.get("class") == name) for name in _CLASS_NAMES},
               "services": {"total": services.get("total"), "unknown": services.get("unknown"), "classes": classes, "samples": services.get("samples")},
               "desOnlyFlag": flags["desOnly"], "noPreauth": flags["noPreauth"], "sectionComplete": found.details["complete"] is True, "policyApplied": False}
    causes = []
    if des_dcs:
        causes.append(f"{len(des_dcs)} ta domen kontrolleri hisobida DES ruxsat etilgan ({_listed(des_dcs, 4)})")
    if rc4_dcs:
        causes.append(f"{len(rc4_dcs)} ta domen kontrolleri hisobi faqat RC4 ga sozlangan, AES yo‘q ({_listed(rc4_dcs, 4)})")
    if des_services:
        samples = [item.get("sam") for item in (services.get("samples") or {}).get("des", []) if isinstance(item, dict)]
        causes.append(f"{des_services} ta xizmat hisobida (SPN bor) DES ruxsat etilgan ({_listed(samples, 4)})")
    if flagged["desOnly"]:
        causes.append(f"{flagged['desOnly']} ta hisobda faqat DES kaliti bayrog‘i (USE_DES_KEY_ONLY; AD-020 da qayd etilgan)")
    if flagged["noPreauth"]:
        causes.append(f"{flagged['noPreauth']} ta hisobda Kerberos oldindan autentifikatsiyasi talab qilinmaydi (DONT_REQ_PREAUTH; AD-020 da qayd etilgan)")
    note = ""
    if age is not None:
        note += f" krbtgt paroli {age} kun oldin o‘zgargan ({krbtgt['pwdLastSet']})."
    elif krbtgt is None:
        note += " krbtgt hisobi o‘qilmadi."
    if services.get("classes"):
        note += (f" Xizmat hisoblari ({services.get('total')} ta faol): " + ", ".join(f"{_CLASS_NAMES[name]} {classes.get(name, 0)}" for name in _CLASS_NAMES if classes.get(name)) + ".")
    if not found.details["complete"]:
        note += " Kerberos ma’lumotlari to‘liq o‘qilmadi: haqiqiy son ko‘proq bo‘lishi mumkin."
    if causes:
        result = ctx.derive("AD-035", "finding", "Kerberos konfiguratsiyasida zaif sozlama: " + "; ".join(causes) + "." + note
                            + " Hech qanday Kerberos bileti so‘ralmadi: ma’lumot faqat hisob atributlaridan olindi.", sources, details)
        own = bool(des_dcs or rc4_dcs or des_services)
        if own or ((flagged["desOnly"] or flagged["noPreauth"]) and not ctx.held("AD-020")):
            ctx.add_finding("AD-035", "Kerberos zaif shifrlash turlari yoki oldindan autentifikatsiyasiz hisoblar", "Yuqori" if des_dcs or des_services or flagged["desOnly"] else "O‘rta", result,
                            "Hisoblarda msDS-SupportedEncryptionTypes ni AES ga o‘tkazish, DES bayrog‘ini va DONT_REQ_PREAUTH ni olib tashlash imkonini ilovalar bilan tekshiring. " + _ADVICE)
        return result
    if not _usable(found):
        return ctx.derive("AD-035", _outcome(found), (found.item.get("reason") or "Kerberos ma’lumotlari to‘liq o‘qilmadi.") + note, sources, details)
    if krbtgt is None or services.get("unknown"):
        return ctx.derive("AD-035", "observed", "Aniq zaif sozlama topilmadi, lekin ba’zi ma’lumot o‘qilmadi." + note + " O‘tdi deb belgilanmadi.", sources, details)
    return ctx.derive("AD-035", "observed", "Domen kontrollerlari va xizmat hisoblarida DES yoki faqat-RC4 sozlamasi, DES-only va oldindan autentifikatsiyasiz hisob topilmadi." + note
                      + " Atributi belgilanmagan hisoblarda domen standarti (GPO «Configure encryption types allowed for Kerberos») amal qiladi; u bu o‘qishda yo‘q, shu sababli o‘tdi deb belgilanmadi. "
                      "Hech qanday Kerberos bileti so‘ralmadi.", sources, details)


# ---- AD-039: AD CS ---------------------------------------------------------------------------------------------------

_PATTERN_TEXT = {"esc1": "ESC1 uslubi: so‘rovchi subyekt nomini o‘zi beradi, mijoz autentifikatsiyasiga yaroqli, tasdiqsiz",
                 "esc2": "ESC2 uslubi: har qanday maqsadga (yoki EKU siz) yaroqli, tasdiqsiz, keng guruhga ochiq",
                 "esc3": "ESC3 uslubi: sertifikat so‘rash agenti (enrollment agent) shabloni keng guruhga ochiq, tasdiqsiz",
                 "esc4": "ESC4 uslubi: shablon obyektiga keng guruh yozishi mumkin"}


def _patterns(template):
    """Candidate patterns of one template from its flags and DACL alone. ``unknown`` means an input was unreadable, so no pattern is concluded."""
    acl = template.get("acl") if isinstance(template.get("acl"), dict) else None
    if acl is None or template.get("unknown"):
        return None
    broad_enroll, broad_write = bool(acl.get("broadEnroll")), bool(acl.get("broadWrite"))
    open_door = template.get("managerApproval") is False and template.get("raSignatures") == 0 and template.get("published") is True and broad_enroll
    found = []
    if open_door and template.get("enrolleeSuppliesSubject") and template.get("ekuClass") in {"client_auth", "any_purpose", "no_eku"}:
        found.append("esc1")
    if open_door and template.get("ekuClass") in {"any_purpose", "no_eku"}:
        found.append("esc2")
    if open_door and template.get("agentEku"):
        found.append("esc3")
    if broad_write:
        found.append("esc4")
    return found


def adcs(ctx):
    found = ctx.section("AD-DIR-ADCS")
    if found is None:
        return ctx.unusable("AD-039", "AD-DIR-ADCS", "AD CS shablonlari")
    d = found.details
    cas = [row for row in d.get("cas") or [] if isinstance(row, dict)]
    templates = [row for row in d.get("templates") or [] if isinstance(row, dict)]
    rows, undecided = [], 0
    for template in templates:
        patterns = _patterns(template)
        if patterns is None:
            undecided += 1
            continue
        if patterns:
            acl = template["acl"]
            rows.append({"name": template.get("name"), "displayName": template.get("displayName"), "patterns": patterns, "published": template.get("published"),
                         "publishedBy": template.get("publishedBy"), "schemaVersion": template.get("schemaVersion"), "ekuClass": template.get("ekuClass"),
                         "enrolleeSuppliesSubject": template.get("enrolleeSuppliesSubject"), "managerApproval": template.get("managerApproval"),
                         "raSignatures": template.get("raSignatures"), "broadEnroll": acl.get("broadEnroll"), "broadWrite": acl.get("broadWrite"),
                         "otherEnroll": acl.get("otherEnroll"), "otherWrite": acl.get("otherWrite")})
    details = {"caCount": len(cas), "cas": [{"name": row.get("name"), "dns": row.get("dns"), "templateCount": row.get("templateCount")} for row in cas][:50],
               "templateCount": len(templates), "published": sum(1 for row in templates if row.get("published") is True), "undecided": undecided, "candidates": rows[:100],
               "candidateCount": len(rows), "aclUnreadable": d.get("aclUnreadable"), "templatesInvalid": d.get("templatesInvalid"), "trustees": d.get("trustees"),
               "sectionComplete": d["complete"] is True, "certificateRequested": False, "policyApplied": False}
    if rows:
        names = _listed([f"{row['name']} ({', '.join(row['patterns'])})" for row in rows], 5)
        text = (f"{len(rows)} ta sertifikat shabloni nomzod naqshga mos: {names}. Bu shablon bayroqlari va DACL idan chiqarilgan nomzod: sertifikat so‘ralmadi, "
                "CA sozlamalari va haqiqiy ekspluatatsiya imkoniyati tekshirilmadi, qo‘lda tasdiqlash kerak.")
        if not d["complete"] or undecided:
            text += f" Ma’lumot to‘liq emas ({undecided} ta shablon baholanmadi): nomzodlar ko‘proq bo‘lishi mumkin."
        result = ctx.derive("AD-039", "tentative", text, [found.item], details)
        ctx.add_finding("AD-039", "AD CS shabloni nomzod xavfli konfiguratsiyaga mos (qo‘lda tasdiqlash kerak)", "Yuqori", result,
                        "Shablonda «subyekt nomini so‘rovchi beradi», keng guruh uchun enroll yoki yozish huquqini hamda menejer tasdig‘ini ko‘rib chiqing; kerak bo‘lmasa shablonni nashrdan chiqaring. "
                        "Audit sertifikat so‘ramaydi va shablonni o‘zgartirmaydi.", confidence="tentative")
        return result
    if not _usable(found):
        if found.item.get("outcome") == "observed" or found.item.get("outcome") is None:
            return ctx.derive("AD-039", "not_checked", found.item.get("reason") or "AD CS ma’lumotlari to‘liq o‘qilmadi; xulosa chiqarilmadi.", [found.item], details)
        return ctx.derive("AD-039", _outcome(found), found.item.get("reason") or "AD CS ma’lumotlari o‘qilmadi.", [found.item], details)
    if not cas:
        return ctx.derive("AD-039", "not_applicable", "Enrollment Services konteyneri o‘qildi va unda sertifikat markazi (CA) yo‘q: tahlil qilinadigan shablon yo‘q. "
                          "Konteyner shu hisobga ko‘ringan holati bo‘yicha aytilmoqda.", [found.item], details)
    if undecided:
        return ctx.derive("AD-039", "observed", f"{len(cas)} ta CA va {len(templates)} ta shablon o‘qildi, lekin {undecided} tasining bayroqlari yoki DACL qismi yaroqsiz: ular baholanmadi, "
                          "shu sababli nomzod naqsh yo‘qligi aytilmaydi. O‘tdi deb belgilanmadi.", [found.item], details)
    return ctx.derive("AD-039", "observed", f"{len(cas)} ta CA va {len(templates)} ta shablon o‘qildi ({details['published']} tasi nashr etilgan): ESC1-ESC4 uslubidagi nomzod naqsh topilmadi. "
                      "CA ning o‘z sozlamalari (EDITF_ATTRIBUTESUBJECTALTNAME2, veb-yozilish, CA ruxsatlari) va boshqa naqshlar tekshirilmaydi, shu sababli o‘tdi deb belgilanmadi.",
                      [found.item], details)


# ---- AD-040: LAPS ----------------------------------------------------------------------------------------------------

def laps(ctx):
    schema = ctx.section("AD-DIR-LAPS")
    if schema is None:
        return ctx.unusable("AD-040", "AD-DIR-LAPS", "LAPS sxemasi")
    if not _usable(schema):
        return ctx.derive("AD-040", _outcome(schema), schema.item.get("reason") or "LAPS sxemasi to‘liq o‘qilmadi.", [schema.item])
    legacy, windows = schema.details.get("legacySchema"), schema.details.get("windowsSchema")
    details = {"legacySchema": legacy, "windowsSchema": windows, "passwordRead": False, "policyApplied": False}
    if not (legacy or windows):
        result = ctx.derive("AD-040", "finding", "Sxemada LAPS atributlari (Windows LAPS: msLAPS-PasswordExpirationTime, eski LAPS: ms-Mcs-AdmPwdExpirationTime) yo‘q: lokal administrator "
                            "paroli katalog orqali boshqarilmaydi. Boshqa vosita parolni boshqarayotgan bo‘lishi mumkin, shu sababli bu taxmin.", [schema.item], details)
        ctx.add_finding("AD-040", "Sxemada LAPS atributlari yo‘q", "O‘rta", result,
                        "Lokal administrator parolini LAPS bilan boshqarish yoki boshqa vosita bilan boshqarilishini tasdiqlash haqida qaror qiling. Audit sxemani o‘zgartirmaydi va parolni o‘qimaydi.", "suspected")
        return result
    computers = ctx.section("AD-DIR-COMPUTERS")
    counts = computers.details.get("laps") if computers is not None and isinstance(computers.details.get("laps"), dict) else None
    sources = [schema.item] + ([computers.item] if computers is not None else [])
    if counts is None or any(type(counts.get(name)) is not int for name in ("eligible", "covered", "uncovered", "unreadable", "overdue")):
        return ctx.derive("AD-040", "not_checked", "LAPS sxemasi bor, lekin kompyuter hisoblaridagi muddat atributlari o‘qilmadi; qamrov hisoblanmadi.", sources, details)
    eligible, covered = counts["eligible"], counts["covered"]
    percent = round(covered * 100 / eligible, 1) if eligible else None
    details.update(eligible=eligible, covered=covered, uncovered=counts["uncovered"], unreadable=counts["unreadable"], overdue=counts["overdue"], legacyComputers=counts.get("legacy"),
                   windowsComputers=counts.get("windows"), coveragePercent=percent, samples=counts.get("samples"), overdueAfterDays=counts.get("overdueAfterDays"), osUnknown=counts.get("osUnknown"),
                   otherOs=counts.get("otherOs"), computersComplete=_usable(computers))
    which = " va ".join(name for name, present in (("Windows LAPS", windows), ("eski Microsoft LAPS", legacy)) if present)
    # Computers whose operating system is not known are left out of the count (they may be Windows machines without LAPS): say so, never hide them.
    unknown_os, other_os = counts.get("osUnknown"), counts.get("otherOs")
    left_out = ((f" Operatsion tizimi noma’lum {unknown_os} ta kompyuter qamrovga kiritilmadi (ular Windows bo‘lishi va LAPS siz bo‘lishi mumkin)." if type(unknown_os) is int and unknown_os > 0 else "")
                + (f" Windows bo‘lmagan {other_os} ta kompyuter (LAPS faqat Windows uchun) qamrovga kirmaydi." if type(other_os) is int and other_os > 0 else ""))
    if not _usable(computers) or counts["unreadable"] or not eligible:
        why = ("kompyuter hisoblari to‘liq o‘qilmadi" if not _usable(computers) else "ba’zi kompyuterlarning atributi o‘qilmadi" if counts["unreadable"]
               else "faol Windows kompyuter hisobi topilmadi")
        return ctx.derive("AD-040", "not_checked" if not eligible else "observed", f"Sxemada {which} atributlari bor. Qamrov aniqlanmadi: {why}. "
                          f"Ko‘ringan: {covered} ta kompyuterda muddat atributi bor (faol Windows kompyuterlar: {eligible}).{left_out} Parol atributlari o‘qilmaydi.", sources, details)
    if covered == 0:
        result = ctx.derive("AD-040", "finding", f"Sxemada {which} atributlari bor, lekin {eligible} ta faol Windows kompyuterning birortasida muddat atributi ko‘rinmaydi: "
                            "LAPS parolni saqlamayotgan yoki bu hisob atributni ko‘rmayotgan bo‘lishi mumkin (ikkisi farqlanmaydi)." + left_out, sources, details)
        ctx.add_finding("AD-040", "Hech bir kompyuterda LAPS muddat atributi ko‘rinmaydi", "O‘rta", result,
                        "LAPS siyosati kompyuterlarga tatbiq etilganini va hisobning atributni o‘qish huquqini tekshiring. Audit parolni o‘qimaydi.", "suspected")
        return result
    overdue = f" {counts['overdue']} tasining muddati {counts.get('overdueAfterDays')} kundan ortiq o‘tib ketgan (parol almashmagan)." if counts["overdue"] else ""
    return ctx.derive("AD-040", "observed", f"Sxemada {which} atributlari bor. {eligible} ta faol Windows kompyuterdan {covered} tasida ({percent}%) muddat atributi ko‘rinadi, "
                      f"{counts['uncovered']} tasida ko‘rinmaydi (belgilanmagan yoki o‘qib bo‘lmaydi).{overdue}{left_out} Parol atributlari hech qachon o‘qilmaydi; bu qamrov saqlangan parolni isbotlamaydi. "
                      "Tashkilot mezoni (Sozlamalar › Siyosat) berilmaguncha baholanmaydi.", sources, details)


# ---- AD-042: Group Policy objects ------------------------------------------------------------------------------------

def group_policy(ctx):
    found = ctx.section("AD-DIR-GPO")
    if found is None:
        return ctx.unusable("AD-042", "AD-DIR-GPO", "Guruh siyosati obyektlari")
    d = found.details
    gpos = [row for row in d.get("gpos") or [] if isinstance(row, dict)]
    points = [row for row in d.get("linkPoints") or [] if isinstance(row, dict)]
    broken = [str(item) for item in d.get("brokenLinks") or []]
    unlinked = [str(item) for item in d.get("unlinked") or []]
    names = {row.get("guid"): row.get("name") for row in gpos}
    details = {"count": d.get("count"), "gpos": [{key: row.get(key) for key in ("guid", "name", "flags", "computerDisabled", "userDisabled", "computerVersion", "userVersion", "wmiFilter",
                                                                                "linkCount", "linkedEnabled", "changed")} for row in gpos][:500],
               "listTruncated": d.get("gposTruncatedList") is True, "linkPoints": [{"container": row.get("container"), "kind": row.get("kind"), "blockInheritance": row.get("blockInheritance"),
                                                                                     "links": [{"guid": link.get("guid"), "name": names.get(link.get("guid")), "disabled": link.get("disabled"),
                                                                                                "enforced": link.get("enforced")} for link in row.get("links", []) if isinstance(link, dict)]}
                                                                                    for row in points][:300],
               "linkCount": d.get("linkCount"), "unlinkedCount": d.get("unlinkedCount"), "unlinked": [names.get(guid, guid) for guid in unlinked][:100], "brokenLinks": broken[:100],
               "malformedLinks": d.get("malformedLinks"), "settingsRead": False, "sectionComplete": d["complete"] is True, "policyApplied": False}
    if not _usable(found):
        return ctx.derive("AD-042", _outcome(found), found.item.get("reason") or "Guruh siyosati obyektlari to‘liq o‘qilmadi.", [found.item], details)
    disabled = [row for row in gpos if row.get("computerDisabled") and row.get("userDisabled")]
    text = (f"{d.get('count')} ta GPO va {d.get('linkCount')} ta ulanish ({len(points)} ta ulanish nuqtasi) o‘qildi; hech bir ulanmagan GPO: {d.get('unlinkedCount')} ta"
            + (f" ({_listed([names.get(guid, guid) for guid in unlinked], 4)})" if unlinked else "") + ".")
    if disabled:
        text += f" Kompyuter va foydalanuvchi qismi ikkalasi o‘chirilgan GPO: {_listed([row.get('name') for row in disabled], 4)}."
    text += " GPO sozlamalari SYSVOL da saqlanadi va o‘qilmaydi: GPO nima e’lon qilgani faqat oflayn import bilan ko‘riladi (AD-043)."
    if broken:
        result = ctx.derive("AD-042", "finding", f"{len(broken)} ta ulanish mavjud bo‘lmagan GPO ga ishora qiladi ({_listed(broken, 3)}): GPO o‘chirilgan, ulanishi qolgan. " + text, [found.item], details)
        ctx.add_finding("AD-042", "Mavjud bo‘lmagan GPO ga ulanish qolgan", "Past", result,
                        "Eskirgan gPLink yozuvlarini tozalash haqida qaror qiling: ular siyosat tatbiq etilayotgandek taassurot beradi. Audit ulanishni o‘zgartirmaydi.")
        return result
    return ctx.derive("AD-042", "observed", text + " Tashkilot talab qilgan GPO ro‘yxati (Sozlamalar › Siyosat) berilmaguncha GPO lar baholanmaydi.", [found.item], details)


# ---- AD-043: what the GPOs declare, kept apart from what the machine is configured with ------------------------------

EFFECTIVE = (("WIN-19", "USB saqlash qurilmalari"), ("WIN-20", "qo‘llanilgan GPO lar"), ("WIN-21", "xavfsizlik jurnali"), ("WIN-32", "ekran bloklash"))


def gpo_requirements(ctx):
    found = ctx.section("AD-DIR-GPO")
    effective = []
    for identifier, label in EFFECTIVE:
        item = ctx.result(identifier)
        if item is None:
            item = single(ctx.checks, identifier)
        if item is not None and isinstance(item.get("outcome"), str):
            effective.append({"control": identifier, "label": label, "outcome": item["outcome"]})
    details = {"declaredSettingsRead": False, "gpoObjectsRead": found is not None and _usable(found), "gpoCount": found.details.get("count") if found is not None else None,
               "effectiveFromDevice": effective, "importRequired": True}
    text = ("GPO lari qaysi Firewall, USB, antivirus, audit jurnali va ekran bloklash talabini e’lon qilishi SYSVOL dagi fayllarda (GptTmpl.inf, registry.pol); audit SYSVOL ni o‘qimaydi, "
            "shu sababli jonli auditda bu talablar baholanmaydi. E’lon qilingan talablar oflayn import (GptTmpl.inf va registry.pol dalili) bilan alohida «GPO e’loni» sifatida ko‘riladi. "
            "Mashinaning amaldagi sozlamasi esa alohida (Windows nazoratlari WIN-19, WIN-20, WIN-21, WIN-32).")
    if effective:
        text += " Shu DC ning amaldagi holati: " + ", ".join(f"{item['label']} — {item['outcome']}" for item in effective) + "."
    sources = [found.item] if found is not None and found.item.get("evidence") else []
    return ctx.derive("AD-043", "not_checked", text, sources, details)


STEPS = ((kerberos, ("AD-035",)), (adcs, ("AD-039",)), (laps, ("AD-040",)), (group_policy, ("AD-042",)), (gpo_requirements, ("AD-043",)))
