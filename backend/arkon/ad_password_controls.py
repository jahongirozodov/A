"""AD-025 ... AD-032: the domain password and lockout policy, password settings objects (PSO) and reversible encryption (TZ section 8).

Nothing here opens a connection. The controls read checks the audit already stored for the domain controller:

* ``AD-PASSWORD-POLICY`` (evidence method ``ldaps_domain_policy``): the password attributes of the domain head (``minPwdLength``, ``pwdProperties``,
  ``pwdHistoryLength``, ``maxPwdAge``, ``minPwdAge``, ``lockoutThreshold``, ``lockoutDuration``, ``lockOutObservationWindow``);
* ``AD-DIR-PSO``: the password settings objects of ``CN=Password Settings Container`` with the objects they apply to and, for the privileged
  accounts, the object the directory reports as effective (``msDS-ResultantPSO``);
* ``AD-DIR-USERS`` / ``AD-DIR-COMPUTERS``: the number of accounts that carry ``ENCRYPTED_TEXT_PWD_ALLOWED``.

Rules:

* The numbers are *observations*. Without an organisation criterion (``ad_org_policy``: ``platformThresholds`` and ``adPolicy``) the control stays ``observed``:
  the audit never decides on its own how long a password must be. Only a setting that is wrong whatever the organisation (complexity switched off, reversible
  encryption on) is a ``finding`` here.
* A domain-head value is the policy of accounts no password settings object overrides. While the PSOs were not read completely the text says so and no control
  ``pass``es: another policy may apply to some accounts. A PSO that applies to no object has no effect and is not counted as a weakness.
* A finding another check already records for the same cause (``AD-PASSWORD-COMPLEXITY``, ``AD-REVERSIBLE``, ``AD-020``) is not written a second time.
* No password, hash or secret attribute is read: the PSO attributes are settings, not credentials.
"""
from __future__ import annotations

from .ad_policy import _duration, _integer
from .camera_controls import single, unavailable

TITLES = {
    "AD-025": "Parol minimal uzunligi", "AD-026": "Parol murakkabligi talablari", "AD-027": "Parollar tarixi", "AD-028": "Parolning amal qilish siyosati",
    "AD-029": "Hisobni bloklash chegarasi", "AD-030": "Hisobni bloklash muddati", "AD-031": "Maxsus (Fine-Grained) parol siyosatlari va amaldagi tatbiqi",
    "AD-032": "Parolni qaytariladigan shaklda saqlash sozlamasi",
}
HEAD_METHOD = "ldaps_domain_policy"
TICKS_PER_SECOND = 10_000_000
_NEVER = (0, -(1 << 63))
_LISTED = 6
_ADVICE = "Audit siyosatni o‘zgartirmaydi."
_NO_POLICY = "Tashkilot mezoni (Sozlamalar › Siyosat) berilmaguncha qiymat baholanmaydi."


def _listed(values, limit=_LISTED):
    values = [str(value) for value in values]
    return ", ".join(values[:limit]) + (f" va yana {len(values) - limit} ta" if len(values) > limit else "")


# ---- sources ---------------------------------------------------------------------------------------------------------

def _head_state(ctx):
    """(attributes, source check, None) of the domain-head password attributes; (None, None, (outcome, reason, sources)) when they cannot be used."""
    item = single(ctx.checks, "AD-PASSWORD-POLICY")
    proof = item.get("evidence") if item else None
    details = proof.get("details") if isinstance(proof, dict) else None
    attributes = details.get("attributes") if isinstance(details, dict) else None
    if (item is None or item.get("outcome") != "observed" or not isinstance(proof, dict) or proof.get("method") != HEAD_METHOD
            or proof.get("source") != "network" or not isinstance(attributes, dict)):
        outcome, reason = unavailable(ctx.checks, "AD-PASSWORD-POLICY", "Domenning asosiy parol siyosati")
        return None, None, (outcome, reason, [item] if item and item.get("evidence") else [])
    return attributes, item, None


def _head(ctx, control):
    """(attributes, source check) of the domain-head password attributes; (None, derived result) when they cannot be used."""
    attributes, item, failure = _head_state(ctx)
    if failure is not None:
        return None, ctx.derive(control, *failure)
    return attributes, item


def _psos(ctx):
    """(section, rows): ``rows`` only when the password settings objects were read completely and cleanly; (section or None, None) otherwise."""
    found = ctx.section("AD-DIR-PSO")
    if found is None:
        return None, None
    rows = found.details.get("psos")
    if (found.item.get("outcome") != "observed" or found.details["complete"] is not True or not isinstance(rows, list) or found.details.get("invalid")
            or found.details.get("count") != len(rows) or any(not isinstance(row, dict) for row in rows)):
        return found, None
    return found, rows


def _applied(row):
    """A PSO takes effect only when it is applied to at least one object; the list of objects was read from the directory, so an empty list means none."""
    return type(row.get("appliesCount")) is int and row["appliesCount"] > 0


def _pso_unread(found):
    reason = (found.item.get("reason") if found is not None else None) or "PSO ro‘yxati o‘qilmadi"
    return f" Maxsus parol siyosatlari (PSO) to‘liq o‘qilmadi ({reason.rstrip('.')}): ayrim hisoblarga boshqa qiymat tatbiq etilishi mumkin (AD-031)."


def _pso_values(rows, key):
    return [{"name": row.get("name"), "value": row.get(key), "appliesCount": row.get("appliesCount"), "precedence": row.get("precedence")}
            for row in rows if row.get(key) is not None]


def _pso_note(found, rows, key, label):
    """(details, text) about the PSO values of one setting; the text is empty when the domain has no PSO."""
    if rows is None:
        return {"psoRead": False, "psos": []}, _pso_unread(found)
    values = _pso_values(rows, key)
    details = {"psoRead": True, "psoCount": len(rows), "psos": values[:50]}
    if not rows:
        return details, ""
    return details, (f" Domendan tashqari {len(rows)} ta PSO bor (amaldagi qiymat hisobga qarab farq qiladi, AD-031); {label}: "
                     + _listed([f"{item['name']} = {item['value']}" + ("" if _applied(item) else " (hech kimga tatbiq etilmagan)") for item in values]) + ".")


def _span(ticks):
    """Seconds of an interval value stored as negative 100-ns ticks; None for ``never`` (0 or the smallest value)."""
    return None if ticks in _NEVER else -ticks // TICKS_PER_SECOND


def _text(ticks, never):
    return never if ticks in _NEVER else _duration(ticks)


def _bad_value(ctx, control, item, name):
    return ctx.derive(control, "not_checked", f"Domen siyosatida {name} qiymati yo‘q yoki yaroqsiz; baholanmadi.", [item])


# ---- AD-025 ... AD-030 -----------------------------------------------------------------------------------------------

def minimum_length(ctx):
    attributes, item = _head(ctx, "AD-025")
    if attributes is None:
        return item
    length = _integer(attributes.get("minPwdLength"), 0, 255)
    if length is None:
        return _bad_value(ctx, "AD-025", item, "minPwdLength")
    found, rows = _psos(ctx)
    extra, note = _pso_note(found, rows, "minLength", "minimal uzunliklar")
    zero = " Minimal uzunlik 0: bo‘sh parolga ruxsat beriladi." if length == 0 else ""
    return ctx.derive("AD-025", "observed", f"Domen siyosatida minimal parol uzunligi {length} belgi.{zero}{note} {_NO_POLICY}",
                      [item] + ([found.item] if found is not None else []), {"minLength": length, "policyApplied": False, **extra})


def complexity(ctx):
    attributes, head, failure = _head_state(ctx)
    flags = _integer(attributes.get("pwdProperties"), 0, (1 << 31) - 1) if attributes is not None else None
    if attributes is not None and flags is None:
        failure = ("not_checked", "Domen siyosatida pwdProperties qiymati yo‘q yoki yaroqsiz; baholanmadi.", [head])
    domain_on = None if flags is None else bool(flags & 1)
    found, rows = _psos(ctx)
    sources = ([head] if flags is not None else []) + ([found.item] if found is not None else [])
    weak = [row for row in rows or [] if row.get("complexity") is False and _applied(row)]
    idle = [row for row in rows or [] if row.get("complexity") is False and not _applied(row)]
    unknown = [row for row in rows or [] if type(row.get("complexity")) is not bool]
    details = {"domainComplexity": domain_on, "psoRead": rows is not None, "psoCount": len(rows) if rows is not None else None,
               "psosWithoutComplexity": [{"name": row.get("name"), "appliesCount": row.get("appliesCount")} for row in weak][:50], "policyApplied": False}
    if domain_on is False:
        text = "Domen siyosatida parol murakkabligi talabi o‘chirilgan (pwdProperties, DOMAIN_PASSWORD_COMPLEX biti)."
        result = ctx.derive("AD-026", "finding", text, sources, details)
        if not ctx.held("AD-PASSWORD-COMPLEXITY"):
            ctx.add_finding("AD-026", "Domen parol siyosatida murakkablik o‘chirilgan", "O‘rta", result,
                            "Murakkablik talabini yoqish yoki uzun parol iborasi siyosatini joriy etish haqida qaror qiling. " + _ADVICE)
        return result
    if weak:
        names = _listed([f"{row['name']} ({row['appliesCount']} ta obyektga)" for row in weak])
        text = ("Domen siyosatida murakkablik yoqilgan, lekin " if domain_on else "Domen siyosati o‘qilmadi; ") + f"{len(weak)} ta PSO murakkablikni o‘chiradi va hisoblarga tatbiq etilgan: {names}."
        result = ctx.derive("AD-026", "finding", text, sources, details)
        ctx.add_finding("AD-026", "Maxsus parol siyosatida (PSO) murakkablik o‘chirilgan", "O‘rta", result,
                        "Bu PSO ga bog‘langan hisoblar (AD-031) uchun murakkablik yoki uzun parol siyosatini qayta ko‘rib chiqing. " + _ADVICE)
        return result
    if failure is not None:
        return ctx.derive("AD-026", *failure)
    if rows is None:
        return ctx.derive("AD-026", "observed", "Domen siyosatida parol murakkabligi yoqilgan." + _pso_unread(found) + " O‘tdi deb belgilanmadi.", sources, details)
    if unknown:
        return ctx.derive("AD-026", "observed", f"Domen siyosatida murakkablik yoqilgan, lekin {len(unknown)} ta PSO ning murakkablik qiymati o‘qilmadi; o‘tdi deb belgilanmadi.", sources, details)
    tail = f" Hech kimga tatbiq etilmagan {len(idle)} ta PSO murakkablikni o‘chiradi, lekin ta’sir qilmaydi." if idle else ""
    return ctx.derive("AD-026", "pass", f"Domen siyosatida va {len(rows)} ta PSO ning hammasida parol murakkabligi yoqilgan.{tail} Murakkablik qoidasining o‘zi (belgi sinflari, ism qismlari) tekshirilmaydi.",
                      sources, details)


def history(ctx):
    attributes, item = _head(ctx, "AD-027")
    if attributes is None:
        return item
    count = _integer(attributes.get("pwdHistoryLength"), 0, 1024)
    if count is None:
        return _bad_value(ctx, "AD-027", item, "pwdHistoryLength")
    found, rows = _psos(ctx)
    extra, note = _pso_note(found, rows, "history", "tarix uzunliklari")
    zero = " Tarix 0: eski parolni qayta o‘rnatish mumkin." if count == 0 else ""
    return ctx.derive("AD-027", "observed", f"Domen siyosatida {count} ta oldingi parol eslab qolinadi.{zero}{note} {_NO_POLICY}",
                      [item] + ([found.item] if found is not None else []), {"history": count, "policyApplied": False, **extra})


def ages(ctx):
    attributes, item = _head(ctx, "AD-028")
    if attributes is None:
        return item
    maximum, minimum = _integer(attributes.get("maxPwdAge"), -(1 << 63), 0), _integer(attributes.get("minPwdAge"), -(1 << 63) + 1, 0)
    if maximum is None or minimum is None:
        return _bad_value(ctx, "AD-028", item, "maxPwdAge yoki minPwdAge")
    found, rows = _psos(ctx)
    entries = [{"name": row.get("name"), "maxAgeSeconds": _span(row["maxAge"]) if type(row.get("maxAge")) is int else None, "maxUnlimited": row.get("maxAge") in _NEVER,
                "minAgeSeconds": (0 if row["minAge"] == 0 else _span(row["minAge"])) if type(row.get("minAge")) is int else None, "appliesCount": row.get("appliesCount")}
               for row in rows or []]  # every PSO stays listed: a value that was not read must reach the organisation comparison as "unknown", never disappear
    if rows is None:
        note = _pso_unread(found)
    elif rows:
        note = (f" Domendan tashqari {len(rows)} ta PSO bor (amaldagi qiymat hisobga qarab farq qiladi, AD-031); maksimal muddatlar: "
                + _listed([f"{entry['name']} = {'cheklanmagan' if entry['maxUnlimited'] else _age(entry['maxAgeSeconds'])}" if entry["maxUnlimited"] or entry["maxAgeSeconds"] is not None
                           else f"{entry['name']} = o‘qilmadi" for entry in entries]) + ".")
        if any(entry["minAgeSeconds"] is None for entry in entries):
            note += " Ba’zi PSO larning minimal muddati o‘qilmadi."
    else:
        note = ""
    details = {"maxAgeSeconds": _span(maximum), "maxUnlimited": maximum in _NEVER, "minAgeSeconds": 0 if minimum == 0 else _span(minimum), "psoRead": rows is not None,
               "psoCount": len(rows) if rows is not None else None, "psos": entries[:50], "policyApplied": False}
    text = (f"Domen siyosatida parolning maksimal muddati: {'cheklanmagan (parol muddati tugamaydi)' if maximum in _NEVER else _duration(maximum)}; "
            f"minimal muddati: {'yo‘q (parolni darhol o‘zgartirish mumkin)' if minimum == 0 else _duration(minimum)}.")
    return ctx.derive("AD-028", "observed", f"{text}{note} Alohida hisoblardagi «muddati cheklanmagan parol» belgisi AD-019 da. {_NO_POLICY}",
                      [item] + ([found.item] if found is not None else []), details)


def _age(seconds):
    return _duration(-seconds * TICKS_PER_SECOND)


def lockout_threshold(ctx):
    attributes, item = _head(ctx, "AD-029")
    if attributes is None:
        return item
    threshold = _integer(attributes.get("lockoutThreshold"), 0, 65535)
    if threshold is None:
        return _bad_value(ctx, "AD-029", item, "lockoutThreshold")
    window = _integer(attributes.get("lockOutObservationWindow"), -(1 << 63), 0)
    found, rows = _psos(ctx)
    extra, note = _pso_note(found, rows, "lockoutThreshold", "bloklash chegaralari")
    off = " Chegara 0: noto‘g‘ri parol urinishlari hisobni bloklamaydi." if threshold == 0 else ""
    if rows:
        silent = [row["name"] for row in rows if row.get("lockoutThreshold") == 0 and _applied(row)]
        off += f" Hisobni bloklamaydigan PSO (chegara 0): {_listed(silent, 4)}." if silent else ""
    watch = f" Kuzatish oynasi: {_text(window, 'cheklanmagan')}." if window is not None else " Kuzatish oynasi o‘qilmadi."
    return ctx.derive("AD-029", "observed", f"Domen siyosatida hisob {threshold} ta muvaffaqiyatsiz urinishdan keyin bloklanadi.{off}{watch}{note} {_NO_POLICY}",
                      [item] + ([found.item] if found is not None else []),
                      {"threshold": threshold, "windowSeconds": _span(window) if window is not None and window not in _NEVER else None, "policyApplied": False, **extra})


def lockout_duration(ctx):
    attributes, item = _head(ctx, "AD-030")
    if attributes is None:
        return item
    duration, threshold = _integer(attributes.get("lockoutDuration"), -(1 << 63), 0), _integer(attributes.get("lockoutThreshold"), 0, 65535)
    if duration is None:
        return _bad_value(ctx, "AD-030", item, "lockoutDuration")
    found, rows = _psos(ctx)
    entries = [{"name": row.get("name"), "durationSeconds": _span(row["lockoutDuration"]) if type(row.get("lockoutDuration")) is int else None,
                "manualUnlock": row.get("lockoutDuration") in _NEVER, "appliesCount": row.get("appliesCount"), "threshold": row.get("lockoutThreshold")}
               for row in rows or []]  # every PSO stays listed: a value that was not read must reach the organisation comparison as "unknown", never disappear
    if rows is None:
        note = _pso_unread(found)
    elif rows:
        note = (f" Domendan tashqari {len(rows)} ta PSO bor (amaldagi qiymat hisobga qarab farq qiladi, AD-031); bloklash muddatlari: "
                + _listed([f"{entry['name']} = {'qo‘lda ochish' if entry['manualUnlock'] else _age(entry['durationSeconds'])}" if entry["manualUnlock"] or entry["durationSeconds"] is not None
                           else f"{entry['name']} = o‘qilmadi" for entry in entries]) + ".")
    else:
        note = ""
    manual = duration in _NEVER
    idle = " Bloklash chegarasi 0 bo‘lgani uchun hisoblar bloklanmaydi va bu muddat amalda qo‘llanilmaydi." if threshold == 0 else ""
    text = "Bloklangan hisobni administrator qo‘lda ochishi kerak (muddat cheklanmagan)." if manual else f"Hisob {_duration(duration)} bloklanadi."
    return ctx.derive("AD-030", "observed", f"Domen siyosatida: {text}{idle}{note} {_NO_POLICY}", [item] + ([found.item] if found is not None else []),
                      {"durationSeconds": None if manual else _span(duration), "manualUnlock": manual, "threshold": threshold, "psoRead": rows is not None,
                       "psoCount": len(rows) if rows is not None else None, "psos": entries[:50], "policyApplied": False})


# ---- AD-031 ----------------------------------------------------------------------------------------------------------

def _public(row):
    keys = ("name", "precedence", "minLength", "history", "complexity", "reversible", "lockoutThreshold", "appliesCount", "appliesTruncated", "unknown")
    result = {key: row.get(key) for key in keys}
    for key in ("maxAge", "lockoutDuration", "lockoutWindow"):
        value = row.get(key)
        result[key + "Seconds"], result[key + "Never"] = (_span(value), value in _NEVER) if type(value) is int else (None, None)
    minimum = row.get("minAge")  # a minimum age of 0 means "no minimum": zero seconds, not "never"
    result["minAgeSeconds"], result["minAgeNever"] = ((0 if minimum == 0 else _span(minimum)), False) if type(minimum) is int else (None, None)
    result["appliesTo"] = [str(item) for item in (row.get("appliesTo") or [])[:5]]
    return result


def password_settings(ctx):
    found = ctx.section("AD-DIR-PSO")
    if found is None:
        return ctx.unusable("AD-031", "AD-DIR-PSO", "Maxsus parol siyosatlari (PSO)")
    complete = found.item.get("outcome") == "observed" and found.details["complete"] is True
    if not complete:
        outcome = found.item.get("outcome") if found.item.get("outcome") in {"permission_denied", "error"} else "not_checked"
        return ctx.derive("AD-031", outcome, (found.item.get("reason") or "PSO ro‘yxati to‘liq o‘qilmadi.") + " PSO konteyneri odatda faqat Domain Admins (yoki unga delegatsiya qilingan) hisobi o‘qiydi; "
                          "«PSO yo‘q» deb olinmadi.", [found.item], {"psoRead": False})
    rows = found.details.get("psos")
    if not isinstance(rows, list) or found.details.get("count") != len(rows) or any(not isinstance(row, dict) for row in rows):
        return ctx.derive("AD-031", "not_checked", "PSO yozuvlari kutilgan shaklda emas; baholanmadi.", [found.item])
    effective = found.details.get("effective") if isinstance(found.details.get("effective"), dict) else {}
    public = [_public(row) for row in rows]
    duplicate = bool(found.details.get("duplicatePrecedence"))
    accounts = effective.get("accounts") if isinstance(effective.get("accounts"), list) else []
    resolved = [{"sam": item.get("sam"), "sid": item.get("sid"), "resultantPso": item.get("resultantPso")} for item in accounts if isinstance(item, dict)]
    details = {"psos": public[:200], "count": len(rows), "duplicatePrecedence": duplicate, "policyApplied": False,
               "effective": {"read": effective.get("read") is True, "reason": effective.get("reason"), "total": effective.get("total"), "notSeen": effective.get("notSeen"),
                             "accounts": resolved[:200], "withPso": sum(1 for item in resolved if item["resultantPso"])}}
    if not rows:
        return ctx.derive("AD-031", "observed", "Password Settings Container o‘qildi va unda PSO yo‘q: barcha hisoblarga domenning asosiy siyosati tatbiq etiladi (AD-025 ... AD-030). "
                          "PSO yo‘qligi shu hisobga ko‘ringan konteyner bo‘yicha aytilmoqda.", [found.item], details)
    lines = _listed([f"{row['name']} (ustuvorlik {row['precedence']}, {row['appliesCount']} ta obyektga)" for row in public], 5)
    text = f"{len(rows)} ta PSO o‘qildi: {lines}."
    if duplicate:
        text += " Ba’zi PSO larda ustuvorlik takrorlangan: ular bir hisobga tatbiq etilsa, qaysi biri amal qilishi aniq bo‘lmaydi."
    if effective.get("read") is True and resolved:
        with_pso = [item for item in resolved if item["resultantPso"]]
        text += (f" {len(resolved)} ta imtiyozli foydalanuvchining {len(with_pso)} tasi uchun katalog amaldagi PSO ni (msDS-ResultantPSO) qaytardi; "
                 f"qolgan {len(resolved) - len(with_pso)} tasi uchun qiymat ko‘rinmadi (PSO yo‘q yoki atribut ko‘rinmaydi: bu ikkisi farqlanmaydi).")
    else:
        why = {"psos_incomplete": "PSO ro‘yxati to‘liq emas", "privileged_unread": "imtiyozli guruhlar o‘qilmagan", "no_privileged_users": "imtiyozli foydalanuvchi topilmadi",
               "no_pso": "PSO yo‘q"}.get(effective.get("reason"), effective.get("reason") or "o‘qilmadi")
        text += f" Imtiyozli hisoblarning amaldagi PSO si o‘qilmadi ({why}): bu hisoblarga qaysi siyosat tatbiq etilgani tasdiqlanmadi."
    return ctx.derive("AD-031", "observed", text + f" PSO qiymatlari tashkilot mezoni bilan solishtirilmaguncha baholanmaydi. {_NO_POLICY}", [found.item], details)


# ---- AD-032 ----------------------------------------------------------------------------------------------------------

def reversible_encryption(ctx):
    attributes, head, failure = _head_state(ctx)
    flags = _integer(attributes.get("pwdProperties"), 0, (1 << 31) - 1) if attributes is not None else None
    if attributes is not None and flags is None:
        failure = ("not_checked", "Domen siyosatida pwdProperties qiymati yo‘q yoki yaroqsiz; baholanmadi.", [head])
    domain_on = None if flags is None else bool(flags & 16)
    found, rows = _psos(ctx)
    users, computers = ctx.section("AD-DIR-USERS"), ctx.section("AD-DIR-COMPUTERS")
    counts = {}
    for name, section in (("users", users), ("computers", computers)):
        entry = section.details.get("flags", {}).get("reversibleEncryption") if section is not None and isinstance(section.details.get("flags"), dict) else None
        counts[name] = entry["count"] if isinstance(entry, dict) and type(entry.get("count")) is int else None
    accounts = sum(value for value in counts.values() if value)
    psos = [row for row in rows or [] if row.get("reversible") is True and _applied(row)]
    idle = [row for row in rows or [] if row.get("reversible") is True and not _applied(row)]
    unknown = [row for row in rows or [] if type(row.get("reversible")) is not bool]  # a value that was not read (or is not a boolean) is not "off"
    sources = ([head] if flags is not None else []) + [section.item for section in (found, users, computers) if section is not None]
    complete_accounts = (users is not None and computers is not None and users.item.get("outcome") == "observed" and computers.item.get("outcome") == "observed"
                         and users.details["complete"] and computers.details["complete"] and not users.details.get("unknown") and not computers.details.get("unknown")
                         and None not in counts.values())
    details = {"domainPolicy": domain_on, "psos": [{"name": row.get("name"), "appliesCount": row.get("appliesCount")} for row in psos][:50], "psoRead": rows is not None,
               "psosUnknown": [{"name": row.get("name"), "appliesCount": row.get("appliesCount")} for row in unknown][:50],
               "accounts": counts, "accountsComplete": complete_accounts, "policyApplied": False}
    causes = []
    if domain_on:
        causes.append("domen siyosati (qaytariladigan shifrlash yoqilgan; boshqa nazorat AD-REVERSIBLE da qayd etilgan)")
    if psos:
        causes.append(f"{len(psos)} ta PSO ({_listed([row['name'] for row in psos], 4)})")
    if accounts:
        causes.append(f"{accounts} ta hisob (ENCRYPTED_TEXT_PWD_ALLOWED; AD-020 da qayd etilgan)")
    if causes:
        result = ctx.derive("AD-032", "finding", "Parol qaytariladigan shaklda saqlanishi mumkin: " + "; ".join(causes) + ". Bu shifr paroldan ochiladi: DC bazasi ochilsa parollar tiklanishi mumkin."
                            + ("" if rows is not None else _pso_unread(found)) + ("" if flags is not None else " Domen siyosati o‘qilmadi."), sources, details)
        if psos:
            ctx.add_finding("AD-032", "Maxsus parol siyosatida (PSO) qaytariladigan shifrlash yoqilgan", "Yuqori", result,
                            "PSO da qaytariladigan shifrlashni o‘chirish imkonini (CHAP/Digest kabi eski ilova talabini) administrator bilan tekshiring. " + _ADVICE)
        elif domain_on and not ctx.held("AD-REVERSIBLE") and not accounts:
            ctx.add_finding("AD-032", "Domen siyosatida qaytariladigan shifrlash yoqilgan", "Yuqori", result,
                            "Qaytariladigan shifrlashni o‘chirish imkonini administrator bilan tekshiring. " + _ADVICE)
        elif accounts and not domain_on and not ctx.held("AD-020"):
            ctx.add_finding("AD-032", "Hisoblarda qaytariladigan shifrlash bayrog‘i yoqilgan", "Yuqori", result,
                            "Bayroqni o‘chirish imkonini hisob egasi bilan tekshiring. " + _ADVICE)
        return result
    if failure is not None:
        return ctx.derive("AD-032", *failure)
    if rows is None or unknown or not complete_accounts:
        missing = (([] if rows is not None else ["PSO lar"]) + ([f"{len(unknown)} ta PSO ning qaytariladigan shifrlash qiymati ({_listed([str(row.get('name')) for row in unknown], 4)})"] if unknown else [])
                   + ([] if complete_accounts else ["hisob bayroqlari (foydalanuvchi va kompyuter)"]))
        return ctx.derive("AD-032", "observed", "Domen siyosatida qaytariladigan shifrlash yoqilmagan, lekin to‘liq o‘qilmagan qism bor: " + ", ".join(missing)
                          + ". Ularda yoqilgan sozlama bo‘lishi mumkin, shu sababli o‘tdi deb belgilanmadi.", sources, details)
    tail = f" Hech kimga tatbiq etilmagan {len(idle)} ta PSO uni yoqadi, lekin ta’sir qilmaydi." if idle else ""
    return ctx.derive("AD-032", "pass", f"Qaytariladigan shifrlash domen siyosatida, {len(rows)} ta PSO da va barcha hisob bayroqlarida yoqilmagan.{tail}", sources, details)


STEPS = ((minimum_length, ("AD-025",)), (complexity, ("AD-026",)), (history, ("AD-027",)), (ages, ("AD-028",)), (lockout_threshold, ("AD-029",)), (lockout_duration, ("AD-030",)),
         (password_settings, ("AD-031",)), (reversible_encryption, ("AD-032",)))
