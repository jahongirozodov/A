"""Organisation criteria for AD-025 ... AD-032, AD-035, AD-036, AD-040 and AD-042, applied to the copy that is read (see ``ad_org_policy``).

The derived controls (``ad_password_controls``, ``ad_directory_controls``, ``ad_host_controls``) stay ``observed`` where the verdict depends on the
organisation. This module compares the measured facts stored in their evidence with the criteria and writes the verdict, the criterion and the policy version
on the copy. With no criterion a control is left as the audit stored it. Whatever the evidence does not show (a password settings object that was not read, a
value that could not be parsed, a list that was cut) leaves the control without a ``pass``.

Criteria:

* ``platformThresholds`` (the existing fields): ``adPasswordLengthMin`` (AD-025), ``adPasswordHistoryMin`` (AD-027), ``adLockoutThresholdMax`` (AD-029; a threshold of 0
  switches lockout off and never satisfies it). They are compared with the domain-head value **and** with every password settings object that is applied to an object.
* ``adPolicy.maxPasswordAgeDays`` (AD-028: the longest accepted password age, "never expires" is outside it), ``minPasswordAgeDays`` (AD-028),
  ``lockoutDurationMinutes`` (AD-030: the shortest accepted lockout; a lockout only an administrator can lift satisfies it),
  ``krbtgtMaxAgeDays`` (AD-035), ``lmCompatibilityMin`` (AD-036), ``lapsCoverageMinPercent`` (AD-040) and ``requiredGpos`` (AD-042).

A weakness of a password settings object is recorded once, under AD-031; the controls of the individual settings name the PSO in their text but write no second
finding. A threshold the legacy domain checks (``AD-PASSWORD-MIN-LENGTH`` ...) already judged to be a finding is not written a second time either.
"""
from __future__ import annotations

from .ad_controls import DERIVED_METHOD
from .windows_policy import _criterion, _intact, _listed, _record

NUMBERS = {"maxPasswordAgeDays": (1, 3650), "minPasswordAgeDays": (1, 998), "lockoutDurationMinutes": (1, 99999), "krbtgtMaxAgeDays": (30, 3650),
           "lmCompatibilityMin": (0, 5), "lapsCoverageMinPercent": (1, 100)}
LISTS = {"requiredGpos": 200}
LABELS = {"maxPasswordAgeDays": "Parolning eng uzun amal qilish muddati (kun)", "minPasswordAgeDays": "Parolning eng qisqa amal qilish muddati (kun)",
          "lockoutDurationMinutes": "Hisobni bloklash muddati kamida (daqiqa)", "krbtgtMaxAgeDays": "krbtgt parolining eng katta yoshi (kun)",
          "lmCompatibilityMin": "LmCompatibilityLevel kamida (0–5)", "lapsCoverageMinPercent": "LAPS qamrovi kamida (%)", "requiredGpos": "AD: majburiy GPO lar (nomi)"}
THRESHOLDS = {"adPasswordLengthMin": (1, 65535), "adPasswordHistoryMin": (0, 65535), "adLockoutThresholdMax": (1, 65535)}
_DAY = 86400


def limits(policy):
    """The ``platformThresholds`` this module uses, when they are well-formed integers within their range."""
    value = policy.get("platformThresholds") if isinstance(policy, dict) else None
    if not isinstance(value, dict):
        return {}
    return {name: value[name] for name, (low, high) in THRESHOLDS.items() if type(value.get(name)) is int and low <= value[name] <= high}


def _control(device, identifier, outcomes=("observed",)):
    same = [item for item in device.get("checks", []) if item.get("id") == identifier]
    if len(same) != 1 or same[0].get("outcome") not in outcomes:
        return None
    proof = same[0].get("evidence")
    details = proof.get("details") if isinstance(proof, dict) else None
    if (not isinstance(proof, dict) or proof.get("method") != DERIVED_METHOD or not isinstance(details, dict) or details.get("control") != identifier
            or not isinstance(details.get("sources"), list) or not _intact(proof)):
        return None
    return same[0]


def _applied(row):
    return isinstance(row, dict) and type(row.get("appliesCount")) is int and row["appliesCount"] > 0


def _legacy_found(device, identifier):
    """True when the legacy domain check ``identifier`` was already judged a finding (by a platform threshold)."""
    same = [item for item in device.get("checks", []) if item.get("id") == identifier]
    return len(same) == 1 and same[0].get("outcome") == "finding"


def _rows(details):
    rows = details.get("psos")
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else None


def _verdict(snapshot, device, control, criterion, bad_domain, bad_pso, clear, code, title, severity, advice, domain_text, record=True, confidence=None):
    """Write the verdict: ``finding`` for any weakness (a finding record only for a domain-level cause that nothing else already records), ``pass`` when the
    comparison was complete, otherwise ``observed`` with what was compared."""
    if bad_domain or bad_pso:
        parts = ([domain_text.rstrip(".")] if bad_domain else []) + ([f"{len(bad_pso)} ta PSO ({_listed([str(row['name']) for row in bad_pso], 4)}) mezonga mos emas va hisoblarga tatbiq etilgan (AD-031)"] if bad_pso else [])
        _record(snapshot, device, control, "finding", "Tashkilot mezoniga mos kelmadi: " + "; ".join(parts) + ".", criterion, code if bad_domain and record else None, title, severity, advice)
    elif clear:
        _record(snapshot, device, control, "pass", domain_text, criterion)
    else:
        _record(snapshot, device, control, "observed", domain_text, criterion)


def _threshold(snapshot, device, policy, number, *, identifier, field, key, legacy, label, at_least, code, title, advice, unit):
    control = _control(device, identifier)
    if control is None or number is None:
        return
    details = control["evidence"]["details"]
    value = details.get(key)
    if type(value) is not int:
        return
    rows = _rows(details)
    criterion = _criterion(policy, {field: number})
    if at_least:
        weak = lambda item: type(item) is int and item < number
        word = f"kamida {number}"
    else:
        weak = lambda item: type(item) is int and (item == 0 or item > number)
        word = f"ko‘pi bilan {number} (0 — bloklash o‘chirilgan, mezonga mos emas)"
    bad_pso = [row for row in rows or [] if _applied(row) and weak(row.get("value"))]
    read = details.get("psoRead") is True and rows is not None and details.get("psoCount") == len(rows)
    bad_domain = weak(value)
    held = _legacy_found(device, legacy)
    ok = f"Domen siyosatidagi qiymat {value} {unit} ({word} kerak)" + ("; tashkilot mezoniga mos." if not bad_domain else "; mezonga mos emas.")
    if not bad_domain and not bad_pso and not read:
        ok += " Maxsus parol siyosatlari (PSO) to‘liq o‘qilmagan: ayrim hisoblarga boshqa qiymat tatbiq etilishi mumkin, o‘tdi deb belgilanmadi."
    _verdict(snapshot, device, control, criterion, bad_domain, bad_pso, read, code, title, "O‘rta", advice, ok, record=not held)


def _length(snapshot, device, policy, rules, found):
    _threshold(snapshot, device, policy, found.get("adPasswordLengthMin"), identifier="AD-025", field="adPasswordLengthMin", key="minLength", legacy="AD-PASSWORD-MIN-LENGTH",
               label="uzunlik", at_least=True, code="AD-POLICY-PASSWORD-LENGTH", title="Domen parol uzunligi tashkilot mezonidan past", unit="belgi",
               advice="Minimal parol uzunligini tashkilot mezoniga ko‘tarish haqida qaror qiling (yoki uzun parol iborasi siyosatini joriy eting). Audit siyosatni o‘zgartirmaydi.")


def _history(snapshot, device, policy, rules, found):
    _threshold(snapshot, device, policy, found.get("adPasswordHistoryMin"), identifier="AD-027", field="adPasswordHistoryMin", key="history", legacy="AD-PASSWORD-HISTORY",
               label="tarix", at_least=True, code="AD-POLICY-PASSWORD-HISTORY", title="Domen parollar tarixi tashkilot mezonidan qisqa", unit="ta parol",
               advice="Parollar tarixi uzunligini tashkilot mezoniga ko‘tarish haqida qaror qiling. Audit siyosatni o‘zgartirmaydi.")


def _lockout(snapshot, device, policy, rules, found):
    _threshold(snapshot, device, policy, found.get("adLockoutThresholdMax"), identifier="AD-029", field="adLockoutThresholdMax", key="threshold", legacy="AD-LOCKOUT-THRESHOLD",
               label="chegara", at_least=False, code="AD-POLICY-LOCKOUT-THRESHOLD", title="Hisobni bloklash chegarasi tashkilot mezoniga mos emas", unit="ta urinish",
               advice="Bloklash chegarasini tashkilot mezoni ichida belgilash haqida qaror qiling (0 qiymati bloklashni o‘chiradi). Audit siyosatni o‘zgartirmaydi.")


# ---- AD-028, AD-030 --------------------------------------------------------------------------------------------------

def _ages(snapshot, device, policy, rules, found):
    control = _control(device, "AD-028")
    longest, shortest = rules.get("maxPasswordAgeDays"), rules.get("minPasswordAgeDays")
    if control is None or (longest is None and shortest is None):
        return
    details = control["evidence"]["details"]
    unlimited, maximum, minimum = details.get("maxUnlimited"), details.get("maxAgeSeconds"), details.get("minAgeSeconds")
    if type(unlimited) is not bool or (not unlimited and type(maximum) is not int) or type(minimum) is not int:
        return
    rows = _rows(details)
    criterion = _criterion(policy, {name: value for name, value in (("maxPasswordAgeDays", longest), ("minPasswordAgeDays", shortest)) if value is not None})

    def long_age(row_unlimited, seconds):
        return longest is not None and (row_unlimited is True or (type(seconds) is int and seconds > longest * _DAY))

    def short_age(seconds):
        return shortest is not None and type(seconds) is int and seconds < shortest * _DAY

    bad = []
    if long_age(unlimited, maximum):
        bad.append("parol muddati " + ("cheklanmagan" if unlimited else f"{maximum // _DAY} kundan ortiq") + (f" (kerak: ko‘pi bilan {longest} kun)" if longest is not None else ""))
    if short_age(minimum):
        bad.append(f"minimal muddat {minimum // _DAY} kun (kerak: kamida {shortest} kun)")
    bad_pso = [row for row in rows or [] if _applied(row) and (long_age(row.get("maxUnlimited"), row.get("maxAgeSeconds")) or short_age(row.get("minAgeSeconds")))]
    # An applied PSO whose age was not read cannot be compared with the criterion it is judged by: that is "unknown", never "not weak".
    unread = [row for row in rows or [] if _applied(row) and ((row.get("maxUnlimited") is not True and type(row.get("maxAgeSeconds")) is not int)
                                                              or type(row.get("minAgeSeconds")) is not int)]
    read = details.get("psoRead") is True and rows is not None and details.get("psoCount") == len(rows) and not unread
    text = ("Domen siyosatidagi parol muddatlari tashkilot mezoniga mos." if not bad else "Domen siyosati: " + "; ".join(bad))
    if not bad and not bad_pso and unread:
        text += f" {len(unread)} ta PSO ning ({_listed([str(row.get('name')) for row in unread], 4)}) eng uzun yoki eng qisqa parol muddati o‘qilmadi: mezon bilan solishtirilmadi, o‘tdi deb belgilanmadi."
    elif not bad and not bad_pso and not read:
        text += " PSO lar to‘liq o‘qilmagan: ayrim hisoblarga boshqa muddat tatbiq etilishi mumkin, o‘tdi deb belgilanmadi."
    _verdict(snapshot, device, control, criterion, bool(bad), bad_pso, read, "AD-POLICY-PASSWORD-AGE", "Parol amal qilish muddati tashkilot mezoniga mos emas", "O‘rta",
             "Parolning maksimal va minimal muddatini tashkilot mezoniga moslashtirish haqida qaror qiling. Audit siyosatni o‘zgartirmaydi.", text)


def _duration(snapshot, device, policy, rules, found):
    control = _control(device, "AD-030")
    minutes = rules.get("lockoutDurationMinutes")
    if control is None or minutes is None:
        return
    details = control["evidence"]["details"]
    manual, seconds, threshold = details.get("manualUnlock"), details.get("durationSeconds"), details.get("threshold")
    if type(manual) is not bool or (not manual and type(seconds) is not int) or type(threshold) is not int:
        return
    criterion = _criterion(policy, {"lockoutDurationMinutes": minutes})
    if threshold == 0:
        _record(snapshot, device, control, "observed", "Bloklash chegarasi 0: hisob bloklanmaydi, shu sababli bloklash muddati amalda qo‘llanilmaydi va mezon bilan solishtirilmadi (AD-029).", criterion)
        return
    rows = _rows(details)
    short = lambda row_manual, value: row_manual is not True and type(value) is int and value < minutes * 60
    bad_pso = [row for row in rows or [] if _applied(row) and type(row.get("threshold")) is int and row["threshold"] != 0 and short(row.get("manualUnlock"), row.get("durationSeconds"))]
    # A PSO whose threshold or duration was not read cannot be compared: unknown, never "not weak" and never a finding built on a guess.
    unread = [row for row in rows or [] if _applied(row) and (type(row.get("threshold")) is not int or (row.get("manualUnlock") is not True and type(row.get("durationSeconds")) is not int))]
    read = details.get("psoRead") is True and rows is not None and details.get("psoCount") == len(rows) and not unread
    bad = short(manual, seconds)
    text = (f"Domen siyosatida bloklash muddati {seconds // 60} daqiqa (kerak: kamida {minutes})." if bad else
            ("Bloklangan hisobni administrator qo‘lda ochadi (mezonga mos)." if manual else f"Domen siyosatida bloklash muddati {seconds // 60} daqiqa (kamida {minutes} kerak); mezonga mos."))
    if not bad and not bad_pso and unread:
        text += f" {len(unread)} ta PSO ning ({_listed([str(row.get('name')) for row in unread], 4)}) bloklash chegarasi yoki muddati o‘qilmadi: mezon bilan solishtirilmadi, o‘tdi deb belgilanmadi."
    elif not bad and not bad_pso and not read:
        text += " PSO lar to‘liq o‘qilmagan: ayrim hisoblarga boshqa muddat tatbiq etilishi mumkin, o‘tdi deb belgilanmadi."
    _verdict(snapshot, device, control, criterion, bad, bad_pso, read, "AD-POLICY-LOCKOUT-DURATION", "Hisobni bloklash muddati tashkilot mezonidan qisqa", "O‘rta",
             "Bloklash muddatini tashkilot mezoniga ko‘tarish haqida qaror qiling. Audit siyosatni o‘zgartirmaydi.", text)


# ---- AD-031 ----------------------------------------------------------------------------------------------------------

def _pso_flaws(row, found, rules):
    """The reasons one applied PSO is weaker than the criteria (each criterion only when it is set)."""
    flaws = []
    if "adPasswordLengthMin" in found and type(row.get("minLength")) is int and row["minLength"] < found["adPasswordLengthMin"]:
        flaws.append(f"uzunlik {row['minLength']} < {found['adPasswordLengthMin']}")
    if "adPasswordHistoryMin" in found and type(row.get("history")) is int and row["history"] < found["adPasswordHistoryMin"]:
        flaws.append(f"tarix {row['history']} < {found['adPasswordHistoryMin']}")
    if "adLockoutThresholdMax" in found and type(row.get("lockoutThreshold")) is int and (row["lockoutThreshold"] == 0 or row["lockoutThreshold"] > found["adLockoutThresholdMax"]):
        flaws.append(f"bloklash chegarasi {row['lockoutThreshold']}")
    longest, shortest = rules.get("maxPasswordAgeDays"), rules.get("minPasswordAgeDays")
    if longest is not None and (row.get("maxAgeNever") is True or (type(row.get("maxAgeSeconds")) is int and row["maxAgeSeconds"] > longest * _DAY)):
        flaws.append("parol muddati uzun yoki cheklanmagan")
    if shortest is not None and type(row.get("minAgeSeconds")) is int and row["minAgeSeconds"] < shortest * _DAY:
        flaws.append("minimal muddat qisqa")
    minutes = rules.get("lockoutDurationMinutes")
    if (minutes is not None and type(row.get("lockoutThreshold")) is int and row["lockoutThreshold"] != 0 and row.get("lockoutDurationNever") is not True
            and type(row.get("lockoutDurationSeconds")) is int
            and row["lockoutDurationSeconds"] < minutes * 60):
        flaws.append("bloklash muddati qisqa")
    return flaws


def _psos(snapshot, device, policy, rules, found):
    control = _control(device, "AD-031")
    criteria = {**found, **{name: rules[name] for name in ("maxPasswordAgeDays", "minPasswordAgeDays", "lockoutDurationMinutes") if rules.get(name) is not None}}
    if control is None or not criteria:
        return
    details = control["evidence"]["details"]
    rows = _rows(details)
    if rows is None or details.get("count") != len(rows):
        return
    criterion = _criterion(policy, criteria)
    weak = [(row, flaws) for row in rows if _applied(row) for flaws in [_pso_flaws(row, found, rules)] if flaws]
    if weak:
        text = "; ".join(f"{row['name']} ({', '.join(flaws)})" for row, flaws in weak[:5])
        _record(snapshot, device, control, "finding", f"{len(weak)} ta PSO tashkilot mezonidan zaif va hisoblarga tatbiq etilgan: {text}.", criterion, "AD-POLICY-PSO-WEAKER",
                "Maxsus parol siyosati tashkilot mezonidan zaif", "O‘rta", "PSO qiymatlarini tashkilot mezoniga ko‘tarish yoki PSO ni olib tashlash haqida qaror qiling. Audit PSO ni o‘zgartirmaydi.")
        return
    unknown = [row["name"] for row in rows if row.get("unknown")]
    if unknown:
        _record(snapshot, device, control, "observed", f"PSO larning ba’zi qiymatlari o‘qilmadi ({_listed([str(name) for name in unknown], 4)}); mezon bilan to‘liq solishtirilmadi, o‘tdi deb belgilanmadi.", criterion)
        return
    _record(snapshot, device, control, "pass" if rows else "observed",
            ("Hisoblarga tatbiq etilgan barcha PSO lar tashkilot mezonidan zaif emas. Imtiyozli hisoblarning amaldagi PSO si alohida ko‘rsatilgan; atribut yo‘qligi «PSO yo‘q» ni isbotlamaydi."
             if rows else "Domenda PSO yo‘q: mezon faqat domen siyosatiga (AD-025, AD-027, AD-029) tatbiq etiladi."), criterion)


# ---- AD-035, AD-036, AD-040 ------------------------------------------------------------------------------------------

def _krbtgt(snapshot, device, policy, rules, found):
    control = _control(device, "AD-035", ("observed", "finding"))
    limit = rules.get("krbtgtMaxAgeDays")
    if control is None or limit is None:
        return
    age = control["evidence"]["details"].get("krbtgtAgeDays")
    if type(age) is not int:
        return
    criterion = _criterion(policy, {"krbtgtMaxAgeDays": limit})
    outcome = control["outcome"]  # a control that already has a finding of its own keeps it
    if age > limit:
        _record(snapshot, device, control, "finding", f"krbtgt paroli {age} kun oldin o‘zgargan, tashkilot mezoni ko‘pi bilan {limit} kun. " + control.get("reason", ""), criterion, "AD-POLICY-KRBTGT-AGE",
                "krbtgt paroli tashkilot mezonidan eski", "O‘rta", "krbtgt parolini ikki marta (replikatsiya oralig‘idan keyin) almashtirish rejasini tuzing. Audit parolni o‘zgartirmaydi.")
    else:
        _record(snapshot, device, control, outcome, f"krbtgt paroli {age} kun oldin o‘zgargan: tashkilot mezoniga ({limit} kun) mos. " + control.get("reason", ""), criterion)


def _lm(snapshot, device, policy, rules, found):
    control = _control(device, "AD-036")
    minimum = rules.get("lmCompatibilityMin")
    if control is None or minimum is None:
        return
    details = control["evidence"]["details"]
    level = details.get("lmCompatibilityLevel")
    if type(level) is not int or details.get("lmCompatibilityState") != "value":
        return
    criterion = _criterion(policy, {"lmCompatibilityMin": minimum})
    if level < minimum:
        _record(snapshot, device, control, "finding", f"LmCompatibilityLevel={level}, tashkilot mezoni kamida {minimum}. " + control.get("reason", ""), criterion, "AD-POLICY-NTLM-LEVEL",
                "NTLM autentifikatsiya darajasi tashkilot mezonidan past", "Yuqori", "LmCompatibilityLevel ni tashkilot mezoniga ko‘tarish rejasini ilovalar moslygi bilan tuzing. Audit sozlamani o‘zgartirmaydi.")
    elif details.get("lmListComplete") is not True:
        # the level itself is a valid row, but the answer it came from was cut short, repeated, invalid or short: that never proves a requirement
        _record(snapshot, device, control, "observed", f"LmCompatibilityLevel={level}: tashkilot mezoniga (kamida {minimum}) mos ko‘rinadi, lekin Windows sozlamalari javobi to‘liq emas "
                "(kesilgan, takrorlangan yoki yaroqsiz yozuv bor); o‘tdi deb belgilanmadi.", criterion)
    else:
        _record(snapshot, device, control, "pass", f"LmCompatibilityLevel={level}: tashkilot mezoniga (kamida {minimum}) mos. Faqat shu daraja solishtirildi; NTLM cheklovlari (RestrictNTLM) mezonga kirmaydi.", criterion)


def _laps(snapshot, device, policy, rules, found):
    control = _control(device, "AD-040")
    minimum = rules.get("lapsCoverageMinPercent")
    if control is None or minimum is None:
        return
    details = control["evidence"]["details"]
    percent, eligible = details.get("coveragePercent"), details.get("eligible")
    if type(percent) not in (int, float) or type(eligible) is not int or eligible < 1:
        return
    criterion = _criterion(policy, {"lapsCoverageMinPercent": minimum})
    if percent < minimum:
        _record(snapshot, device, control, "finding", f"LAPS muddat atributi {eligible} ta kompyuterdan {details.get('covered')} tasida ({percent}%) ko‘rinadi, tashkilot mezoni kamida {minimum}%. "
                "Ko‘rinmagan kompyuterlarda LAPS parol saqlamayotgan yoki atribut o‘qib bo‘lmayotgan bo‘lishi mumkin.", criterion, "AD-POLICY-LAPS-COVERAGE",
                "LAPS qamrovi tashkilot mezonidan past", "O‘rta", "LAPS siyosatini qolgan kompyuterlarga tatbiq etish haqida qaror qiling. Audit parolni o‘qimaydi.")
    elif details.get("computersComplete") is True and not details.get("unreadable") and details.get("osUnknown") == 0:
        _record(snapshot, device, control, "pass", f"LAPS muddat atributi {eligible} ta kompyuterdan {details.get('covered')} tasida ({percent}%) ko‘rinadi: tashkilot mezoniga (kamida {minimum}%) mos. "
                "Bu saqlangan parolning mavjudligini emas, muddat atributining ko‘rinishini bildiradi.", criterion)
    elif details.get("computersComplete") is True and not details.get("unreadable"):
        # Computers whose operating system is unknown are outside the count and may be Windows machines without LAPS: the percentage cannot be called compliant.
        _record(snapshot, device, control, "observed", f"LAPS muddat atributi {eligible} ta kompyuterdan {details.get('covered')} tasida ({percent}%) ko‘rinadi (mezon: kamida {minimum}%), "
                "lekin operatsion tizimi noma’lum yoki o‘qilmagan kompyuterlar qamrovga kiritilmagan: ular Windows bo‘lishi mumkin, shu sababli o‘tdi deb belgilanmadi.", criterion)


def _gpos(snapshot, device, policy, rules, found):
    control = _control(device, "AD-042", ("observed", "finding"))
    required = rules.get("requiredGpos")
    if control is None or required is None:
        return
    details = control["evidence"]["details"]
    gpos = details.get("gpos")
    if (details.get("sectionComplete") is not True or details.get("listTruncated") is not False or not isinstance(gpos, list) or details.get("count") != len(gpos)
            or any(not isinstance(row, dict) for row in gpos)):
        return
    criterion = _criterion(policy, {"requiredGpos": list(required)})
    by_name = {}
    for row in gpos:
        by_name.setdefault(str(row.get("name") or "").casefold(), []).append(row)
    missing, inactive, ambiguous, scoped = [], [], [], []
    for name in required:
        matches = by_name.get(name.strip().casefold(), [])
        if not matches:
            missing.append(name)
        elif len(matches) > 1:
            ambiguous.append(name)
        else:
            row = matches[0]
            if not row.get("linkCount") or not row.get("linkedEnabled") or (row.get("computerDisabled") and row.get("userDisabled")):
                inactive.append(name)
            elif row.get("wmiFilter"):
                scoped.append(name)
    keep_finding = control.get("outcome") == "finding"
    if missing or inactive:
        parts = ([f"katalogda yo‘q: {_listed(missing, 4)}"] if missing else []) + ([f"ulanmagan, ulanishi o‘chirilgan yoki ikkala qismi o‘chirilgan: {_listed(inactive, 4)}"] if inactive else [])
        _record(snapshot, device, control, "finding", "Tashkilotning majburiy GPO lari bajarilmagan: " + "; ".join(parts) + ". " + control.get("reason", ""), criterion, "AD-POLICY-GPO-REQUIRED",
                "Majburiy GPO mavjud emas yoki tatbiq etilmaydi", "O‘rta", "GPO ni yarating va domen/OU ga yoqilgan holda ulang yoki ro‘yxatni yangilang. Audit siyosatni o‘zgartirmaydi.")
        return
    if ambiguous:
        if not keep_finding:
            _record(snapshot, device, control, "observed", f"Majburiy GPO nomi bir nechta obyektga mos: {_listed(ambiguous, 4)}; qaysi biri talab qilinganligi aniq emas, o‘tdi deb belgilanmadi.", criterion)
        return
    if keep_finding:
        control["policyCriterion"] = criterion
        return
    note = f" WMI filtri bor (tatbiq doirasi tekshirilmadi): {_listed(scoped, 3)}." if scoped else ""
    _record(snapshot, device, control, "pass", f"Barcha {len(required)} ta majburiy GPO katalogda bor va domen, OU yoki saytga yoqilgan holda ulangan." + note
            + " GPO kimga amalda tatbiq etilishi (xavfsizlik filtri, meros, WMI) va ichidagi sozlamalar tekshirilmadi.", criterion)


# ---- the stages ------------------------------------------------------------------------------------------------------

STEPS = ((_length, ("AD-025",)), (_history, ("AD-027",)), (_ages, ("AD-028",)), (_lockout, ("AD-029",)), (_duration, ("AD-030",)), (_psos, ("AD-031",)),
         (_krbtgt, ("AD-035",)), (_lm, ("AD-036",)), (_laps, ("AD-040",)), (_gpos, ("AD-042",)))
