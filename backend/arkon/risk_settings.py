"""SET-13: the organisation's settings of the risk engine, kept inside the versioned security policy (``policy.riskSettings``).

The risk formula itself (``risk_model``: the matrix, the steps, the order of the factors) is fixed and documented; only the numbers the TZ
calls settings are exposed here, each with a stated range and the default that applies when the field is absent:

* ``epssStaleAfterDays``: an EPSS value older than this is shown but not used (default 30).
* ``epssBands``: the lowest EPSS value of the likelihood bands «Juda yuqori», «Yuqori» and «O‘rta» (default 0.5, 0.1, 0.01); strictly
  descending. A value below the last band gives «Past».
* ``defaultLikelihood``: the likelihood taken when neither KEV nor a usable EPSS value exists (default «O‘rta»; it may not be lowered:
  missing data never lowers a risk). The result stays provisional.
* ``exposureSteps``: how many likelihood steps an operator-declared internet-facing device adds (1 or 2, default 1).
* ``mitigationSteps``: how many steps a valid confirmed mitigation removes (0 or 1, default 1; 0 gives no credit at all).
* ``criticalityDefaults``: a criticality (1 ... 4) per device category that applies only where neither the operator (device or group) nor the policy
  (device) set one. Categories without an entry stay «belgilanmagan». It is the administrator's stated decision, shown as such in the explanation.

Every change is a new policy version (``policy_versions``), the settings are part of the digest a re-assessment compares (``risk_inputs.policy_digest``),
and an assessment never reads anything else: a stored value of the wrong shape is ignored field by field and the default is used.
"""
from __future__ import annotations

# This module is read by ``risk_model`` and so imports nothing from the risk modules; ``test_risk_settings`` checks that the
# constants below are the ones ``risk_model`` and ``risk_inputs`` document.
LIKELIHOODS = ["Past", "O‘rta", "Yuqori", "Juda yuqori"]
DEFAULT_LIKELIHOOD = 1
EXPOSURE_STEPS = 1
MITIGATION_STEPS = 1
CRITICALITY_NAMES = {1: "Past", 2: "O‘rta", 3: "Yuqori", 4: "Kritik"}
CATEGORIES = ("server", "workstation", "network", "camera", "printer", "other")
CATEGORY_NAMES = {"server": "Serverlar", "workstation": "Ish stansiyalari", "network": "Tarmoq qurilmalari", "camera": "Kameralar va NVR",
                  "printer": "Printerlar va IT IoT", "other": "Boshqa / noma’lum"}

STALE_DEFAULT = 30
BAND_NAMES = ("veryHigh", "high", "medium")
BAND_DEFAULTS = {"veryHigh": 0.5, "high": 0.1, "medium": 0.01}
BAND_RANGES = {"veryHigh": (0.2, 0.9), "high": (0.05, 0.5), "medium": (0.005, 0.1)}
BAND_LABELS = {"veryHigh": "«Juda yuqori» ehtimol (EPSS kamida)", "high": "«Yuqori» ehtimol (EPSS kamida)", "medium": "«O‘rta» ehtimol (EPSS kamida)"}
LIKELIHOOD_CHOICES = tuple(LIKELIHOODS[DEFAULT_LIKELIHOOD:3])  # O‘rta, Yuqori: never below the stated default
FIELDS = {"epssStaleAfterDays", "epssBands", "defaultLikelihood", "exposureSteps", "mitigationSteps", "criticalityDefaults"}

DEFAULTS = {"epssStaleAfterDays": STALE_DEFAULT, "epssBands": dict(BAND_DEFAULTS), "defaultLikelihood": LIKELIHOODS[DEFAULT_LIKELIHOOD],
            "exposureSteps": EXPOSURE_STEPS, "mitigationSteps": MITIGATION_STEPS, "criticalityDefaults": {}}

DESCRIPTION = [
    {"field": "epssStaleAfterDays", "label": "EPSS ma’lumoti eskirish muddati (kun)", "type": "integer", "min": 1, "max": 365, "default": STALE_DEFAULT,
     "help": "Bu muddatdan eski EPSS qiymati ko‘rsatiladi, lekin ehtimolni belgilashda hisobga olinmaydi."},
    {"field": "epssBands.veryHigh", "label": BAND_LABELS["veryHigh"], "type": "number", "min": BAND_RANGES["veryHigh"][0], "max": BAND_RANGES["veryHigh"][1],
     "default": BAND_DEFAULTS["veryHigh"], "help": "Shu qiymat va undan yuqori EPSS «Juda yuqori» ehtimol beradi (KEV ro‘yxatida bo‘lsa har doim «Juda yuqori»)."},
    {"field": "epssBands.high", "label": BAND_LABELS["high"], "type": "number", "min": BAND_RANGES["high"][0], "max": BAND_RANGES["high"][1],
     "default": BAND_DEFAULTS["high"], "help": "Yuqoridagidan past bo‘lishi shart."},
    {"field": "epssBands.medium", "label": BAND_LABELS["medium"], "type": "number", "min": BAND_RANGES["medium"][0], "max": BAND_RANGES["medium"][1],
     "default": BAND_DEFAULTS["medium"], "help": "Undan past EPSS «Past» ehtimol beradi."},
    {"field": "defaultLikelihood", "label": "KEV va EPSS yo‘q bo‘lganda ehtimol", "type": "choice", "choices": list(LIKELIHOOD_CHOICES), "default": LIKELIHOODS[DEFAULT_LIKELIHOOD],
     "help": "Ma’lumot yo‘qligi xavfni pasaytirmaydi, shuning uchun «O‘rta»dan past tanlab bo‘lmaydi. Baho baribir dastlabki deb belgilanadi."},
    {"field": "exposureSteps", "label": "Internetga ochiq qurilma: ehtimol qadami", "type": "integer", "min": 1, "max": 2, "default": EXPOSURE_STEPS,
     "help": "Operator qurilmani internetga ochiq deb belgilagan bo‘lsa, ehtimol shuncha pog‘onaga oshadi."},
    {"field": "mitigationSteps", "label": "Tasdiqlangan himoya chorasi: ehtimol qadami", "type": "integer", "min": 0, "max": 1, "default": MITIGATION_STEPS,
     "help": "Yaroqli, muddati o‘tmagan chora ehtimolni shuncha pog‘onaga kamaytiradi; 0 bo‘lsa choralar xavfni pasaytirmaydi."},
    {"field": "criticalityDefaults", "label": "Qurilma turi bo‘yicha standart muhimlik", "type": "map", "keys": list(CATEGORIES), "values": {str(k): v for k, v in CRITICALITY_NAMES.items()},
     "default": {}, "help": "Faqat operator (qurilma yoki guruh) va siyosat (qurilma) muhimlik belgilamagan qurilmaga qo‘llanadi. Tur ko‘rsatilmasa «belgilanmagan» qoladi."},
]


def _number(value):
    return type(value) in (int, float) and value == value and abs(value) != float("inf")


def validate_risk_settings(value):
    """ValueError (Uzbek) for a settings object that cannot be used; the object itself is never changed.

    A field is either absent (its default applies) or present with a value of the right type: JSON ``null`` is a value of the wrong type
    here, never a way of saying «absent», so it is refused like any other wrong shape.
    """
    if not isinstance(value, dict):
        raise ValueError("Xavf dvigateli sozlamalari JSON obyekti bo‘lishi kerak.")
    if set(value) - FIELDS:
        raise ValueError("Xavf dvigateli sozlamalarida noma’lum maydon bor.")
    if "epssStaleAfterDays" in value:
        days = value["epssStaleAfterDays"]
        if type(days) is not int or not 1 <= days <= 365:
            raise ValueError("EPSS eskirish muddati 1–365 kun oralig‘idagi butun son bo‘lishi kerak.")
    if "epssBands" in value:
        bands = value["epssBands"]
        if not isinstance(bands, dict):
            raise ValueError("EPSS oraliqlari obyekt bo‘lishi kerak (veryHigh, high, medium); bo‘sh qiymat (null) qabul qilinmaydi.")
        if set(bands) - set(BAND_NAMES):
            raise ValueError("EPSS oraliqlarida faqat veryHigh, high va medium bo‘lishi mumkin.")
        merged = {**BAND_DEFAULTS, **bands}
        for name in BAND_NAMES:
            number, (lower, upper) = merged[name], BAND_RANGES[name]
            if not _number(number) or not lower <= number <= upper:
                raise ValueError(f"{BAND_LABELS[name]}: {lower}–{upper} oralig‘idagi son bo‘lishi kerak.")
        if not merged["veryHigh"] > merged["high"] > merged["medium"]:
            raise ValueError("EPSS oraliqlari kamayish tartibida bo‘lishi kerak: «Juda yuqori» > «Yuqori» > «O‘rta».")
    if "defaultLikelihood" in value:
        likelihood = value["defaultLikelihood"]
        if not isinstance(likelihood, str) or likelihood not in LIKELIHOOD_CHOICES:
            raise ValueError("Boshlang‘ich ehtimol «O‘rta» yoki «Yuqori» bo‘lishi kerak: ma’lumot yo‘qligi xavfni pasaytirmaydi.")
    for name, (lower, upper) in (("exposureSteps", (1, 2)), ("mitigationSteps", (0, 1))):
        if name in value:
            number = value[name]
            if type(number) is not int or not lower <= number <= upper:
                raise ValueError(f"«{name}» {lower}–{upper} oralig‘idagi butun son bo‘lishi kerak.")
    if "criticalityDefaults" in value:
        defaults = value["criticalityDefaults"]
        if not isinstance(defaults, dict):
            raise ValueError("Standart muhimlik obyekt bo‘lishi kerak (qurilma turi → 1–4); bo‘sh qiymat (null) qabul qilinmaydi.")
        if set(defaults) - set(CATEGORIES):
            raise ValueError("Standart muhimlik faqat qurilma turlari bo‘yicha beriladi: " + ", ".join(CATEGORIES) + ".")
        for category, level in defaults.items():
            if type(level) is not int or level not in CRITICALITY_NAMES:
                raise ValueError(f"«{CATEGORY_NAMES[category]}» uchun muhimlik 1–4 (Past … Kritik) bo‘lishi kerak.")


def effective(policy) -> dict:
    """The settings the formula uses: stored fields that are valid, the default for everything else. Never raises.

    Every stored field is checked on its own with the same rules the policy is saved under (``null`` and any other wrong shape included), so a
    damaged field falls back to its default while a valid field next to it still applies. The result always has all six fields in the right type.
    """
    result = {"epssStaleAfterDays": STALE_DEFAULT, "epssBands": dict(BAND_DEFAULTS), "defaultLikelihood": DEFAULTS["defaultLikelihood"],
              "exposureSteps": EXPOSURE_STEPS, "mitigationSteps": MITIGATION_STEPS, "criticalityDefaults": {}}
    stored = policy.get("riskSettings") if isinstance(policy, dict) else None
    if not isinstance(stored, dict):
        return result
    for name in FIELDS:  # a field of the wrong shape is skipped alone; a valid field next to it still applies
        if name not in stored:
            continue
        try:
            validate_risk_settings({name: stored[name]})
            if name == "epssBands":
                candidate = {**BAND_DEFAULTS, **stored[name]}
                if candidate["veryHigh"] > candidate["high"] > candidate["medium"]:
                    result[name] = {band: candidate[band] for band in BAND_NAMES}
            elif name == "criticalityDefaults":
                result[name] = {category: level for category, level in stored[name].items() if category in CATEGORIES}
            else:
                result[name] = stored[name]
        except (ValueError, TypeError, KeyError, AttributeError):
            continue
    return result


def epss_bands(settings) -> tuple:
    bands = settings["epssBands"]
    return ((bands["veryHigh"], 3), (bands["high"], 2), (bands["medium"], 1), (0.0, 0))


def default_likelihood_index(settings) -> int:
    return LIKELIHOODS.index(settings["defaultLikelihood"])


def is_default(policy) -> bool:
    stored = policy.get("riskSettings") if isinstance(policy, dict) else None
    return not stored or effective(policy) == effective({})


def view(policy) -> dict:
    """What the Settings page shows: the stored object, what applies, the defaults and the description of every field."""
    stored = policy.get("riskSettings") if isinstance(policy, dict) and isinstance(policy.get("riskSettings"), dict) else {}
    return {"stored": stored, "effective": effective(policy), "defaults": DEFAULTS, "fields": DESCRIPTION,
            "policyVersion": policy.get("version", 1) if isinstance(policy, dict) else 1,
            "note": "Formulaning o‘zi (matritsa va tartib) o‘zgarmaydi; faqat shu raqamlar sozlanadi. Har o‘zgarish siyosatning yangi versiyasi bo‘ladi."}
