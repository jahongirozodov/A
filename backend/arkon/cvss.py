"""CVSS 3.1 and 4.0 vectors and base scores exactly as a source published them (VUL-04).

A vector is parsed and validated against the metric tables of its own version. The base score is the number the
source gave; it is range-checked and never replaced. For 3.1 the score can also be recomputed from the vector, but
only to detect a published score that contradicts its own vector: the source value stays what is stored and shown
and a contradiction is flagged, never corrected. CVSS 4.0 scores come from a lookup table that is not
reproduced here, so a 4.0 score is taken from the source and only its vector is checked. A version this module does
not know (2.0, 3.0) is not read at all. An absent score is unknown, never zero.
"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
import re


VERSIONS = ("3.1", "4.0")
# Qualitative rating scale shared by 3.1 and 4.0 (FIRST specification, "Qualitative Severity Rating Scale").
RATING_LABELS = {"none": "Yo‘q", "low": "Past", "medium": "O‘rta", "high": "Yuqori", "critical": "Kritik"}
_ORDER = ("none", "low", "medium", "high", "critical")

_V31_BASE = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN"}
_V31_OPTIONAL = {"E": "XHFPU", "RL": "XUWTO", "RC": "XCRU", "CR": "XHML", "IR": "XHML", "AR": "XHML",
                 "MAV": "XNALP", "MAC": "XLH", "MPR": "XNLH", "MUI": "XNR", "MS": "XUC",
                 "MC": "XNLH", "MI": "XNLH", "MA": "XNLH"}
_V40_BASE = {"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA", "VC": "HLN", "VI": "HLN", "VA": "HLN",
             "SC": "HLN", "SI": "HLN", "SA": "HLN"}
_V40_OPTIONAL = {"E": "XAPU", "CR": "XHML", "IR": "XHML", "AR": "XHML", "MAV": "XNALP", "MAC": "XLH", "MAT": "XNP",
                 "MPR": "XNLH", "MUI": "XNPA", "MVC": "XHLN", "MVI": "XHLN", "MVA": "XHLN", "MSC": "XHLN",
                 "MSI": "XSHLN", "MSA": "XSHLN", "S": "XNP", "AU": "XNY", "R": "XAUI", "V": "XDC", "RE": "XLMH"}
_V40_USAGE = {"U": ("X", "Clear", "Green", "Amber", "Red")}
_TABLES = {"3.1": (_V31_BASE, _V31_OPTIONAL, {}), "4.0": (_V40_BASE, _V40_OPTIONAL, _V40_USAGE)}
_VECTOR = re.compile(r"CVSS:(3\.1|4\.0)(?:/[A-Za-z]{1,3}:[A-Za-z]{1,6})+")
_SCORE = re.compile(r"(?:10(?:\.0)?|[0-9](?:\.[0-9])?)")

_WEIGHT_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_WEIGHT_AC = {"L": 0.77, "H": 0.44}
_WEIGHT_UI = {"N": 0.85, "R": 0.62}
_WEIGHT_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_WEIGHT_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def parse_vector(vector: object, version: str | None = None) -> dict[str, str]:
    """Return the metric values of a vector, or raise ValueError when it is not valid for its own version."""
    if not isinstance(vector, str) or len(vector) > 512 or _VECTOR.fullmatch(vector) is None:
        raise ValueError("CVSS vektori CVSS:3.1/... yoki CVSS:4.0/... shaklida bo‘lishi kerak.")
    found = vector[5:8]
    if version is not None and version != found:
        raise ValueError("CVSS vektorining versiyasi e’lon qilingan versiyaga mos emas.")
    base, optional, special = _TABLES[found]
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        name, _, value = part.partition(":")
        allowed = base.get(name) or optional.get(name) or special.get(name)
        if allowed is None or value not in allowed:
            raise ValueError("CVSS vektorida noma’lum metrika yoki qiymat bor.")
        if name in metrics:
            raise ValueError("CVSS vektorida metrika takrorlangan.")
        metrics[name] = value
    if set(base) - set(metrics):
        raise ValueError("CVSS vektorida barcha asosiy metrikalar bo‘lishi kerak.")
    return metrics


def rating(score: float | int) -> str:
    """Qualitative scale key (none, low, medium, high, critical) of a base score."""
    if score <= 0:
        return "none"
    return "low" if score < 4 else "medium" if score < 7 else "high" if score < 9 else "critical"


def rating_label(score: float | int) -> str:
    return RATING_LABELS[rating(score)]


def highest_rating(scores) -> str | None:
    values = [rating(score) for score in scores]
    return max(values, key=_ORDER.index) if values else None


def _roundup(value: float) -> float:
    whole = round(value * 100000)
    return whole / 100000.0 if whole % 10000 == 0 else (whole // 10000 + 1) / 10.0


def base_score_v31(vector: str) -> float:
    """The CVSS 3.1 base score a vector implies (FIRST specification section 7.1)."""
    metrics = parse_vector(vector, "3.1")
    changed = metrics["S"] == "C"
    isc_base = 1 - (1 - _WEIGHT_CIA[metrics["C"]]) * (1 - _WEIGHT_CIA[metrics["I"]]) * (1 - _WEIGHT_CIA[metrics["A"]])
    impact = 7.52 * (isc_base - 0.029) - 3.25 * (isc_base - 0.02) ** 15 if changed else 6.42 * isc_base
    exploitability = (8.22 * _WEIGHT_AV[metrics["AV"]] * _WEIGHT_AC[metrics["AC"]]
                      * _WEIGHT_PR["C" if changed else "U"][metrics["PR"]] * _WEIGHT_UI[metrics["UI"]])
    if impact <= 0:
        return 0.0
    return _roundup(min((impact + exploitability) * (1.08 if changed else 1), 10))


def _score(value: object) -> float:
    if type(value) not in (int, float) or isinstance(value, bool) or value != value:
        raise ValueError("CVSS bazaviy bali son bo‘lishi kerak.")
    try:
        text = format(Decimal(str(value)).normalize(), "f")
    except InvalidOperation as exc:
        raise ValueError("CVSS bazaviy bali yaroqsiz.") from exc
    if _SCORE.fullmatch(text if "." in text else text + ".0") is None:
        raise ValueError("CVSS bazaviy bali 0.0–10.0 oralig‘ida va bitta o‘nlik xonali bo‘lishi kerak.")
    return float(value)


def validate_metric(raw: object) -> dict:
    """Normalise one published metric. The score is the source's; ``scoreMatchesVector`` is None where it cannot be recomputed."""
    if not isinstance(raw, dict) or raw.keys() - {"version", "vector", "baseScore", "source", "type"}:
        raise ValueError("CVSS yozuvida faqat version, vector, baseScore, source va type maydonlari bo‘ladi.")
    version = raw.get("version")
    if version not in VERSIONS:
        raise ValueError("Faqat CVSS 3.1 va 4.0 qo‘llanadi.")
    parse_vector(raw.get("vector"), version)
    score = _score(raw.get("baseScore"))
    source, kind = raw.get("source"), raw.get("type")
    if not isinstance(source, str) or not 1 <= len(source) <= 128 or not source.isprintable() or source != source.strip():
        raise ValueError("CVSS manbasi yaroqsiz.")
    if kind not in ("Primary", "Secondary"):
        raise ValueError("CVSS yozuvi turi Primary yoki Secondary bo‘lishi kerak.")
    matches = None
    if version == "3.1":
        matches = abs(base_score_v31(raw["vector"]) - score) < 0.05
    return {"version": version, "vector": raw["vector"], "baseScore": score, "severity": rating(score),
            "source": source, "type": kind, "scoreMatchesVector": matches}
