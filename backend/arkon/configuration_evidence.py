"""Assessment of operator-supplied platform evidence, isolated from live audit verdicts."""
from __future__ import annotations

import hashlib
import json

from .apparmor_configuration import evaluate_apparmor_configuration
from .fgpp_configuration import evaluate_fgpp_configuration
from .network import check
from .storage import canonical
from .windows_configuration import evaluate_windows_configuration


_CONFIGURATION_FORMAT_PREFIX = "arkon-platform-evidence-"
CONFIGURATION_FORMAT = _CONFIGURATION_FORMAT_PREFIX + "v1"
MAX_CONFIGURATION_ROWS = 500
_EVALUATORS = {
    "windows": evaluate_windows_configuration,
    "linux": evaluate_apparmor_configuration,
    "activeDirectory": evaluate_fgpp_configuration,
}
_ASSESSMENT_TEXT = {
    "pass": "Taqdim etilgan dalilda sozlama mezonga mos.",
    "finding": "Taqdim etilgan dalilda sozlama mezonga mos kelmadi.",
    "observed": "Taqdim etilgan dalilda sozlama qayd etildi.",
    "not_applicable": "Taqdim etilgan dalilda nazorat tatbiq etilmaydi.",
    "not_checked": "Taqdim etilgan dalilda xulosa uchun ma’lumot yetishmaydi.",
}


def _without_duplicate_fields(pairs):
    result, seen = {}, set()
    for key, value in pairs:
        folded = key.casefold()
        if folded in seen:
            raise ValueError("Platforma dalili JSON faylida maydon takrorlangan.")
        seen.add(folded)
        result[key] = value
    return result


def decode_import_json(text):
    configuration_objects = []

    def keep_marker(pairs):
        result = dict(pairs)
        if any(key.casefold() == "format" and isinstance(value, str) and value.startswith(_CONFIGURATION_FORMAT_PREFIX)
               for key, value in pairs):
            configuration_objects.append(result)
        return result

    payload = json.loads(text, object_pairs_hook=keep_marker)
    configuration = any(payload is candidate for candidate in configuration_objects)
    if configuration:
        payload = json.loads(text, object_pairs_hook=_without_duplicate_fields)
        if payload.get("format") != CONFIGURATION_FORMAT:
            raise ValueError("Platforma dalilining format maydoni yaroqsiz.")
    return payload, configuration


def is_configuration_snapshot(snapshot):
    source = snapshot.get("provenance")
    return snapshot.get("source") == "import" and isinstance(source, dict) and source.get("format") == CONFIGURATION_FORMAT


def configuration_sections(row):
    sections = {key: row[key] for key in _EVALUATORS if key in row}
    if not sections:
        raise ValueError("Platforma dalili uchun windows, linux yoki activeDirectory bo‘limi kerak.")
    return sections


def configuration_checks(address, sections, provenance, duplicate=False):
    results = []
    for platform, evaluator in _EVALUATORS.items():
        if platform not in sections:
            continue
        for identifier, title, assessment, details, reason in evaluator(None if duplicate else sections[platform]):
            if duplicate:
                reason = "Bu qurilma yozuvi faylda takrorlangan."
            text = f"{_ASSESSMENT_TEXT[assessment]} {reason}"
            proof = {"method": "offline_platform_configuration", "source": "import", "target": address,
                     "provenance": provenance, "details": {"assessment": assessment, "izoh": text, **details}}
            proof["sha256"] = hashlib.sha256(canonical(proof)).hexdigest()
            outcome = "not_checked" if assessment == "not_checked" else "observed"
            item = check(identifier, title, outcome, proof, text)
            item["assessment"] = assessment
            results.append(item)
    return results
