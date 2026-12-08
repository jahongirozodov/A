"""Assessment of operator-supplied configuration, isolated from live audit verdicts."""
from __future__ import annotations

import hashlib
import json

from .apparmor_configuration import evaluate_apparmor_configuration
from .device_configuration import DEVICE_EVALUATORS
from .fgpp_configuration import evaluate_fgpp_configuration
from .network import check
from .storage import canonical
from .windows_configuration import evaluate_windows_configuration


_CONFIGURATION_FORMAT_PREFIXES = ("arkon-platform-evidence-", "arkon-device-evidence-")
PLATFORM_CONFIGURATION_FORMAT = "arkon-platform-evidence-v1"
DEVICE_CONFIGURATION_FORMAT = "arkon-device-evidence-v1"
MAX_CONFIGURATION_ROWS = 500
_EVALUATORS = {
    PLATFORM_CONFIGURATION_FORMAT: {
        "windows": evaluate_windows_configuration,
        "linux": evaluate_apparmor_configuration,
        "activeDirectory": evaluate_fgpp_configuration,
    },
    DEVICE_CONFIGURATION_FORMAT: DEVICE_EVALUATORS,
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
            raise ValueError("Konfiguratsiya dalili JSON faylida maydon takrorlangan.")
        seen.add(folded)
        result[key] = value
    return result


def decode_import_json(text):
    marked_objects, derived_objects = {}, {}

    def has_derived_rows(value):
        return isinstance(value, list) and any(id(row) in derived_objects for row in value)

    def keep_marker(pairs):
        result = dict(pairs)
        for key, value in pairs:
            name = key.casefold()
            if name == "format" and isinstance(value, str) and value.strip().casefold().startswith(_CONFIGURATION_FORMAT_PREFIXES):
                marked_objects[id(result)] = result
            if ((name == "provenance" and id(value) in marked_objects) or
                    (name == "snapshot" and id(value) in derived_objects) or
                    (name in {"devices", "assets"} and has_derived_rows(value))):
                derived_objects[id(result)] = result
        return result

    payload = json.loads(text, object_pairs_hook=keep_marker)
    if id(payload) in derived_objects or has_derived_rows(payload):
        raise ValueError("Saqlangan konfiguratsiya natijasi o‘rniga asl JSON dalil faylini tanlang.")
    if id(payload) not in marked_objects:
        return payload, None
    payload = json.loads(text, object_pairs_hook=_without_duplicate_fields)
    evidence_format = payload.get("format")
    if not isinstance(evidence_format, str) or evidence_format not in _EVALUATORS:
        raise ValueError("Konfiguratsiya dalilining format maydoni yaroqsiz.")
    return payload, evidence_format


def configuration_snapshot_format(snapshot):
    source = snapshot.get("provenance")
    if snapshot.get("source") != "import" or not isinstance(source, dict):
        return None
    evidence_format = source.get("format")
    return evidence_format if isinstance(evidence_format, str) and evidence_format in _EVALUATORS else None


def is_configuration_snapshot(snapshot):
    return configuration_snapshot_format(snapshot) is not None


def configuration_sections(row, evidence_format):
    evaluators = _EVALUATORS[evidence_format]
    sections = {key: row[key] for key in evaluators if key in row}
    if not sections:
        raise ValueError("Konfiguratsiya dalilida quyidagi bo‘limlardan biri kerak: " + ", ".join(evaluators) + ".")
    return sections


def configuration_checks(address, sections, provenance, duplicate=False):
    results = []
    evidence_format = provenance["format"]
    method = "offline_device_configuration" if evidence_format == DEVICE_CONFIGURATION_FORMAT else "offline_platform_configuration"
    for section, evaluator in _EVALUATORS[evidence_format].items():
        if section not in sections:
            continue
        for identifier, title, assessment, details, reason in evaluator(None if duplicate else sections[section]):
            if duplicate:
                reason = "Bu qurilma yozuvi faylda takrorlangan."
            text = f"{_ASSESSMENT_TEXT[assessment]} {reason}"
            proof = {"method": method, "source": "import", "target": address,
                     "provenance": provenance, "details": {"assessment": assessment, "izoh": text, **details}}
            proof["sha256"] = hashlib.sha256(canonical(proof)).hexdigest()
            outcome = "not_checked" if assessment == "not_checked" else "observed"
            item = check(identifier, title, outcome, proof, text)
            item["assessment"] = assessment
            results.append(item)
    return results
