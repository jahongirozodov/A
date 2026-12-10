"""REP-05, 13, 14, 15: normative documents, the mapping of checks to clauses, and the four compliance states.

The organisation's *normative catalogue* (``settings["compliance"]``) holds

* ``documents``: a normative document constructor entry (name, number, date, version, scope of application) and
* ``requirements``: its clauses. A clause names its document and clause number and is *mapped* to one or more checks (``checkIds``). The mapping is
  many-to-many: one check may be named by clauses of several documents, one clause may name several checks.

Every save is one immutable numbered version (``normative_versions`` in the store): who, when, why, SHA-256 and what changed against the previous version.
An audit keeps the catalogue it was judged with (``compliance`` and ``complianceUsed``), so an old report never changes when the catalogue is edited.

Each clause is in exactly one of four states (REP-15), and unknown is never counted as compliant:

* ``compliant`` (mos): every mapped check passed on every target and nothing is missing;
* ``finding`` (zid): at least one mapped check found a deviation;
* ``not_checked`` (tekshirilmagan): anything else: a mapped check that is missing, not run, denied, observed only, truncated or invalid, a clause with
  no mapped check, a manual clause nobody assessed, or targets the audit never reached;
* ``not_applicable`` (tatbiq etilmaydi): the organisation marked the clause as not applying to it (or every mapped check said so).

Coverage (how many applicable clauses got a known result) and compliance (how many of the known ones are compliant) are two separate numbers.
A clause can be *automatic* (decided by checks) or *manual* (an expert's assessment with author, date and note); the two are counted apart.
This is not an official expertise or certification (TZ 17.1).
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import re

STATES = ("compliant", "finding", "not_checked", "not_applicable")
STATE_LABELS = {"compliant": "Mos", "finding": "Zid", "not_checked": "Tekshirilmagan", "not_applicable": "Tatbiq etilmaydi"}
AUTOMATION = {"auto": "Avtomatik (tekshiruv natijasi bo‘yicha)", "manual": "Qo‘lda (mutaxassis bahosi)"}
PASS = {"compliant", "passed", "pass"}
FAIL = {"finding", "failed", "fail"}
KNOWN = PASS | FAIL | {"not_applicable"}
NOTE = "Faqat kiritilgan va dalil bilan tekshirilgan bandlar. Sertifikatlash xulosasi emas."
MAX_DOCUMENTS, MAX_REQUIREMENTS, MAX_LIST = 100, 2000, 1000
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def spec_sha256(specification) -> str:
    """SHA-256 of the catalogue without the version number (two saves of the same content have one hash)."""
    body = {key: value for key, value in (specification or {}).items() if key != "version"}
    return hashlib.sha256(canonical(body)).hexdigest()


def _text(value, label, *, limit, required=False):
    if value is None or value == "":
        if required:
            raise ValueError(f"{label} kiritilishi shart.")
        return ""
    if not isinstance(value, str) or _CONTROL.search(value) or len(value.strip()) > limit:
        raise ValueError(f"{label} {limit} belgigacha oddiy matn bo‘lishi kerak.")
    return value.strip()


def validate_document(item):
    """One normative document of the constructor: name, number, date, version, scope of application (and the issuer)."""
    if not isinstance(item, dict):
        raise ValueError("Normativ hujjat obyekt bo‘lishi kerak.")
    extras = {key: value for key, value in item.items() if key not in {"id", "name", "title", "number", "date", "version", "scope", "issuer"}}
    if any(not isinstance(value, (str, int, bool, type(None))) or (isinstance(value, str) and len(value) > 500) for value in extras.values()):
        raise ValueError("Normativ hujjat maydonlari oddiy matn bo‘lishi kerak.")
    ident = _text(item.get("id"), "Hujjat raqami (ID)", limit=64, required=True)
    if not re.fullmatch(r"[A-Za-z0-9._:\- ]{1,64}", ident):
        raise ValueError("Hujjat ID faqat lotin harflari, raqam va . _ : - belgilaridan iborat bo‘lsin.")
    name = _text(item.get("name") or item.get("title"), "Hujjat nomi", limit=300, required=True)
    date = _text(item.get("date"), "Hujjat sanasi", limit=10)
    if date and (not _DATE.fullmatch(date) or not _valid_date(date)):
        raise ValueError("Hujjat sanasi YYYY-OO-KK ko‘rinishida bo‘lsin (masalan 2023-05-17).")
    result = {"id": ident, "name": name, "number": _text(item.get("number"), "Hujjat raqami", limit=100), "date": date,
              "version": _text(item.get("version"), "Hujjat tahriri (versiyasi)", limit=60), "scope": _text(item.get("scope"), "Amal doirasi", limit=2000),
              "issuer": _text(item.get("issuer"), "Hujjatni chiqargan tashkilot", limit=200)}
    result.update({key: value for key, value in extras.items() if value not in ("", None)})
    return result


def _valid_date(value):
    from datetime import date
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _manual(value):
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) - {"state", "note", "by", "at"}:
        raise ValueError("Qo‘lda baho «state», «note» maydonlaridan iborat bo‘lsin.")
    state = value.get("state")
    if state not in {"compliant", "finding"}:
        raise ValueError("Qo‘lda baho «compliant» (mos) yoki «finding» (zid) bo‘lishi kerak; baho yo‘q bo‘lsa band «tekshirilmagan» bo‘lib qoladi.")
    note = _text(value.get("note"), "Qo‘lda baho izohi", limit=1000, required=True)
    result = {"state": state, "note": note}
    for key in ("by", "at"):
        if isinstance(value.get(key), str) and len(value[key]) <= 64:
            result[key] = value[key]
    return result


def validate_specification(value):
    """The normalised catalogue. ``ValueError`` (Uzbek message) for anything that is not a plain, consistent catalogue."""
    if not isinstance(value, dict) or not isinstance(value.get("requirements", []), list) or not isinstance(value.get("documents", []), list):
        raise ValueError("Hujjatlar va talablar ro‘yxat ko‘rinishida beriladi.")
    if len(value.get("requirements", [])) > MAX_REQUIREMENTS or len(value.get("documents", [])) > MAX_DOCUMENTS:
        raise ValueError("Muvofiqlik katalogi juda katta.")
    if type(value.get("version", 1)) is not int or not 1 <= value.get("version", 1) <= 1000000:
        raise ValueError("Muvofiqlik versiyasi musbat butun son bo‘lsin.")
    documents, document_ids = [], set()
    for item in value.get("documents", []):
        document = validate_document(item)
        if document["id"] in document_ids:
            raise ValueError(f"Normativ hujjat ID takrorlangan: {document['id']}.")
        document_ids.add(document["id"])
        documents.append(document)
    requirements, ids = [], set()
    for item in value.get("requirements", []):
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not 1 <= len(item["id"]) <= 128 or not isinstance(item.get("title"), str) \
                or not 1 <= len(item["title"]) <= 1000 or item["id"] in ids:
            raise ValueError("Har bir bandning yagona ID va nomi bo‘lishi kerak.")
        result = deepcopy(item)
        for field in ("checkIds", "deviceIds"):
            if not isinstance(item.get(field, []), list) or len(item.get(field, [])) > MAX_LIST or any(not isinstance(x, str) or not 1 <= len(x) <= 128 for x in item.get(field, [])):
                raise ValueError(field + " qisqa matnlar ro‘yxati bo‘lishi kerak.")
            if len(set(item.get(field, []))) != len(item.get(field, [])):
                raise ValueError(f"{item['id']}: {field} ichida takror bor.")
        if "applicable" in item and type(item["applicable"]) is not bool:
            raise ValueError("applicable true yoki false bo‘lishi kerak.")
        document_id = item.get("documentId", item.get("document"))
        if document_id not in (None, ""):
            if not isinstance(document_id, str) or len(document_id) > 64:
                raise ValueError("Band hujjati (documentId) qisqa matn bo‘lishi kerak.")
            if document_id not in document_ids:
                raise ValueError(f"{item['id']}: band «{document_id}» hujjatiga bog‘langan, lekin bunday normativ hujjat ro‘yxatda yo‘q.")
            result["documentId"] = document_id
            result.pop("document", None)
        if "clause" in item:
            result["clause"] = _text(item["clause"], "Band raqami (clause)", limit=60)
        automation = item.get("automation", "auto")
        if automation not in AUTOMATION:
            raise ValueError("Band turi «auto» (avtomatik) yoki «manual» (qo‘lda) bo‘lishi kerak.")
        result["automation"] = automation
        manual = _manual(item.get("manual"))
        if automation == "manual":
            if item.get("checkIds"):
                raise ValueError(f"{item['id']}: qo‘lda baholanadigan bandga tekshiruv bog‘lanmaydi; avtomatik band qiling yoki bog‘lanishlarni olib tashlang.")
        elif manual is not None:
            raise ValueError(f"{item['id']}: qo‘lda baho faqat qo‘lda baholanadigan bandga yoziladi.")
        if manual is None:
            result.pop("manual", None)
        else:
            result["manual"] = manual
        if "notApplicableReason" in item:
            result["notApplicableReason"] = _text(item["notApplicableReason"], "Tatbiq etilmaslik sababi", limit=500)
        ids.add(item["id"])
        requirements.append(result)
    result = {key: deepcopy(val) for key, val in value.items() if key not in {"documents", "requirements", "changeReason"}}
    result["documents"], result["requirements"] = documents, requirements
    return result


def stamp_manual(previous, new, actor, at):
    """Server-side author and time of manual assessments: an unchanged one keeps what was stored, a new or changed one gets ``actor`` and ``at``.

    A client cannot choose who made an assessment or when."""
    old = {item.get("id"): item.get("manual") for item in (previous or {}).get("requirements", []) if isinstance(item, dict)}
    for item in new.get("requirements", []):
        manual = item.get("manual")
        if not manual:
            continue
        before = old.get(item["id"])
        if isinstance(before, dict) and before.get("state") == manual["state"] and before.get("note") == manual["note"] and before.get("by") and before.get("at"):
            manual["by"], manual["at"] = before["by"], before["at"]
        else:
            manual["by"], manual["at"] = str(actor)[:128], at
    return new


# -- versions ---------------------------------------------------------------------------------------------------------------------------------
def _mapping_pairs(specification):
    return {(item["id"], check) for item in (specification or {}).get("requirements", []) if isinstance(item, dict) and "id" in item for check in item.get("checkIds") or []}


def diff_specifications(before, after):
    """What changed between two catalogues, as plain Uzbek lines: documents, clauses and every mapping pair added or removed."""
    changes = []
    docs_before = {item["id"]: item for item in (before or {}).get("documents", []) if isinstance(item, dict) and "id" in item}
    docs_after = {item["id"]: item for item in (after or {}).get("documents", []) if isinstance(item, dict) and "id" in item}
    for ident in sorted(set(docs_after) - set(docs_before)):
        changes.append({"kind": "document", "change": "added", "id": ident, "text": f"Hujjat qo‘shildi: {docs_after[ident].get('name') or ident}"})
    for ident in sorted(set(docs_before) - set(docs_after)):
        changes.append({"kind": "document", "change": "removed", "id": ident, "text": f"Hujjat o‘chirildi: {docs_before[ident].get('name') or ident}"})
    for ident in sorted(set(docs_before) & set(docs_after)):
        fields = [key for key in sorted(set(docs_before[ident]) | set(docs_after[ident])) if docs_before[ident].get(key) != docs_after[ident].get(key)]
        if fields:
            changes.append({"kind": "document", "change": "changed", "id": ident, "fields": fields, "text": f"Hujjat o‘zgardi: {docs_after[ident].get('name') or ident} ({', '.join(fields)})"})
    reqs_before = {item["id"]: item for item in (before or {}).get("requirements", []) if isinstance(item, dict) and "id" in item}
    reqs_after = {item["id"]: item for item in (after or {}).get("requirements", []) if isinstance(item, dict) and "id" in item}
    for ident in sorted(set(reqs_after) - set(reqs_before)):
        changes.append({"kind": "requirement", "change": "added", "id": ident, "text": f"Band qo‘shildi: {ident}"})
    for ident in sorted(set(reqs_before) - set(reqs_after)):
        changes.append({"kind": "requirement", "change": "removed", "id": ident, "text": f"Band o‘chirildi: {ident}"})
    for ident in sorted(set(reqs_before) & set(reqs_after)):
        fields = [key for key in sorted(set(reqs_before[ident]) | set(reqs_after[ident])) if key not in {"checkIds"} and reqs_before[ident].get(key) != reqs_after[ident].get(key)]
        if fields:
            changes.append({"kind": "requirement", "change": "changed", "id": ident, "fields": fields, "text": f"Band o‘zgardi: {ident} ({', '.join(fields)})"})
    pairs_before, pairs_after = _mapping_pairs(before), _mapping_pairs(after)
    for requirement, check in sorted(pairs_after - pairs_before):
        changes.append({"kind": "mapping", "change": "added", "id": requirement, "checkId": check, "text": f"Bog‘lanish qo‘shildi: {requirement} ← {check}"})
    for requirement, check in sorted(pairs_before - pairs_after):
        changes.append({"kind": "mapping", "change": "removed", "id": requirement, "checkId": check, "text": f"Bog‘lanish olib tashlandi: {requirement} ← {check}"})
    return changes[:200]


def make_version_record(specification, previous, *, by, at, reason=None, kind="saved"):
    version = specification.get("version", 1)
    return {"version": version, "kind": kind, "by": by, "at": at, "reason": reason, "sha256": spec_sha256(specification),
            "previousVersion": previous.get("version", 1) if isinstance(previous, dict) else None,
            "changes": diff_specifications(previous, specification) if kind == "saved" else [],
            "counts": counts(specification), "specification": deepcopy(specification)}


def legacy_record(specification, kind="legacy"):
    """The record of a catalogue that was in force before versions were recorded: no author or time is invented for it."""
    return {"version": specification.get("version", 1), "kind": kind, "by": None, "at": None, "reason": None, "sha256": spec_sha256(specification),
            "previousVersion": None, "changes": [], "counts": counts(specification), "specification": deepcopy(specification)}


def counts(specification):
    return {"documents": len((specification or {}).get("documents") or []), "requirements": len((specification or {}).get("requirements") or []),
            "mappings": len(_mapping_pairs(specification))}


def version_summary(record):
    return {key: record.get(key) for key in ("version", "kind", "by", "at", "reason", "sha256", "previousVersion", "counts")} | {"changeCount": len(record.get("changes") or [])}


# -- evaluation ---------------------------------------------------------------------------------------------------------------------------------
_MARKERS = ("truncated", "evidenceTruncated", "outputTruncated", "duplicate")


def _marked(container) -> bool:
    """Whether a truncation or duplicate marker is set in ``container``. Only a stored ``False`` (or no marker at all) means the evidence is whole: ``True``,
    the text "true", 1, ``None`` (unknown) or anything else that is not a plain boolean is treated as set, because unknown evidence is never a pass."""
    return isinstance(container, dict) and any(key in container and container[key] is not False for key in _MARKERS)


def _truncated(check):
    proof = check.get("evidence") if isinstance(check.get("evidence"), dict) else {}
    return _marked(proof.get("details")) or _marked(check)


def _list(value):
    return value if isinstance(value, list) else []


def _name(value):
    """An identifier as stored text, or ``None``: a list, number or other odd value is never an identifier (and is never hashed)."""
    return value if isinstance(value, str) else None


def _check_id(check):
    return _name(check.get("id", check.get("code")))


def _readable_list(requirement, field):
    """``(items, readable)``: the stored list of identifiers of a clause. A value that is present but is not a list of plain texts is unreadable, never "all"."""
    if field not in requirement:
        return [], True
    value = requirement[field]
    return (value, True) if isinstance(value, list) and all(isinstance(item, str) for item in value) else ([item for item in _list(value) if isinstance(item, str)], False)


def _repeated(checks, wanted):
    """The ids of the mapped check records that occur more than once on one device, with identical content or with the same evidence hash: duplicated evidence."""
    keys_of, counts_ = {}, {}
    for check in checks:
        ident = _check_id(check)
        if ident not in wanted:
            continue
        proof = check.get("evidence") if isinstance(check.get("evidence"), dict) else {}
        keys = [("content", json.dumps(check, sort_keys=True, ensure_ascii=False, default=str))]
        if isinstance(proof.get("sha256"), str) and proof["sha256"]:
            keys.append(("evidence", ident, proof["sha256"]))
        keys_of[id(check)] = keys
        for key in set(keys):
            counts_[key] = counts_.get(key, 0) + 1
    return {key for key, keys in keys_of.items() if any(counts_[item] > 1 for item in keys)}


def _planned_unknown(snapshot) -> bool:
    """Whether the audit stored a ``coverage`` whose ``planned`` count is unusable (not a dict, or text, ``None``, a boolean, a negative or fractional number).

    That says nothing about how many targets there should have been, so "everything was observed" cannot be shown. A snapshot with no ``coverage`` at all (an
    older or hand-made one) keeps the plain rule: the targets it lists are the targets."""
    if "coverage" not in snapshot:
        return False
    coverage = snapshot["coverage"]
    if not isinstance(coverage, dict):
        return True
    if "planned" not in coverage:
        return False
    return type(coverage["planned"]) is not int or coverage["planned"] < 0


def _state(check, untrusted):
    state = str(check.get("status", check.get("outcome", "not_checked"))).lower()
    if state in PASS and (untrusted or _truncated(check)):
        return "not_checked"  # a pass on truncated, duplicated or unverified (imported claim) evidence is not a pass
    return state


def _untrusted_source(snapshot):
    """Plain imports are claims nobody verified (the same rule as ``check_metrics``); offline configuration files are evidence of their own kind."""
    if snapshot.get("source") != "import":
        return False
    from .configuration_evidence import is_configuration_snapshot
    return not is_configuration_snapshot(snapshot)


def _target_label(device):
    return str(device.get("name") or device.get("ip") or device.get("id") or "?")


def _automatic(snapshot, requirement, untrusted):
    identifiers, checks_readable = _readable_list(requirement, "checkIds")
    wanted = set(identifiers)
    chosen, devices_readable = _readable_list(requirement, "deviceIds")
    selected = set(chosen)
    unreadable = not (checks_readable and devices_readable)  # a mapping that cannot be read says nothing: never "all devices", never a partial list
    devices = [d for d in _list(snapshot.get("devices")) if isinstance(d, dict)]
    targets = [d for d in devices if not selected or _name(d.get("id")) in selected]
    states, per_state = [], {"passed": 0, "failed": 0, "unknown": 0, "notApplicable": 0}
    for device in targets:
        device_checks = [check for check in _list(device.get("checks")) if isinstance(check, dict)]
        repeated = _repeated(device_checks, wanted)
        for check in device_checks:
            if _check_id(check) in wanted:
                state = _state(check, untrusted)
                if state in PASS and id(check) in repeated:
                    state = "not_checked"  # the same evidence twice is not two passes: duplicated evidence is never a pass
                states.append(state)
                per_state["passed" if state in PASS else "failed" if state in FAIL else "notApplicable" if state == "not_applicable" else "unknown"] += 1
    missing = [{"deviceId": d.get("id"), "checkId": ident, "device": _target_label(d)} for d in targets for ident in identifiers
               if not any(_check_id(c) == ident for c in _list(d.get("checks")) if isinstance(c, dict))]
    known_ids = {_name(d.get("id")) for d in targets}
    missing.extend({"deviceId": ident, "checkId": "*", "device": str(ident)} for ident in sorted(selected) if ident not in known_ids)
    # A planned count that is stored but unusable is unknown, not "everything was observed": the targets cannot be shown to be complete.
    unplanned = _planned_unknown(snapshot) and not selected
    planned = snapshot["coverage"].get("planned", len(targets)) if not unplanned and isinstance(snapshot.get("coverage"), dict) else len(targets)
    unobserved = 0 if selected or unplanned else max(0, planned - len(targets))
    kinds = set(states)
    if requirement.get("applicable") is False:
        status = "not_applicable"
    elif kinds & FAIL:
        status = "finding"
    elif unreadable or not states or not identifiers or missing or unobserved or unplanned or not kinds <= KNOWN:
        status = "not_checked"
    elif kinds <= {"not_applicable"}:
        status = "not_applicable"
    else:
        status = "compliant"
    complete = bool(states) and not unreadable and not missing and not unobserved and not unplanned and kinds <= KNOWN
    return status, {"observations": len(states), "missingChecks": [{"deviceId": m["deviceId"], "checkId": m["checkId"]} for m in missing], "missingNamed": missing,
                    "unobservedTargets": unobserved, "plannedUnknown": unplanned, "mappingUnreadable": unreadable, "coverageComplete": complete, "counts": per_state,
                    "targets": len(targets)}


def _manual_assessment(requirement):
    """The stored expert assessment when it is readable (a known state and a note), else ``None``: an unreadable one is the same as none."""
    manual = requirement.get("manual")
    if isinstance(manual, dict) and manual.get("state") in {"compliant", "finding"} and isinstance(manual.get("note"), str) and manual["note"].strip():
        return manual
    return None


def _reason(status, kind, requirement, detail):
    if status == "not_applicable":
        return requirement.get("notApplicableReason") or ("Tashkilot bandni o‘ziga tegishli emas deb belgilagan." if requirement.get("applicable") is False
                                                           else "Bog‘langan barcha tekshiruvlar «qo‘llanilmaydi» natijasini bergan.")
    if kind == "manual":
        manual = _manual_assessment(requirement)
        if manual is None and requirement.get("manual"):
            return "Qo‘lda baholanadigan band: saqlangan mutaxassis bahosi o‘qib bo‘lmaydi (holat yoki izoh yo‘q), shu sababli «tekshirilmagan»."
        if manual is None:
            return "Qo‘lda baholanadigan band: mutaxassis bahosi hali kiritilmagan, shu sababli «tekshirilmagan»."
        who = f"{str(manual.get('by') or 'noma’lum')[:128]}, {str(manual.get('at') or '')[:10] or 'sana yo‘q'}"
        return f"Qo‘lda baholangan ({who}): {manual['note']}"
    if detail.get("mappingUnreadable"):
        return "Bandning tekshiruv yoki qurilma bog‘lanishi o‘qib bo‘lmaydigan shaklda saqlangan, shu sababli natija noma’lum («mos» deb sanalmaydi)."
    if not requirement.get("checkIds"):
        return "Bandga tekshiruv bog‘lanmagan, shu sababli natija noma’lum."
    counts_ = detail["counts"]
    parts = []
    if counts_["passed"]:
        parts.append(f"{counts_['passed']} ta mos")
    if counts_["failed"]:
        parts.append(f"{counts_['failed']} ta zid")
    if counts_["unknown"]:
        parts.append(f"{counts_['unknown']} ta natijasi noma’lum (kuzatuv, ruxsat yo‘q, javob yo‘q yoki kesilgan dalil)")
    text = ", ".join(parts) or "natija yo‘q"
    if status == "finding":
        return f"Bog‘langan tekshiruvlarda zidlik topildi: {text}."
    if status == "compliant":
        return f"Barcha bog‘langan tekshiruvlar barcha nishonlarda mos: {text}."
    notes = []
    if detail["missingChecks"]:
        named = ", ".join(f"{m['checkId']} ({m['device']})" if m["checkId"] != "*" else f"qurilma {m['device']}" for m in detail["missingNamed"][:5])
        notes.append(f"{len(detail['missingChecks'])} ta tekshiruv natijasi yo‘q: {named}" + (" …" if len(detail["missingChecks"]) > 5 else ""))
    if detail["unobservedTargets"]:
        notes.append(f"{detail['unobservedTargets']} ta rejalangan qurilma kuzatilmagan")
    if detail.get("plannedUnknown"):
        notes.append("auditda rejalangan qurilmalar soni saqlanmagan yoki yaroqsiz, shu sababli barcha qurilmalar kuzatilgani isbotlanmagan")
    return "Natija noma’lum, shu sababli «mos» deb sanalmaydi: " + "; ".join([text] + notes) + "."


def _empty_detail(status):
    return {"observations": 0, "missingChecks": [], "missingNamed": [], "unobservedTargets": 0, "coverageComplete": status in {"compliant", "finding"},
            "counts": {"passed": 0, "failed": 0, "unknown": 0, "notApplicable": 0}, "targets": 0}


def evaluate_requirement(snapshot, requirement, document=None):
    untrusted = _untrusted_source(snapshot)
    automation = requirement.get("automation", "auto")
    kind = "manual" if automation == "manual" else "auto"
    unknown_kind = not isinstance(automation, str) or automation not in AUTOMATION  # an unknown clause type is not guessed to be automatic
    if unknown_kind:
        status = "not_applicable" if requirement.get("applicable") is False else "not_checked"
        detail = _empty_detail(status)
        detail["unknownKind"] = True
    elif kind == "manual":
        manual = _manual_assessment(requirement)
        status = "not_applicable" if requirement.get("applicable") is False else (manual["state"] if manual else "not_checked")
        detail = _empty_detail(status)
    else:
        status, detail = _automatic(snapshot, requirement, untrusted)
    named = detail.pop("missingNamed", [])
    detail["missingNamed"] = named
    reason = "Band turi (automation) tanilmadi, shu sababli natija noma’lum («mos» deb sanalmaydi)." if unknown_kind and status == "not_checked" else _reason(status, kind, requirement, detail)
    result = {**requirement, "status": status, "stateLabel": STATE_LABELS[status], "origin": kind, "originLabel": AUTOMATION[kind],
              "observations": detail["observations"], "missingChecks": detail["missingChecks"], "unobservedTargets": detail["unobservedTargets"],
              "coverageComplete": detail["coverageComplete"], "counts": detail["counts"], "targets": detail["targets"],
              "reason": reason}
    result.pop("missingNamed", None)
    document_id = requirement.get("documentId", requirement.get("document"))
    if document is not None:
        result["documentName"] = document.get("name") or document.get("title") or document_id
    return result


def _unevaluated(requirement, document=None):
    """What a clause becomes when its stored data cannot be read at all: not checked, never compliant."""
    detail = _empty_detail("not_checked")
    result = {**{key: value for key, value in requirement.items() if isinstance(key, str)}, "status": "not_checked", "stateLabel": STATE_LABELS["not_checked"], "origin": "auto",
              "originLabel": AUTOMATION["auto"], "observations": 0, "missingChecks": [], "unobservedTargets": 0, "coverageComplete": False, "counts": detail["counts"],
              "targets": 0, "reason": "Bandning saqlangan ma’lumoti o‘qib bo‘lmaydigan shaklda, shu sababli natija noma’lum («mos» deb sanalmaydi)."}
    if document is not None:
        result["documentName"] = document.get("name") or document.get("title") or result.get("documentId")
    return result


def _share(part, whole):
    return round(100 * part / whole, 1) if whole else None


def summarize(results, documents):
    def tally(rows):
        by_state = {state: sum(1 for row in rows if row["status"] == state) for state in STATES}
        applicable = len(rows) - by_state["not_applicable"]
        known = by_state["compliant"] + by_state["finding"]
        return {"total": len(rows), "byState": by_state, "applicable": applicable, "known": known, "unknown": applicable - known,
                "coveragePercent": _share(known, applicable), "compliant": by_state["compliant"], "compliancePercent": _share(by_state["compliant"], known)}
    summary = tally(results)
    summary["automatic"] = tally([row for row in results if row["origin"] == "auto"])
    summary["manual"] = tally([row for row in results if row["origin"] == "manual"])
    ids = [item["id"] for item in documents]
    rows = []
    for document in documents:
        mine = [row for row in results if row.get("documentId", row.get("document")) == document["id"]]
        rows.append({"id": document["id"], "name": document.get("name") or document.get("title") or document["id"], "number": document.get("number"),
                     "date": document.get("date"), "version": document.get("version"), "scope": document.get("scope"), **tally(mine)})
    loose = [row for row in results if row.get("documentId", row.get("document")) not in ids]
    if loose:
        rows.append({"id": "", "name": "Hujjatga bog‘lanmagan bandlar", "number": None, "date": None, "version": None, "scope": None, **tally(loose)})
    summary["documents"] = rows
    return summary


def evaluate(snapshot, specification):
    """The compliance result of one audit snapshot against one catalogue: per clause state and reason, and the separate coverage and compliance numbers."""
    snapshot = snapshot if isinstance(snapshot, dict) else {}
    specification = specification if isinstance(specification, dict) else {}
    documents = [item for item in _list(specification.get("documents")) if isinstance(item, dict) and _name(item.get("id"))]
    by_id = {item["id"]: item for item in documents}
    results = []
    for requirement in _list(specification.get("requirements")):
        if not isinstance(requirement, dict):
            continue
        document_id = requirement.get("documentId", requirement.get("document"))
        document = by_id.get(document_id) if isinstance(document_id, str) else None
        try:
            results.append(evaluate_requirement(snapshot, requirement, document))
        except (TypeError, ValueError, KeyError, AttributeError):  # malformed stored data: unknown, never compliant, never an error page
            results.append(_unevaluated(requirement, document))
    summary = summarize(results, documents)
    known, passed = summary["known"], summary["compliant"]
    return {"version": specification.get("version", 1), "documents": specification.get("documents", []), "requirements": results,
            "known": known, "compliant": passed, "percentage": _share(passed, known), "summary": summary,
            "sha256": spec_sha256(specification), "note": NOTE}
