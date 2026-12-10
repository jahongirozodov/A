"""SET-10: built-in, read-only baseline policy sets and how they are applied to the organisation policy.

The sets are plain JSON files in the ``baselines`` folder next to ``index.html`` (they are shipped with the program and cannot be edited from
the Settings page): ``arkon-default``, ``windows``, ``linux``, ``ad`` and ``network``. Each file says where its values come from. All of them are
*ARKON baselines*: conservative starting values written by the ARKON team from common practice. They are not CIS, Microsoft, NIST or any other
organisation's benchmark and are never presented as certified; a source is named only when a value really follows it (none does today).

A baseline never takes effect by itself and never changes an audit that already exists. The administrator previews it (``plan``: which fields would be
added, replaced or kept, and the resulting difference against the policy in force) and applies it: the result is saved as a **new policy version**
whose record names the baseline, its version and the mode. Two modes:

* ``fill_missing``: only fields the organisation policy does not have yet are added; every value the organisation set stays.
* ``replace_fields``: the baseline's fields replace the organisation's values. Lists are never emptied: the baseline's entries are added to the
  entries already there.

Only the sections in ``SECTIONS`` can appear in a baseline: thresholds and rules that do not depend on one organisation. Lists of the organisation's own
devices, accounts, zones or approved software are never part of a baseline.
"""
from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from pathlib import Path

from .policy_versions import SECTION_LABELS, diff_policies

SCHEMA = "arkon-baseline-1"
DIRECTORY = "baselines"
ORDER = ("arkon-default", "windows", "linux", "ad", "network")
MODES = {"fill_missing": "Faqat yo‘q maydonlarni to‘ldirish", "replace_fields": "Baseline maydonlarini siyosatga yozish (mavjudlarini almashtirish)"}
SECTIONS = ("remediationDays", "riskSettings", "platformThresholds", "webAccess", "forbiddenSoftware", "windowsPolicy", "linuxPolicy", "adPolicy")
MAX_FILE_BYTES = 128 * 1024
# Fields that name one organisation's own devices, accounts or approved items: a baseline cannot know them, so it may never carry them.
ORGANISATION_FIELDS = frozenset({"allowedAdministrators", "allowedSoftware", "deniedSoftware", "specialSoftware", "allowedServices", "allowedAutoruns", "allowedScheduledTasks",
                                 "approvedDomainControllers", "approvedTrusts", "approvedDelegates", "approvedPrivileged", "allowedSudoUsers", "allowedTimeServers",
                                 "allowedPrivilegedContainers", "requiredGpos", "requiredAuditSettings", "allowedPorts"})
_FIELDS = {"schema", "id", "title", "platform", "version", "date", "status", "notice", "summary", "sources", "policy", "rationale"}
_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_SOURCE_KINDS = {"arkon", "note", "standard"}


def _text(value, label, low=1, high=600):
    if not isinstance(value, str) or not low <= len(value.strip()) <= high or not value.isprintable():
        raise ValueError(f"Baseline: «{label}» {low}–{high} belgilik oddiy matn bo‘lishi kerak.")
    return value.strip()


def validate_baseline(data, *, name=None) -> dict:
    """The baseline itself (unchanged) when it is well formed and its policy part passes the policy validation; ValueError (Uzbek) otherwise."""
    from .analysis import validate_policy
    if not isinstance(data, dict) or set(data) - _FIELDS or {"schema", "id", "title", "version", "date", "notice", "sources", "policy"} - set(data):
        raise ValueError("Baseline fayli tuzilishi noto‘g‘ri.")
    if data["schema"] != SCHEMA:
        raise ValueError("Baseline sxemasi qo‘llanmaydi.")
    ident = data["id"]
    if not isinstance(ident, str) or not _ID.fullmatch(ident) or len(ident) > 32 or (name is not None and name != ident):
        raise ValueError("Baseline identifikatori fayl nomiga mos bo‘lishi va kichik lotin harf, raqam, tiredan iborat bo‘lishi kerak.")
    for field, high in (("title", 120), ("version", 20), ("platform", 60), ("summary", 400), ("status", 120)):
        if field in data:
            _text(data[field], field, 1, high)
    if not _DATE.fullmatch(str(data["date"])):
        raise ValueError("Baseline sanasi YYYY-OY-KK ko‘rinishida bo‘lishi kerak.")
    notice = _text(data["notice"], "notice", 20, 800)
    if "sertifikatlanmagan" not in notice:
        raise ValueError("Baseline izohi sertifikatlanmaganligini aniq aytishi kerak.")
    sources = data["sources"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= 10:
        raise ValueError("Baseline manbalari 1–10 ta bo‘lishi kerak.")
    for source in sources:
        if not isinstance(source, dict) or set(source) - {"title", "kind", "note"} or source.get("kind") not in _SOURCE_KINDS:
            raise ValueError("Baseline manbasi noto‘g‘ri.")
        _text(source.get("title"), "source.title", 1, 160)
        _text(source.get("note"), "source.note", 1, 500)
    policy = data["policy"]
    if not isinstance(policy, dict) or not policy or set(policy) - set(SECTIONS):
        raise ValueError("Baseline faqat ruxsat etilgan siyosat bo‘limlarini o‘z ichiga olishi kerak.")
    validate_policy(policy)
    own = sorted(name for section in policy.values() if isinstance(section, dict) for name in section if name in ORGANISATION_FIELDS)
    if own:
        raise ValueError("Baseline tashkilotga xos ro‘yxatlarni o‘z ichiga olmaydi: " + ", ".join(own) + ".")
    rationale = data.get("rationale", {})
    if not isinstance(rationale, dict):
        raise ValueError("Baseline izohlari obyekt bo‘lishi kerak.")
    for path, text in rationale.items():
        if str(path).split(".", 1)[0] not in policy:
            raise ValueError("Baseline izohi siyosatda yo‘q maydonga tegishli.")
        _text(text, "rationale", 1, 400)
    return data


def load_all(root) -> dict:
    """``{"items": [...], "problems": [...]}``: every readable, valid baseline (in the documented order) and a message for each file that is not."""
    folder = Path(root) / DIRECTORY
    items, problems = [], []
    if not folder.is_dir() or folder.is_symlink():
        return {"items": [], "problems": [f"«{DIRECTORY}» katalogi topilmadi: o‘rnatilgan baseline to‘plamlari yo‘q."]}
    for path in sorted(folder.glob("*.json")):
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
                raise ValueError("fayl oddiy emas yoki juda katta")
            raw = path.read_bytes()
            data = validate_baseline(json.loads(raw.decode("utf-8")), name=path.stem)
        except (OSError, ValueError, UnicodeError) as exc:
            problems.append(f"{path.name}: o‘qilmadi ({str(exc)[:160]}).")
            continue
        items.append({**deepcopy(data), "sha256": hashlib.sha256(raw).hexdigest()})
    items.sort(key=lambda item: (ORDER.index(item["id"]) if item["id"] in ORDER else len(ORDER), item["id"]))
    return {"items": items, "problems": problems}


def summary(item) -> dict:
    keys = ("id", "title", "platform", "version", "date", "status", "notice", "summary", "sources", "sha256")
    count = sum(len(value) if isinstance(value, dict) else 1 for value in item["policy"].values())
    return {**{key: item.get(key) for key in keys}, "sections": sorted(item["policy"]), "fieldCount": count}


def find(catalogue, ident):
    return next((item for item in catalogue["items"] if item["id"] == ident), None)


def _empty(value):
    return value is None or value == [] or value == {}


def _merge_value(have, value, mode, path, rationale, rows):
    """Merge one baseline field into ``have`` (a dict); records a row and returns the new dict."""
    result = dict(have)
    for key, wanted in value.items():
        field = f"{path}.{key}" if path else key
        current = result.get(key)
        section = field.split(".", 1)[0]
        row = {"path": field, "section": section, "sectionLabel": SECTION_LABELS.get(section, section), "baseline": deepcopy(wanted), "current": deepcopy(current),
               "why": rationale.get(field)}
        if isinstance(wanted, list):
            old = current if isinstance(current, list) else []
            added = [item for item in wanted if item not in old]
            if not old or (mode == "replace_fields" and added):
                row["action"], row["after"] = "add", old + added
                result[key] = old + added
            else:
                row["action"], row["after"] = ("same" if not added else "keep"), old
        elif _empty(current):
            row["action"], row["after"] = "add", deepcopy(wanted)
            result[key] = deepcopy(wanted)
        elif current == wanted:
            row["action"], row["after"] = "same", deepcopy(current)
        elif mode == "replace_fields":
            row["action"], row["after"] = "replace", deepcopy(wanted)
            result[key] = deepcopy(wanted)
        else:
            row["action"], row["after"] = "keep", deepcopy(current)
        rows.append(row)
    return result


def plan(policy, baseline, mode) -> dict:
    """What applying ``baseline`` to ``policy`` would do: ``{"policy": <new policy, version unchanged>, "rows": [...], "counts": {...}, "changes": [...]}``.

    Nothing is saved here and ``policy`` is not modified.
    """
    if mode not in MODES:
        raise ValueError("Rejim fill_missing yoki replace_fields bo‘lishi kerak.")
    policy = policy if isinstance(policy, dict) else {}
    result = deepcopy(policy)
    rationale = baseline.get("rationale") or {}
    rows: list[dict] = []
    for section in SECTIONS:
        if section not in baseline["policy"]:
            continue
        wanted = baseline["policy"][section]
        if isinstance(wanted, dict):
            have = result.get(section) if isinstance(result.get(section), dict) else {}
            result[section] = _merge_value(have, wanted, mode, section, rationale, rows)
        else:  # a list of the policy itself (forbiddenSoftware)
            result[section] = _merge_value({section: result.get(section)}, {section: wanted}, mode, "", rationale, rows)[section]
    counts = {name: sum(1 for row in rows if row["action"] == name) for name in ("add", "replace", "keep", "same")}
    return {"policy": result, "rows": rows, "counts": counts, "changes": diff_policies(policy, result)}


def source_of(baseline, mode) -> dict:
    return {"type": "baseline", "id": baseline["id"], "title": baseline["title"], "baselineVersion": baseline["version"], "baselineSha256": baseline.get("sha256"), "mode": mode}


def default_reason(baseline, mode) -> str:
    return f"ARKON baseline qo‘llandi: «{baseline['title']}» v{baseline['version']} ({'faqat yo‘q maydonlar' if mode == 'fill_missing' else 'maydonlar almashtirildi'})."


__all__ = ["default_reason", "find", "load_all", "plan", "source_of", "summary", "validate_baseline"]
