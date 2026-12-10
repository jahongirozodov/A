"""SET-11 (TZ 9.1): the organisation's lists of allowed, prohibited and specially permitted software, applied to the installed-software evidence.

The lists live in the security policy (``policy.softwareLists``), so every change is a policy version and an audit records the version it used.
They are applied here, on the copy ``analysis.enrich`` makes, to two controls whose evidence the audit already stored:

* ``WIN-04`` (registry programs: name, version, publisher) of a Windows device;
* ``LNX-04`` (dpkg or rpm packages: name, version; Linux packages carry no publisher) of a Linux device.

``softwareLists`` fields:

* ``mode``: ``deny_only`` (default: only a prohibited program is a finding) or ``allow_list`` (a program that is neither allowed nor specially
  permitted is also a finding, of a lower severity). ``allow_list`` needs at least one allowed entry.
* ``entries``: each ``{id, list, name, publisher?, version?, platform?, reason, owner?, expiresAt?, devices?}`` with ``list`` one of
  ``allowed``, ``prohibited``, ``special``. ``name`` and ``publisher`` are compared whole and case-insensitively; a ``*`` at the end matches the
  names that start with the text before it. ``version`` is the version itself or a prefix ending at a separator (``15`` matches ``15.4.2``).
  A ``special`` entry is a time-limited permission for something the lists otherwise forbid: it needs an owner and an ``expiresAt``, and may name
  the devices (address or host name) it stands on. ``platform`` is ``any`` (default), ``windows`` or ``linux``.

Rules that keep the verdict honest:

* A prohibited program that is present is a finding, unless a valid special permission covers it on this device. An expired special permission
  does not cover it and the program is reported as ``SW-SPECIAL-EXPIRED``; the time is the moment the result is judged.
* A program a rule cannot be decided for (the rule names a version or a publisher the evidence does not give) is *undecided*: never a finding,
  never a pass; the control stays ``observed`` and says how many programs were left undecided.
* An empty, unreadable, cut, duplicated or altered inventory is not judged at all: the control keeps its own ``not_checked`` or ``observed``
  state. One row that cannot be used (no program name, or a version or publisher that is not text; on Windows also a registry key that is missing
  or listed twice) makes the whole inventory unreadable: rows are never skipped one by one, because a verdict on the rest would read as a verdict on all of it. A list of programs is not proof of absence either: a clean result in ``deny_only`` mode stays ``observed``, and a ``pass`` needs
  ``allow_list`` mode, a complete inventory and nothing undecided.
* Nothing is removed or changed on the device.
"""
from __future__ import annotations

import re
from copy import deepcopy
from datetime import datetime, timezone

from .network import finding

LISTS = ("allowed", "prohibited", "special")
MODES = ("deny_only", "allow_list")
PLATFORMS = ("any", "windows", "linux")
LIST_LABELS = {"allowed": "Ruxsat etilgan", "prohibited": "Taqiqlangan", "special": "Maxsus ruxsatli"}
MODE_LABELS = {"deny_only": "Faqat taqiqlanganlar topilma", "allow_list": "Ruxsat etilgan ro‘yxatdan tashqari hammasi topilma"}
MAX_ENTRIES = 1000
MAX_DEVICES = 50
_FIELDS = {"id", "list", "name", "publisher", "version", "platform", "reason", "owner", "expiresAt", "devices"}
_ID = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_BOUNDARY = ".-+~_:"
_LISTED = 8


def _text(value, label, low, high):
    text = " ".join(value.split()) if isinstance(value, str) else ""
    if not low <= len(text) <= high or not text.isprintable():
        raise ValueError(f"{label} {low}–{high} belgilik oddiy matn bo‘lishi kerak.")
    return text


def _instant(value):
    if not isinstance(value, str) or not 8 <= len(value.strip()) <= 40:
        return None
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if len(text) == 10:  # a bare date is valid through the end of that day
        parsed = parsed.replace(hour=23, minute=59, second=59)
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def _pattern(value, label):
    text = _text(value, label, 1, 128)
    body = text.rstrip("*").rstrip()
    if not body or "*" in body or "|" in body or "@" in body:
        raise ValueError(f"{label}: faqat oxirida bitta «*» bo‘lishi mumkin (masalan, «Dastur*»), boshqa belgi ishlatilmaydi.")
    return text


def normalise_entry(entry) -> dict:
    """The stored form of one entry, or ValueError (Uzbek) naming what is wrong."""
    if not isinstance(entry, dict) or set(entry) - _FIELDS:
        raise ValueError("Dastur ro‘yxati yozuvida faqat " + ", ".join(sorted(_FIELDS)) + " maydonlari bo‘lishi mumkin.")
    kind = entry.get("list")
    if kind not in LISTS:
        raise ValueError("Yozuv ro‘yxati «allowed» (ruxsat etilgan), «prohibited» (taqiqlangan) yoki «special» (maxsus ruxsatli) bo‘lishi kerak.")
    identifier = entry.get("id")
    if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
        raise ValueError("Yozuv identifikatori 1–64 ta lotin harf, raqam, nuqta, tire yoki pastki chiziqdan iborat bo‘lishi kerak.")
    result = {"id": identifier, "list": kind, "name": _pattern(entry.get("name"), "Dastur nomi"), "platform": entry.get("platform") or "any"}
    if result["platform"] not in PLATFORMS:
        raise ValueError("Platforma any, windows yoki linux bo‘lishi kerak.")
    if entry.get("publisher") not in (None, ""):
        result["publisher"] = _pattern(entry["publisher"], "Ishlab chiqaruvchi")
    if entry.get("version") not in (None, ""):
        version = _text(entry["version"], "Versiya", 1, 64)
        if "*" in version or "|" in version:
            raise ValueError("Versiya qoidasida «*» ishlatilmaydi: «15» yozuvi 15.4.2 versiyasiga ham mos keladi.")
        result["version"] = version
    needs_reason = kind in {"prohibited", "special"}
    if entry.get("reason") not in (None, "") or needs_reason:
        result["reason"] = _text(entry.get("reason"), "Sabab", 5, 500)
    if entry.get("owner") not in (None, "") or kind == "special":
        result["owner"] = _text(entry.get("owner"), "Mas’ul", 2, 120)
    if kind == "special":
        expiry = _instant(entry.get("expiresAt"))
        if expiry is None:
            raise ValueError("Maxsus ruxsat uchun amal qilish muddati (sana) kerak.")
        result["expiresAt"] = entry["expiresAt"].strip()
        devices = entry.get("devices")
        if devices not in (None, []):
            if not isinstance(devices, list) or len(devices) > MAX_DEVICES:
                raise ValueError(f"Maxsus ruxsat qurilmalari ro‘yxati {MAX_DEVICES} tagacha bo‘lishi kerak.")
            result["devices"] = [_text(item, "Qurilma", 1, 255) for item in devices]
    elif entry.get("expiresAt") not in (None, "") or entry.get("devices") not in (None, []):
        raise ValueError("Amal qilish muddati va qurilmalar ro‘yxati faqat maxsus ruxsatli yozuvlarda bo‘ladi.")
    return result


def _signature(entry):
    return (entry["list"], entry["name"].casefold(), (entry.get("publisher") or "").casefold(), (entry.get("version") or "").casefold(), entry["platform"])


def validate_software_lists(value) -> dict:
    """The normalised ``softwareLists`` object, or ValueError. An empty object is valid (no lists)."""
    if not isinstance(value, dict):
        raise ValueError("Dasturlar ro‘yxatlari JSON obyekti bo‘lishi kerak.")
    if set(value) - {"mode", "entries"}:
        raise ValueError("Dasturlar ro‘yxatlarida faqat mode va entries maydonlari bo‘lishi mumkin.")
    mode = value.get("mode", "deny_only")
    if mode not in MODES:
        raise ValueError("Ro‘yxat rejimi deny_only yoki allow_list bo‘lishi kerak.")
    raw = value.get("entries", [])
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        raise ValueError(f"Dastur yozuvlari ro‘yxat bo‘lishi kerak ({MAX_ENTRIES} tagacha).")
    entries, ids, signatures = [], set(), set()
    for item in raw:
        entry = normalise_entry(item)
        if entry["id"] in ids:
            raise ValueError(f"Yozuv identifikatori takrorlangan: {entry['id']}.")
        if _signature(entry) in signatures:
            raise ValueError(f"«{entry['name']}» uchun bir xil qoida ikki marta kiritilgan.")
        ids.add(entry["id"])
        signatures.add(_signature(entry))
        entries.append(entry)
    if mode == "allow_list" and not any(entry["list"] == "allowed" for entry in entries):
        raise ValueError("«Ruxsat etilgan ro‘yxatdan tashqari hammasi topilma» rejimi uchun kamida bitta ruxsat etilgan dastur kerak; aks holda hamma dastur topilma bo‘lib qolardi.")
    return {"mode": mode, "entries": entries}


# ---- matching ----------------------------------------------------------------------------------------------------------

def _fold(text):
    return " ".join(str(text).split()).casefold()


def _name_matches(pattern, value):
    folded, wildcard, body = _fold(value), pattern.endswith("*"), _fold(pattern.rstrip("*"))
    return folded.startswith(body) if wildcard else folded == body


def _version_matches(prefix, version):
    folded, wanted = _fold(version), _fold(prefix)
    return folded == wanted or (folded.startswith(wanted) and folded[len(wanted)] in _BOUNDARY)


def _known(value):
    return value.strip() if isinstance(value, str) and value.strip() else None


def entry_matches(entry, name, version, publisher):
    """True (the entry covers this program), False (it does not), None (it might, but the evidence lacks the version or publisher it needs)."""
    if not _name_matches(entry["name"], name):
        return False
    undecided = False
    if entry.get("version"):
        known = _known(version)
        if known is None:
            undecided = True
        elif not _version_matches(entry["version"], known):
            return False
    if entry.get("publisher"):
        known = _known(publisher)
        if known is None:
            undecided = True
        elif not _name_matches(entry["publisher"], known):
            return False
    return None if undecided else True


def _any(entries, name, version, publisher):
    """True when some entry covers the program, else None when some entry might, else False."""
    state = False
    for entry in entries:
        match = entry_matches(entry, name, version, publisher)
        if match is True:
            return True
        if match is None:
            state = None
    return state


def special_state(entry, at):
    """``active`` or ``expired`` (an unreadable date counts as expired: a permission that cannot be dated is not valid)."""
    expiry = _instant(entry.get("expiresAt"))
    return "active" if expiry is not None and expiry > at else "expired"


def classify(lists, mode, name, version, publisher, *, platform, identities, at):
    """The verdict on one installed program: ``fine``, ``special`` (a valid permission covers it), ``prohibited``, ``unlisted``, ``special_expired`` or ``undecided``."""
    entries = [entry for entry in lists["entries"] if entry["platform"] in {"any", platform}]
    prohibited = _any([e for e in entries if e["list"] == "prohibited"], name, version, publisher)
    allowed = _any([e for e in entries if e["list"] == "allowed"], name, version, publisher)
    specials = [e for e in entries if e["list"] == "special" and (not e.get("devices") or identities & {_fold(item) for item in e["devices"]})]
    valid = _any([e for e in specials if special_state(e, at) == "active"], name, version, publisher)
    expired = _any([e for e in specials if special_state(e, at) == "expired"], name, version, publisher)
    violation = prohibited is True or (mode == "allow_list" and prohibited is not True and allowed is False)
    maybe = not violation and (prohibited is None or (mode == "allow_list" and allowed is None))
    if not violation and not maybe:
        return "fine"
    if valid is True:
        return "special"
    if violation:
        if valid is None:
            return "undecided"
        if expired is True:
            return "special_expired"
        return "prohibited" if prohibited is True else "unlisted"
    return "undecided"


# ---- evidence access ---------------------------------------------------------------------------------------------------

def _checks(device):
    value = device.get("checks") if isinstance(device, dict) else None
    return value if isinstance(value, list) else []


def _derived(device, identifier, method):
    from .windows_policy import _intact
    same = [item for item in _checks(device) if isinstance(item, dict) and item.get("id") == identifier]
    if len(same) != 1 or same[0].get("outcome") not in {"observed", "pass", "finding"}:
        return None
    proof = same[0].get("evidence")
    details = proof.get("details") if isinstance(proof, dict) else None
    if (not isinstance(proof, dict) or proof.get("method") != method or not isinstance(details, dict) or details.get("control") != identifier
            or not isinstance(details.get("sources"), list) or not _intact(proof)):
        return None
    return same[0]


def _inventory(rows):
    """The (name, version, publisher) rows when every row is usable, else None: an inventory is judged whole or not at all."""
    if not isinstance(rows, list) or not rows:
        return None
    result = []
    for row in rows:
        if isinstance(row, dict):
            name, version, publisher = row.get("DisplayName"), row.get("DisplayVersion"), row.get("Publisher")
        elif isinstance(row, (tuple, list)) and len(row) == 3:
            name, version, publisher = row
        else:
            return None
        if not isinstance(name, str) or not name.strip() or any(value is not None and not isinstance(value, str) for value in (version, publisher)):
            return None
        result.append((name, version, publisher))
    return result


def _windows_rows(device):
    from .windows_controls import DERIVED_METHOD
    from .windows_policy import _source_rows
    control = _derived(device, "WIN-04", DERIVED_METHOD)
    if control is None:
        return None, None
    rows = _source_rows(device, control, "WIN-SOFTWARE", "software")
    if isinstance(rows, list):
        # The collector writes one row per registry key (hive and key name) and refuses a duplicated one: stored rows that repeat a key, or carry none,
        # are not what it wrote, so the inventory is not trusted (a duplicated list never becomes a pass).
        keys = [(row.get("Hive"), row["Key"].casefold()) if isinstance(row, dict) and isinstance(row.get("Key"), str) and row["Key"].strip() else None for row in rows]
        if None in keys or len(set(keys)) != len(keys):
            return control, None
    return control, _inventory(rows)


def _linux_rows(device):
    from .linux_read import DERIVED_METHOD, read_raw
    from .linux_system import parse_packages
    from .windows_policy import _intact
    control = _derived(device, "LNX-04", DERIVED_METHOD)
    if control is None:
        return None, None
    digests = {ref.get("sha256") for ref in control["evidence"]["details"]["sources"] if isinstance(ref, dict) and ref.get("checkId") == "LIN-PACKAGES"}
    source = read_raw(_checks(device), "LIN-PACKAGES")
    if len(digests) != 1 or not source.ok or source.digest not in digests or not _intact(source.item.get("evidence")):
        return control, None
    rows, invalid, manager, _not_installed = parse_packages(source.text)
    if not rows or invalid or manager is None:
        return control, None
    return control, _inventory([(name, version, None) for name, version in rows])


def _identities(device):
    from .windows_policy import read
    values = {device.get("ip"), device.get("name")}
    computer = read(_checks(device), "WIN-COMPUTER", "computer")
    if computer is not None and len(computer[0]) == 1:
        values.add(computer[0][0].get("Name"))
    return {_fold(value) for value in values if isinstance(value, str) and value.strip()}


def _listed(names, limit=_LISTED):
    shown = ", ".join(names[:limit])
    return shown + (f" va yana {len(names) - limit} ta" if len(names) > limit else "")


def _judge(device, lists, policy, snapshot, at, *, platform, control, rows, noun):
    if not rows:  # nothing to judge is never a pass (apply_software_lists already stops here; this keeps a direct caller honest too)
        return
    mode = lists["mode"]
    identities = _identities(device)
    groups = {"prohibited": [], "unlisted": [], "special_expired": [], "special": [], "undecided": []}
    for name, version, publisher in rows:
        verdict = classify(lists, mode, name, version, publisher, platform=platform, identities=identities, at=at)
        if verdict != "fine":
            groups[verdict].append(f"{name} {version}" if _known(version) else name)
    criterion = {**(control.get("policyCriterion") if isinstance(control.get("policyCriterion"), dict) else {}),
                 "softwareLists": {"mode": mode, "entries": len(lists["entries"]), "policyVersion": policy.get("version", 1)}}
    notes = []
    if groups["special"]:
        notes.append(f"Amaldagi maxsus ruxsat bilan istisno qilingan: {len(groups['special'])} ta ({_listed(groups['special'], 4)}).")
    if groups["undecided"]:
        notes.append(f"{len(groups['undecided'])} ta {noun}ning versiyasi yoki ishlab chiqaruvchisi noma’lum, qoida esa shuni talab qiladi, shu sababli ular baholanmadi: {_listed(groups['undecided'], 4)}.")
    limit = " Reyestrga yozilmagan (portativ) dasturlar bu ro‘yxatda yo‘q." if platform == "windows" else ""
    extra = " ".join(notes)
    current = control.get("outcome")
    hits = []

    def add(code, title, severity, names, text, advice):
        item = finding(device["ip"], 0, code, title, severity, control["evidence"], advice)
        item.update(deviceId=device["id"], device=device.get("name") or device["ip"], outcome="finding", policyCriterion=criterion)
        device.setdefault("findings", []).append(item)
        snapshot.setdefault("findings", []).append(item)
        hits.append(text)

    if groups["prohibited"]:
        names = _listed(groups["prohibited"])
        add("SW-PROHIBITED", "O‘rnatilgan dastur tashkilotning taqiqlangan ro‘yxatida", "O‘rta", names,
            f"Taqiqlangan ro‘yxatga mos {len(groups['prohibited'])} ta {noun} o‘rnatilgan: {names}.",
            f"Tashkilotning taqiqlangan ro‘yxatidagi dastur ({names}) o‘rnatilgan. Uni olib tashlash yoki rasman muddatli maxsus ruxsat berish haqida qaror qiling; audit hech narsani o‘chirmaydi.")
    if groups["special_expired"]:
        names = _listed(groups["special_expired"])
        add("SW-SPECIAL-EXPIRED", "Dasturga berilgan maxsus ruxsat muddati tugagan", "O‘rta", names,
            f"Maxsus ruxsati muddati tugagan {len(groups['special_expired'])} ta {noun} o‘rnatilgan: {names}.",
            f"Dastur ({names}) uchun berilgan maxsus ruxsatning muddati tugagan. Ruxsatni mas’ul shaxs yangilasin yoki dastur olib tashlansin; audit hech narsani o‘chirmaydi.")
    if groups["unlisted"]:
        names = _listed(groups["unlisted"])
        add("SW-UNLISTED", "O‘rnatilgan dastur ruxsat etilgan ro‘yxatda yo‘q", "Past", names,
            f"{len(groups['unlisted'])} ta {noun} ruxsat etilgan ro‘yxatda yo‘q: {names}.",
            f"Dastur ({names}) ruxsat etilgan ro‘yxatda yo‘q. Uni ro‘yxatga qo‘shing, maxsus ruxsat bering yoki olib tashlash haqida qaror qiling; audit hech narsani o‘chirmaydi.")
    if hits:
        control.update(status="finding", outcome="finding", policyCriterion=criterion,
                       reason=" ".join(part for part in (control.get("reason"), " ".join(hits), extra) if part))
        return
    if groups["undecided"]:
        # Never a pass and never a finding for what could not be decided; a pass from an earlier rule is withdrawn.
        control.update(status="observed" if current in {"pass", "observed"} else current, outcome="observed" if current in {"pass", "observed"} else current,
                       policyCriterion=criterion, reason=" ".join(part for part in (control.get("reason"), "Dasturlar ro‘yxati qoidalari bo‘yicha qolgan dasturlarda ayb topilmadi.", extra, "O‘tdi deb belgilanmadi." + limit) if part))
        return
    # A pass needs this layer to be the only judge: when the platform policy (``windowsPolicy``) already applied its own software rules and kept
    # the control ``observed``, that decision stands and this layer only adds its note.
    foreign = isinstance(control.get("policyCriterion"), dict) and "fields" in control["policyCriterion"]
    if mode == "allow_list" and current == "observed" and not foreign:
        control.update(status="pass", outcome="pass", policyCriterion=criterion,
                       reason=" ".join(part for part in (f"Ro‘yxatdagi {len(rows)} ta {noun}ning hammasi ruxsat etilgan yoki amaldagi maxsus ruxsat bilan qoplangan, taqiqlangani yo‘q." + limit, extra) if part))
        return
    note = "Dasturlar ro‘yxati qoidalari bo‘yicha taqiqlangan dastur topilmadi. Bu taqiqlangan dastur yo‘qligining isboti emas." + limit
    control.update(policyCriterion=criterion, reason=" ".join(part for part in (control.get("reason"), note, extra) if part))


def has_rules(lists, platform) -> bool:
    return isinstance(lists, dict) and any(entry["platform"] in {"any", platform} for entry in lists.get("entries", []))


def usable(policy):
    """The stored lists when they have the right shape and at least one entry; a damaged object is skipped, never trusted."""
    value = policy.get("softwareLists") if isinstance(policy, dict) else None
    if not isinstance(value, dict) or not value.get("entries"):
        return None
    try:
        return validate_software_lists(value)
    except (ValueError, TypeError):
        return None


def apply_software_lists(snapshot, policy, at=None):
    """Judge WIN-04 and LNX-04 of every device of a network audit against the organisation's lists (see the module text)."""
    if snapshot.get("demo") or snapshot.get("source") != "network":
        return
    lists = usable(policy)
    if lists is None:
        return
    at = at or datetime.now(timezone.utc)
    devices = snapshot.get("devices")
    for device in devices if isinstance(devices, list) else []:
        if not isinstance(device, dict):
            continue
        for platform, reader, noun, applies in (("windows", _windows_rows, "dastur", has_rules(lists, "windows")),
                                                 ("linux", _linux_rows, "paket", has_rules(lists, "linux"))):
            if not applies:
                continue
            try:
                control, rows = reader(device)
            except (AttributeError, KeyError, TypeError, IndexError):  # a stored check of an unexpected shape: the inventory is unreadable, not a pass
                continue
            if control is None:
                continue
            if not rows:
                # The control exists but its inventory cannot be re-read intact (or has no usable row): nothing is judged and nothing passes.
                control["reason"] = " ".join(part for part in (control.get("reason"), "Dasturlar ro‘yxati qoidalari qo‘llanmadi: o‘rnatilgan dasturlar ro‘yxati to‘liq yoki yaxlit emas.") if part)
                if control.get("outcome") == "pass":
                    control.update(status="observed", outcome="observed")
                continue
            _judge(device, deepcopy(lists), policy, snapshot, at, platform=platform, control=control, rows=rows, noun=noun)


def describe(lists) -> dict:
    """Counts for the Settings page (never judges anything)."""
    entries = lists.get("entries", []) if isinstance(lists, dict) else []
    return {"mode": (lists or {}).get("mode", "deny_only") if isinstance(lists, dict) else "deny_only",
            "counts": {kind: sum(1 for e in entries if e.get("list") == kind) for kind in LISTS}, "total": len(entries)}
