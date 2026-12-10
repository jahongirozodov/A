"""Organisation Windows policy applied to measured Windows facts when results are read (TZ section 9 and 9.1: WIN-04, WIN-11, WIN-12, WIN-13).

The audit stores what it observed on a Windows device (installed programs, local administrators, local accounts and their last logon,
an operator-supplied local password policy) and leaves the judgement open: the controls are ``observed``. The organisation policy
is applied here, on the copy ``analysis.enrich`` makes (at every checkpoint and when a result is read). The engine's live snapshot is
never modified and the saved result records the policy version used, so the same evidence can be judged again under another policy
version. With no ``windowsPolicy`` the audit only reports what it saw: it never passes a control for want of a rule.

``windowsPolicy`` fields (every field is optional):

* ``deniedSoftware`` / ``allowedSoftware`` (WIN-04): rules ``Name`` or ``Name|version`` compared with the registry program name
  (case-insensitive, whole name; a ``*`` at the end of the name matches every name that starts with the text before it). The
  version part matches the version itself or a dotted prefix of it (``15`` matches ``15.4.2``). A denied program is a finding.
  When ``allowedSoftware`` is given, a registered program that matches no allowed rule is a lower-severity finding.
* ``specialSoftware`` (WIN-04): ``Rule@Device`` lets one rule stand on one named device (host name or IP address) even if it is
  denied or not allowed. Nothing is ever removed or changed by the audit.
* ``allowedAdministrators`` (WIN-11): account names (``Name`` or ``DOMAIN\\Name``) or SIDs allowed in the local Administrators group. A bare ``Name``
  matches the account of that name in any domain or on any computer; ``DOMAIN\\Name`` or the SID is the exact form.
* ``inactiveAccountDays`` (WIN-12): an enabled local account whose last logon is older than this many days is a finding.
* ``passwordMinLength``, ``passwordMaxAgeDays``, ``passwordHistoryMin``, ``lockoutThresholdMax``, ``passwordComplexityRequired`` (WIN-13):
  limits for the local password policy the operator exported with ``secedit`` and imported as offline evidence.
* ``usbStoragePolicy``, ``requiredGpos``, ``securityLogMinMB``, ``requiredAuditSettings``, ``forbiddenServices``, ``allowedServices``,
  ``allowedAutoruns``, ``allowedScheduledTasks``, ``tpmRequired``, ``credentialGuardRequired``, ``backupMaxAgeDays``, ``screenLockMaxSeconds``
  (WIN-19 ... WIN-32): see ``windows_hardening_policy``.
"""
from __future__ import annotations

import hashlib
import json

from .configuration_evidence import PLATFORM_CONFIGURATION_FORMAT, configuration_snapshot_format
from .network import finding
from .windows_controls import DERIVED_METHOD, read

_LISTS = {"deniedSoftware": 500, "allowedSoftware": 500, "specialSoftware": 500, "allowedAdministrators": 200, "forbiddenServices": 200, "allowedServices": 200,
          "allowedAutoruns": 500, "allowedScheduledTasks": 500, "requiredGpos": 200, "requiredAuditSettings": 100}
_NUMBERS = {"inactiveAccountDays": (1, 3650), "passwordMinLength": (1, 128), "passwordMaxAgeDays": (1, 999),
            "passwordHistoryMin": (0, 24), "lockoutThresholdMax": (1, 999), "screenLockMaxSeconds": (30, 86400), "securityLogMinMB": (1, 4096),
            "backupMaxAgeDays": (1, 365)}
_FLAGS = ("passwordComplexityRequired", "tpmRequired", "credentialGuardRequired")
_CHOICES = {"usbStoragePolicy": ("block", "readOnly")}
_ENTRY_LIMIT = {"allowedAutoruns": 260, "allowedScheduledTasks": 260}
_FIELDS = set(_LISTS) | set(_NUMBERS) | set(_FLAGS) | set(_CHOICES)
_LABELS = {"deniedSoftware": "Windows: taqiqlangan dasturlar", "allowedSoftware": "Windows: ruxsat etilgan dasturlar",
           "specialSoftware": "Windows: alohida ruxsat berilgan dasturlar", "allowedAdministrators": "Lokal administratorlar guruhida ruxsat etilgan hisoblar",
           "inactiveAccountDays": "Lokal hisob faolsizligi ko‘pi bilan (kun)", "passwordMinLength": "Lokal parol uzunligi kamida",
           "passwordMaxAgeDays": "Lokal parol amal qilish muddati ko‘pi bilan (kun)", "passwordHistoryMin": "Lokal parol tarixi kamida (ta parol)",
           "lockoutThresholdMax": "Lokal bloklash chegarasi ko‘pi bilan (urinish)", "passwordComplexityRequired": "Lokal parol murakkabligi talab qilinadi",
           "forbiddenServices": "Windows: taqiqlangan xizmatlar", "allowedServices": "Windows: ruxsat etilgan xizmatlar (istisno)",
           "allowedAutoruns": "Windows: ruxsat etilgan avtomatik ishga tushuvchi dasturlar", "allowedScheduledTasks": "Windows: ruxsat etilgan rejalashtirilgan vazifalar",
           "requiredGpos": "Windows: qo‘llanishi shart bo‘lgan GPO", "requiredAuditSettings": "Windows: talab qilingan audit sozlamalari",
           "screenLockMaxSeconds": "Ekran bloklash muddati ko‘pi bilan (soniya)", "securityLogMinMB": "Security jurnali hajmi kamida (MB)",
           "backupMaxAgeDays": "Oxirgi zaxira ko‘pi bilan (kun)", "tpmRequired": "TPM talab qilinadi", "credentialGuardRequired": "Credential Guard talab qilinadi",
           "usbStoragePolicy": "USB saqlash qurilmalari siyosati"}
_MAX_ENTRY = 128
_MAX_LISTED = 200


def _rule(text):
    """(name, wildcard, version prefix) of ``Name`` or ``Name|version``; None when the text is not a usable rule."""
    if not isinstance(text, str) or not text.strip() or len(text) > _MAX_ENTRY or not text.isprintable():
        return None
    name, _, version = text.partition("|")
    name, version = " ".join(name.split()), version.strip()
    wildcard = name.endswith("*")
    name = name.rstrip("*").rstrip()
    if not name or "*" in name or "|" in version or "@" in name:
        return None
    return name.casefold(), wildcard, version


def _special(text):
    rule, _, device = (text.rpartition("@") if isinstance(text, str) else ("", "", ""))
    parsed = _rule(rule)
    device = device.strip()
    if parsed is None or not device or len(device) > 255 or not device.isprintable():
        return None
    return parsed, device.casefold()


def validate_windows_policy(value):
    if not isinstance(value, dict):
        raise ValueError("Windows siyosati JSON obyekti bo‘lishi kerak.")
    if set(value) - _FIELDS:
        raise ValueError("Windows siyosatida noma’lum maydon bor.")
    for name, limit in _LISTS.items():
        entries = value.get(name)
        if entries is None:
            continue
        if not isinstance(entries, list) or len(entries) > limit:
            raise ValueError(f"«{_LABELS[name]}» ro‘yxat bo‘lishi kerak (ko‘pi bilan {limit} ta).")
        for entry in entries:
            limit = _ENTRY_LIMIT.get(name, _MAX_ENTRY)
            if name == "requiredAuditSettings":
                from .windows_hardening_policy import audit_rule
                if audit_rule(entry) is None or len(entry) > limit:
                    raise ValueError(f"«{_LABELS[name]}» ro‘yxatidagi yozuv yaroqsiz: «Kichik toifa=Success», «Kichik toifa=Failure» yoki «Kichik toifa=Success and Failure» shaklida yozing.")
                continue
            ok = _special(entry) is not None if name == "specialSoftware" else (
                _rule(entry) is not None if name in {"deniedSoftware", "allowedSoftware"}
                else isinstance(entry, str) and bool(entry.strip()) and len(entry) <= limit and entry.isprintable())
            if not ok:
                hint = ("«Nom», «Nom|versiya» yoki «Qoida@qurilma» shaklida" if name in {"deniedSoftware", "allowedSoftware", "specialSoftware"} else "bir qatorda oddiy matn sifatida")
                raise ValueError(f"«{_LABELS[name]}» ro‘yxatidagi yozuv yaroqsiz: {hint}, {limit} belgigacha yozing.")
        if len({entry.strip().casefold() for entry in entries}) != len(entries):
            raise ValueError(f"«{_LABELS[name]}» ro‘yxatida takroriy yozuv bor.")
    for name, (lower, upper) in _NUMBERS.items():
        number = value.get(name)
        if number is not None and (type(number) is not int or not lower <= number <= upper):
            raise ValueError(f"«{_LABELS[name]}» {lower}–{upper} oralig‘idagi butun son bo‘lishi kerak.")
    for name in _FLAGS:
        if value.get(name) is not None and type(value[name]) is not bool:
            raise ValueError(f"«{_LABELS[name]}» belgi (ha yoki yo‘q) bo‘lishi kerak.")
    for name, choices in _CHOICES.items():
        if value.get(name) is not None and value[name] not in choices:
            raise ValueError(f"«{_LABELS[name]}» qiymati quyidagilardan biri bo‘lishi kerak: {', '.join(choices)}.")


def _usable(value):
    """The stored policy when it has the right shape and at least one rule; a damaged policy is skipped, never trusted."""
    if not isinstance(value, dict) or not value:
        return None
    try:
        validate_windows_policy(value)
    except (ValueError, TypeError):
        return None
    return value if any(value.get(name) not in (None, []) for name in _FIELDS) else None


def _name_matches(rule, name):
    text, wildcard, _prefix = rule
    folded = " ".join(name.split()).casefold()
    return folded.startswith(text) if wildcard else folded == text


def _known_version(version):
    return version.strip() if isinstance(version, str) and version.strip() else None


def _state(rules, name, version):
    """True when a rule matches, None when no rule is shown to match but one needs the version of a program whose version is unknown, else False.

    An unknown version (no DisplayVersion in the registry) can neither match nor clear a rule that has a version part, so it is
    undecided: the caller never turns an undecided program into a pass or into a finding."""
    known, undecided = _known_version(version), False
    for rule in rules:
        if not _name_matches(rule, name):
            continue
        prefix = rule[2]
        if not prefix:
            return True
        if known is None:
            undecided = True
        elif known == prefix or known.startswith(prefix + "."):
            return True
    return None if undecided else False


def _criterion(policy, fields):
    return {"fields": fields, "policyVersion": policy.get("version", 1)}


def _intact(proof):
    """True when an evidence record still hashes to the SHA-256 it was stored with: its content was not changed after the audit."""
    if not isinstance(proof, dict) or not isinstance(proof.get("sha256"), str):
        return False
    body = {key: value for key, value in proof.items() if key != "sha256"}
    try:
        return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest() == proof["sha256"]
    except (TypeError, ValueError):
        return False


def _control(device, identifier):
    same = [item for item in device.get("checks", []) if item.get("id") == identifier]
    if len(same) != 1 or same[0].get("outcome") != "observed":
        return None
    proof = same[0].get("evidence")
    details = proof.get("details") if isinstance(proof, dict) else None
    if (not isinstance(proof, dict) or proof.get("method") != DERIVED_METHOD or not isinstance(details, dict)
            or details.get("control") != identifier or not isinstance(details.get("sources"), list) or not _intact(proof)):
        return None
    return same[0]


def _source_rows(device, control, raw_id, query):
    """The complete rows of the raw check the derived control names by SHA-256; None when it is not exactly that evidence."""
    digests = {ref.get("sha256") for ref in control["evidence"]["details"]["sources"] if isinstance(ref, dict) and ref.get("checkId") == raw_id}
    if len(digests) != 1:
        return None
    raw = [item for item in device.get("checks", []) if item.get("id") == raw_id and (item.get("evidence") or {}).get("sha256") in digests]
    got = read(raw, raw_id, query) if len(raw) == 1 and _intact(raw[0].get("evidence")) else None
    return got[0] if got is not None and got[1] else None


def _record(snapshot, device, control, outcome, reason, criterion, code=None, title=None, severity=None, advice=None):
    control.update(status=outcome, outcome=outcome, policyCriterion=criterion, reason=reason)
    if code:
        item = finding(device["ip"], 0, code, title, severity, control["evidence"], advice)
        item.update(deviceId=device["id"], device=device.get("name") or device["ip"], outcome="finding", policyCriterion=criterion)
        device.setdefault("findings", []).append(item)
        snapshot.setdefault("findings", []).append(item)


def _listed(names, limit=8):
    shown = ", ".join(names[:limit])
    return shown + (f" va yana {len(names) - limit} ta" if len(names) > limit else "")


# ---- WIN-04 ----------------------------------------------------------------------------------------------------------

def _classify(denied, allowed, name, version):
    """"hit" (denied), "unlisted" (not in the allowed list), "undecided" (a rule needs the version and it is unknown) or "fine"."""
    deny = _state(denied, name, version)
    if deny is True:
        return "hit"
    permit = _state(allowed, name, version) if allowed else True
    if permit is False:
        return "unlisted"
    return "undecided" if deny is None or permit is None else "fine"


def _software(snapshot, device, policy, rules):
    control = _control(device, "WIN-04")
    denied = [(text, _rule(text)) for text in rules.get("deniedSoftware") or []]
    allowed = [(text, _rule(text)) for text in rules.get("allowedSoftware") or []]
    if control is None or (not denied and not allowed):
        return
    rows = _source_rows(device, control, "WIN-SOFTWARE", "software")
    if not rows:
        # No row is not an empty machine: an empty or unreadable list is never judged, so it can never become a pass.
        return
    identities = {device.get("ip"), device.get("name")}
    computer = read(device.get("checks", []), "WIN-COMPUTER", "computer")
    if computer is not None and len(computer[0]) == 1:
        identities.add(computer[0][0].get("Name"))
    identities = {value.strip().casefold() for value in identities if isinstance(value, str) and value.strip()}
    special = [parsed for entry in rules.get("specialSoftware") or [] if (parsed := _special(entry)) and parsed[1] in identities]
    hits, unlisted, undecided, exempt = [], [], [], []
    denied_rules, allowed_rules, special_rules = [rule for _text, rule in denied], [rule for _text, rule in allowed], [rule for rule, _device in special]
    for row in rows:
        name, version = row["DisplayName"], row.get("DisplayVersion")
        label = f"{name} {version}" if version else name
        exemption = _state(special_rules, name, version)
        if exemption is True:
            exempt.append(label)
            continue
        kind = _classify(denied_rules, allowed_rules, name, version)
        if kind in ("hit", "unlisted") and exemption is None:
            kind = "undecided"
        if kind == "hit":
            hits.append(label)
        elif kind == "unlisted":
            unlisted.append(label)
        elif kind == "undecided":
            undecided.append(label)
    criterion = _criterion(policy, {"deniedSoftware": [text for text, _ in denied], "allowedSoftware": [text for text, _ in allowed],
                                    "specialAllowedOnThisDevice": len(special)})
    note = f" Maxsus ruxsat bilan istisno qilingan: {len(exempt)} ta dastur." if exempt else ""
    if undecided:
        note += (f" Yana {len(undecided)} ta dasturning versiyasi noma’lum, qoida esa versiyani talab qiladi, shu sababli ular baholanmadi: {_listed(undecided, 4)}.")
    limit = " Reyestrga yozilmagan (portativ) dasturlar bu ro‘yxatda yo‘q."
    if hits:
        text = f"Taqiqlangan ro‘yxatga mos {len(hits)} ta dastur o‘rnatilgan: {_listed(hits)}."
        if unlisted:
            text += f" Yana {len(unlisted)} ta dastur ruxsat etilgan ro‘yxatda yo‘q."
        _record(snapshot, device, control, "finding", text + note, criterion, "WIN-POLICY-SOFTWARE-DENIED", "O‘rnatilgan dastur tashkilot taqiqlari ro‘yxatida",
                "O‘rta", f"Tashkilot siyosatida taqiqlangan dastur ({_listed(hits)}) reyestrda ro‘yxatga olingan. Dasturni olib tashlash yoki rasman maxsus ruxsat berish haqida qaror qiling; "
                "audit hech narsani o‘chirmaydi.")
        return
    if unlisted:
        _record(snapshot, device, control, "finding", f"{len(unlisted)} ta dastur tashkilotning ruxsat etilgan ro‘yxatida yo‘q: {_listed(unlisted)}." + note, criterion,
                "WIN-POLICY-SOFTWARE-UNLISTED", "O‘rnatilgan dastur ruxsat etilgan ro‘yxatda yo‘q", "Past",
                f"Dastur ({_listed(unlisted)}) ruxsat etilgan ro‘yxatda yo‘q. Uni ro‘yxatga qo‘shing, maxsus ruxsat bering yoki olib tashlash haqida qaror qiling; audit hech narsani o‘chirmaydi.")
        return
    if undecided:
        # Never a pass: whether these programs are allowed or denied depends on a version the registry did not give.
        _record(snapshot, device, control, "observed", f"Taqiqlangan va ruxsat etilgan ro‘yxatlar bo‘yicha qolgan dasturlarda ayb topilmadi.{note} O‘tdi deb belgilanmadi.{limit}", criterion)
    elif allowed:
        _record(snapshot, device, control, "pass", f"Reyestrdagi {len(rows)} ta dasturning hammasi ruxsat etilgan ro‘yxatga mos va taqiqlanganlar yo‘q.{note}{limit}", criterion)
    else:
        _record(snapshot, device, control, "observed", f"Reyestrdagi dasturlar taqiqlangan ro‘yxatga mos kelmadi.{note} Bu taqiqlangan dastur yo‘qligining isboti emas.{limit}", criterion)


# ---- WIN-11 ----------------------------------------------------------------------------------------------------------

def _administrators(snapshot, device, policy, rules):
    control = _control(device, "WIN-11")
    allowed = rules.get("allowedAdministrators")
    if control is None or not allowed:
        return
    rows = _source_rows(device, control, "WIN-LOCALADMINS", "localAdmins")
    if not rows:
        # The Administrators group always has a member; an empty answer is an unread group, never a pass.
        return
    allowed_names = {entry.strip().casefold() for entry in allowed}
    unlisted = []
    for row in rows:
        full = f"{row['Domain']}\\{row['Name']}" if row["Domain"] else row["Name"]
        if not ({row["Name"].casefold(), full.casefold(), (row["SID"] or "").casefold()} & allowed_names):
            unlisted.append(full)
    criterion = _criterion(policy, {"allowedAdministrators": list(allowed)})
    if unlisted:
        _record(snapshot, device, control, "finding", f"Lokal administratorlar guruhida ruxsat etilgan ro‘yxatda yo‘q {len(unlisted)} ta a’zo bor: {_listed(unlisted)}.", criterion,
                "WIN-POLICY-ADMINISTRATORS", "Lokal administratorlar guruhida ruxsat etilmagan a’zo", "O‘rta",
                f"A’zo ({_listed(unlisted)}) tashkilotning ruxsat etilgan administratorlar ro‘yxatida yo‘q. Uni ro‘yxatga rasman kiriting yoki guruhdan olib tashlash haqida qaror qiling; audit guruhni o‘zgartirmaydi.")
    else:
        _record(snapshot, device, control, "pass", f"Lokal administratorlar guruhining {len(rows)} ta a’zosi hammasi tashkilotning ruxsat etilgan ro‘yxatida.", criterion)


# ---- WIN-12 ----------------------------------------------------------------------------------------------------------

def _inactive(snapshot, device, policy, rules):
    control = _control(device, "WIN-12")
    days = rules.get("inactiveAccountDays")
    if control is None or days is None:
        return
    details = control["evidence"]["details"]
    accounts = details.get("accounts")
    if (not isinstance(accounts, list) or details.get("accountCount") != len(accounts) or details.get("lastLogonRead") is not True
            or type(details.get("enabledCount")) is not int):
        return
    stale = [f"{row['name']} ({row['daysSinceLogon']} kun)" for row in accounts
             if row.get("disabled") is False and type(row.get("daysSinceLogon")) is int and row["daysSinceLogon"] > days]
    unknown = [row["name"] for row in accounts if row.get("disabled") is False and type(row.get("daysSinceLogon")) is not int]
    criterion = _criterion(policy, {"inactiveAccountDays": days})
    if stale:
        text = f"{len(stale)} ta faol lokal hisob {days} kundan ortiq kirmagan: {_listed(stale)}."
        if unknown:
            text += f" Yana {len(unknown)} ta faol hisobning oxirgi kirish vaqti noma’lum."
        _record(snapshot, device, control, "finding", text, criterion, "WIN-POLICY-INACTIVE-ACCOUNTS", "Uzoq vaqt ishlatilmagan faol lokal hisob", "Past",
                f"Hisob ({_listed(stale)}) uzoq vaqt ishlatilmagan, lekin faol. Kerak bo‘lmasa o‘chirib qo‘yish yoki o‘chirish haqida qaror qiling; audit hisobni o‘zgartirmaydi.")
    elif unknown:
        _record(snapshot, device, control, "observed", f"{days} kundan ortiq kirmagan faol hisob topilmadi, lekin {len(unknown)} ta faol hisobning oxirgi kirish vaqti noma’lum "
                f"({_listed(unknown, 4)}): kirish tarixi yo‘q yoki o‘qilmadi. O‘tdi deb belgilanmadi.", criterion)
    else:
        text = (f"Barcha {details['enabledCount']} ta faol lokal hisob oxirgi {days} kun ichida ishlatilgan." if details["enabledCount"]
                else "Faol lokal hisob yo‘q (hammasi o‘chirilgan), shu sababli uzoq vaqt ishlatilmagan faol hisob topilmadi.")
        _record(snapshot, device, control, "pass", text, criterion)


# ---- WIN-13 (offline evidence import) ---------------------------------------------------------------------------------

def _password(snapshot, device, policy, rules):
    same = [item for item in device.get("checks", []) if item.get("id") == "WIN-13"]
    if len(same) != 1 or same[0].get("outcome") != "observed":
        return
    control = same[0]
    proof = control.get("evidence")
    details = proof.get("details") if isinstance(proof, dict) else None
    values = details.get("passwordPolicy") if isinstance(details, dict) else None
    if (not isinstance(proof, dict) or proof.get("method") != "offline_platform_configuration" or proof.get("source") != "import"
            or not isinstance(values, dict)):
        return
    limits = {name: rules[name] for name in ("passwordMinLength", "passwordMaxAgeDays", "passwordHistoryMin", "lockoutThresholdMax") if rules.get(name) is not None}
    if rules.get("passwordComplexityRequired") is True:
        limits["passwordComplexityRequired"] = True
    if not limits:
        return
    bad, unknown = [], []

    def judge(label, value, ok):
        if value is None:
            unknown.append(label)
        elif not ok(value):
            bad.append(f"{label}: {value}")

    length, age = values.get("minimumPasswordLength"), values.get("maximumPasswordAge")
    history, lockout, complexity = values.get("passwordHistorySize"), values.get("lockoutBadCount"), values.get("passwordComplexity")
    if "passwordMinLength" in limits:
        judge("eng qisqa parol uzunligi", length, lambda value: value >= limits["passwordMinLength"])
    if "passwordMaxAgeDays" in limits:
        judge("parolning eng ko‘p amal qilish muddati (kun)", age, lambda value: 1 <= value <= limits["passwordMaxAgeDays"])
    if "passwordHistoryMin" in limits:
        judge("parol tarixi", history, lambda value: value >= limits["passwordHistoryMin"])
    if "lockoutThresholdMax" in limits:
        judge("bloklash chegarasi (urinish)", lockout, lambda value: 1 <= value <= limits["lockoutThresholdMax"])
    if "passwordComplexityRequired" in limits:
        judge("parol murakkabligi", complexity, lambda value: value is True)
    criterion = _criterion(policy, limits)
    if bad:
        text = "Taqdim etilgan lokal parol siyosati tashkilot mezoniga mos kelmadi: " + "; ".join(bad) + "."
        assessment = "finding"
    elif unknown:
        text = "Taqdim etilgan dalilda quyidagi qiymatlar yo‘q yoki yaroqsiz, shu sababli mezon bilan solishtirilmadi: " + ", ".join(unknown) + "."
        assessment = "not_checked"
    else:
        text = "Taqdim etilgan lokal parol siyosati tashkilotning barcha berilgan mezonlariga mos."
        assessment = "pass"
    control.update(assessment=assessment, policyCriterion=criterion, reason=f"{text} Bu operator taqdim etgan fayl dalili; qurilmaning jonli holati emas.")


def apply_windows_policy(snapshot, policy):
    from .windows_hardening_policy import apply_imported_hardening, apply_live_hardening
    if snapshot.get("demo"):
        return
    rules = _usable(policy.get("windowsPolicy"))
    if rules is None:
        return
    if snapshot.get("source") == "network":
        for device in snapshot.get("devices", []):
            for step in (_software, _administrators, _inactive):
                step(snapshot, device, policy, rules)
            apply_live_hardening(snapshot, device, policy, rules)
    elif configuration_snapshot_format(snapshot) == PLATFORM_CONFIGURATION_FORMAT:
        for device in snapshot.get("devices", []):
            _password(snapshot, device, policy, rules)
            apply_imported_hardening(snapshot, device, policy, rules)
