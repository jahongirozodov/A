"""Organisation Linux policy applied to measured Linux facts when results are read (TZ section 10: LNX-07, LNX-10, LNX-11, LNX-13, LNX-14, LNX-16, LNX-19, LNX-20).

The audit stores what it observed on a Linux host (accounts with full sudo rights, running and enabled services, password and lockout
settings, unencrypted mounts, logging, time sources, privileged containers) and leaves the judgement open: the controls are ``observed``.
The organisation policy is applied here, on the copy ``analysis.enrich`` makes (at every checkpoint and when a result is read). The engine's
live snapshot is never modified and the saved result records the policy version used. With no ``linuxPolicy`` the audit only reports what it
saw: it never passes a control for want of a rule. Unknown facts never satisfy a rule: a value that could not be read leaves the control at
``observed`` and names what is missing.

``linuxPolicy`` fields (every field is optional):

* ``allowedSudoUsers`` (LNX-07): accounts that may hold full (``ALL``) sudo rights; ``root`` is always allowed.
* ``forbiddenServices`` / ``allowedServices`` (LNX-10, LNX-11): service names (``ssh`` or ``ssh.service``; a ``*`` at the end matches a prefix).
  A forbidden service that runs or is enabled is a finding. When ``allowedServices`` is given, every other service is a lower-severity finding.
* ``passwordMinLength``, ``passwordMaxAgeDays``, ``passwordHistoryMin``, ``lockoutThresholdMax`` (LNX-13).
* ``diskEncryptionRequired`` (LNX-16): unencrypted data volumes become a finding.
* ``auditdRequired``, ``remoteLoggingRequired`` (LNX-14): auditd must run; rsyslog must forward to a remote server.
* ``allowedTimeServers`` (LNX-19): time sources written in the configuration must be in this list.
* ``allowedPrivilegedContainers`` (LNX-20): container names that may run privileged or with host namespaces.
* ``backupMaxAgeDays`` (LNX-18): applied to the offline Linux backup evidence (``linux_configuration``).
"""
from __future__ import annotations

import re

from .configuration_evidence import PLATFORM_CONFIGURATION_FORMAT, configuration_snapshot_format
from .linux_read import DERIVED_METHOD
from .windows_policy import _criterion, _intact, _listed, _record

_LISTS = {"allowedSudoUsers": 200, "forbiddenServices": 200, "allowedServices": 500, "allowedTimeServers": 50, "allowedPrivilegedContainers": 200}
_NUMBERS = {"passwordMinLength": (1, 128), "passwordMaxAgeDays": (1, 999), "passwordHistoryMin": (0, 24), "lockoutThresholdMax": (1, 999), "backupMaxAgeDays": (1, 365)}
_FLAGS = ("diskEncryptionRequired", "auditdRequired", "remoteLoggingRequired")
_FIELDS = set(_LISTS) | set(_NUMBERS) | set(_FLAGS)
_LABELS = {"allowedSudoUsers": "Linux: to‘liq sudo huquqi mumkin bo‘lgan hisoblar", "forbiddenServices": "Linux: taqiqlangan xizmatlar",
           "allowedServices": "Linux: ruxsat etilgan xizmatlar", "allowedTimeServers": "Linux: ruxsat etilgan vaqt serverlari",
           "allowedPrivilegedContainers": "Linux: imtiyozli ishlashi mumkin bo‘lgan konteynerlar", "passwordMinLength": "Linux: parol uzunligi kamida",
           "passwordMaxAgeDays": "Linux: parol amal qilish muddati ko‘pi bilan (kun)", "passwordHistoryMin": "Linux: parol tarixi kamida (ta parol)",
           "lockoutThresholdMax": "Linux: bloklash chegarasi ko‘pi bilan (urinish)", "backupMaxAgeDays": "Linux: oxirgi zaxira ko‘pi bilan (kun)",
           "diskEncryptionRequired": "Linux: disk shifrlash talab qilinadi", "auditdRequired": "Linux: auditd talab qilinadi",
           "remoteLoggingRequired": "Linux: jurnalni uzoq serverga yuborish talab qilinadi"}
_MAX_ENTRY = 128
# Only service units are read (LIN-SERVICES, LIN-UNITFILES). A rule that names another unit type could never be evaluated, so it is refused.
_OTHER_UNITS = re.compile(r"\.(socket|timer|target|path|mount|automount|slice|scope|swap|device)\*?$", re.IGNORECASE)
_SERVICE_LISTS = ("forbiddenServices", "allowedServices")
_NOT_RUNNING = ("inactive", "failed")  # the answers of ``systemctl is-active`` that say a unit is not running


def validate_linux_policy(value):
    if not isinstance(value, dict):
        raise ValueError("Linux siyosati JSON obyekti bo‘lishi kerak.")
    if set(value) - _FIELDS:
        raise ValueError("Linux siyosatida noma’lum maydon bor.")
    for name, limit in _LISTS.items():
        entries = value.get(name)
        if entries is None:
            continue
        if not isinstance(entries, list) or len(entries) > limit:
            raise ValueError(f"«{_LABELS[name]}» ro‘yxat bo‘lishi kerak (ko‘pi bilan {limit} ta).")
        for entry in entries:
            if not isinstance(entry, str) or not entry.strip() or len(entry) > _MAX_ENTRY or not entry.isprintable() or any(ch in entry for ch in "\\|"):
                raise ValueError(f"«{_LABELS[name]}» ro‘yxatidagi yozuv yaroqsiz: bir qatorda oddiy matn sifatida, {_MAX_ENTRY} belgigacha yozing.")
        if name in _SERVICE_LISTS and any(_OTHER_UNITS.search(entry.strip()) for entry in entries):
            raise ValueError(f"«{_LABELS[name]}» ro‘yxatida faqat xizmat nomi yoziladi (masalan, telnet yoki rsh): .socket, .timer kabi birliklar o‘qilmaydi, shuning uchun ularni tekshirib bo‘lmaydi.")
        if len({entry.strip().casefold() for entry in entries}) != len(entries):
            raise ValueError(f"«{_LABELS[name]}» ro‘yxatida takroriy yozuv bor.")
    for name, (lower, upper) in _NUMBERS.items():
        number = value.get(name)
        if number is not None and (type(number) is not int or not lower <= number <= upper):
            raise ValueError(f"«{_LABELS[name]}» {lower}–{upper} oralig‘idagi butun son bo‘lishi kerak.")
    for name in _FLAGS:
        if value.get(name) is not None and type(value[name]) is not bool:
            raise ValueError(f"«{_LABELS[name]}» belgi (ha yoki yo‘q) bo‘lishi kerak.")


def _usable(value):
    """The stored policy when it has the right shape and at least one rule; a damaged policy is skipped, never trusted."""
    if not isinstance(value, dict) or not value:
        return None
    try:
        validate_linux_policy(value)
    except (ValueError, TypeError):
        return None
    return value if any(value.get(name) not in (None, [], False) for name in _FIELDS) else None


def _control(device, identifier, outcomes=("observed",)):
    same = [item for item in device.get("checks", []) if item.get("id") == identifier]
    if len(same) != 1 or same[0].get("outcome") not in outcomes:
        return None
    proof = same[0].get("evidence")
    details = proof.get("details") if isinstance(proof, dict) else None
    if (not isinstance(proof, dict) or proof.get("method") != DERIVED_METHOD or not isinstance(details, dict)
            or details.get("control") != identifier or not isinstance(details.get("sources"), list) or not _intact(proof)):
        return None
    return same[0]


def _service_rule(entry):
    text = " ".join(entry.split()).casefold()
    wildcard = text.endswith("*")
    text = text.rstrip("*").rstrip()
    return (text[:-8] if text.endswith(".service") else text), wildcard


def _name_in(rules, name):
    folded = name.casefold()
    folded = folded[:-8] if folded.endswith(".service") else folded
    return any(folded.startswith(text) if wildcard else folded == text for text, wildcard in rules)


# ---- LNX-07 ----------------------------------------------------------------------------------------------------------

def _sudo(snapshot, device, policy, rules):
    allowed = rules.get("allowedSudoUsers")
    control = _control(device, "LNX-07")
    if allowed is None or control is None:
        return
    details = control["evidence"]["details"]
    users = [name for name in details.get("effectiveFullUsers", []) if isinstance(name, str)]
    permitted = {entry.strip().casefold() for entry in allowed}
    extra = sorted(name for name in users if name != "root" and name.casefold() not in permitted)
    escaping = sorted(name for name in details.get("shellRulePrincipals", []) if isinstance(name, str) and name != "root" and name.casefold() not in permitted)
    criterion = _criterion(policy, {"allowedSudoUsers": list(allowed)})
    if extra:
        _record(snapshot, device, control, "finding", f"Siyosatda ruxsat etilmagan, to‘liq sudo huquqiga ega hisoblar: {_listed(extra)}.", criterion,
                "LNX-07-POLICY", "Ruxsat etilmagan hisob to‘liq sudo huquqiga ega", "Yuqori", "Bu hisoblarning sudo huquqini ko‘rib chiqing yoki siyosatdagi ro‘yxatni yangilang.")
    elif escaping:
        control.update(policyCriterion=criterion, reason=control["reason"] + f" Siyosatdagi ro‘yxatda yo‘q, ALL bo‘lmagan, lekin qobiq yoki muharrir orqali root huquqiga olib borishi mumkin qoidalar bor ({_listed(escaping)}): o‘tdi berilmaydi.")
    elif details.get("complete") is True and not details.get("unresolvedPrincipals") and details.get("effectiveFullUsersCut") is False:
        _record(snapshot, device, control, "pass", f"To‘liq (ALL) sudo huquqiga ega barcha hisoblar ({_listed(sorted(users))}) siyosatdagi ro‘yxatda. Faqat mahalliy /etc/passwd va /etc/group bo‘yicha aniqlandi; "
                "faqat ALL buyrug‘i to‘liq huquq hisoblanadi, cheklangan buyruq ro‘yxatlari (qobiq va muharrirdan tashqari) baholanmadi.", criterion)
    else:
        control.update(policyCriterion=criterion, reason=control["reason"] + " Siyosat bo‘yicha ortiqcha hisob topilmadi, lekin sudo ro‘yxati to‘liq emas (guruh a’zoligi, include yoki domen guruhi aniqlanmagan): o‘tdi berilmaydi.")


# ---- LNX-10 and LNX-11 -----------------------------------------------------------------------------------------------

def _services(snapshot, device, policy, rules):
    forbidden = [_service_rule(entry) for entry in rules.get("forbiddenServices") or []]
    allowed = [_service_rule(entry) for entry in rules.get("allowedServices") or []]
    if not forbidden and not allowed:
        return
    for identifier, what in (("LNX-10", "ishlayotgan"), ("LNX-11", "avtomatik yoqiladigan")):
        control = _control(device, identifier)
        if control is None:
            continue
        details = control["evidence"]["details"]
        units = [name for name in details.get("units", []) if isinstance(name, str)]
        hits = sorted(name for name in units if _name_in(forbidden, name))
        unlisted = sorted(name for name in units if allowed and not _name_in(allowed, name) and name not in hits)
        criterion = _criterion(policy, {"forbiddenServices": rules.get("forbiddenServices") or [], "allowedServices": rules.get("allowedServices") or []})
        if hits:
            _record(snapshot, device, control, "finding", f"Siyosatda taqiqlangan {what} xizmatlar: {_listed(hits)}.", criterion,
                    f"{identifier}-POLICY", "Taqiqlangan xizmat ishlayapti yoki yoqilgan", "Yuqori", "Xizmatni to‘xtatish va o‘chirish uchun mas’ul administratorga topshiring; audit hech narsani o‘zgartirmaydi.")
        elif unlisted:
            _record(snapshot, device, control, "finding", f"Siyosatning ruxsat etilgan ro‘yxatida yo‘q {what} xizmatlar ({len(unlisted)} ta): {_listed(unlisted)}.", criterion,
                    f"{identifier}-UNLISTED", "Ruxsat etilgan ro‘yxatda yo‘q xizmat", "Past", "Xizmat kerakligini tekshiring yoki ruxsat etilgan ro‘yxatga qo‘shing.")
        elif details.get("complete") is True:
            _record(snapshot, device, control, "pass", f"Siyosat bo‘yicha taqiqlangan yoki ro‘yxatdan tashqari {what} xizmat topilmadi ({len(units)} ta tekshirildi).", criterion)
        else:
            control.update(policyCriterion=criterion, reason=control["reason"] + " Ro‘yxat to‘liq emas: o‘tdi berilmaydi.")


# ---- LNX-13 ----------------------------------------------------------------------------------------------------------

def _passwords(snapshot, device, policy, rules):
    control = _control(device, "LNX-13")
    wanted = {name: rules[name] for name in ("passwordMinLength", "passwordMaxAgeDays", "passwordHistoryMin", "lockoutThresholdMax") if rules.get(name) is not None}
    if control is None or not wanted:
        return
    facts = control["evidence"]["details"]
    violations, unknown = [], []

    def number(name):
        value = facts.get(name)
        return value if type(value) is int else None

    if "passwordMinLength" in wanted:
        value = number("minLength")
        credits = facts.get("creditRules")
        # A positive credit (dcredit=1 ...) lets a password that has such characters be shorter than minlen by that much, so the real minimum is only known to lie
        # between minlen less the credits and minlen. Below the requirement even at minlen it is a violation; above it only without the credits it is unknown.
        credit = sum(item for item in credits.values() if type(item) is int and item > 0) if isinstance(credits, dict) else 0
        if value is None:
            unknown.append("eng kam uzunlik")
        elif value < wanted["passwordMinLength"]:
            violations.append(f"eng kam uzunlik {value}, talab {wanted['passwordMinLength']}")
        elif value - credit < wanted["passwordMinLength"]:
            unknown.append(f"eng kam uzunlik (minlen {value}, lekin ijobiy kredit qoidalari uni {credit} gacha kamaytirishi mumkin)")
    if "passwordHistoryMin" in wanted:
        value = number("history")
        if value is None:
            unknown.append("parol tarixi")
        elif value < wanted["passwordHistoryMin"]:
            violations.append(f"parol tarixi {value} ta, talab {wanted['passwordHistoryMin']}")
    if "lockoutThresholdMax" in wanted:
        value = number("lockoutThreshold")
        if value is None:
            unknown.append("bloklash chegarasi")
        elif value <= 0 or value > wanted["lockoutThresholdMax"]:
            violations.append(f"bloklash chegarasi {value}, talab 1–{wanted['lockoutThresholdMax']}")
    if "passwordMaxAgeDays" in wanted:
        limit, value = wanted["passwordMaxAgeDays"], number("maxAgeDays")
        if value is None:
            unknown.append("parol muddati (login.defs)")
        elif value > limit:
            violations.append(f"yangi parollar muddati {value} kun, talab {limit}")
        aging = facts.get("accountAging")
        if isinstance(aging, list) and facts.get("accountAgingComplete") is True:
            long_lived = sorted(row["name"] for row in aging if isinstance(row, dict) and (not isinstance(row.get("maxDays"), int) or row["maxDays"] > limit or row["maxDays"] < 0))
            if long_lived:
                violations.append(f"parol muddati talabdan uzoq hisoblar: {_listed(long_lived)}")
        else:
            unknown.append("mavjud hisoblarning parol muddati (shadow o‘qilmadi)")
    criterion = _criterion(policy, wanted)
    if violations:
        _record(snapshot, device, control, "finding", "Parol siyosati talabga mos emas: " + "; ".join(violations) + ".", criterion,
                "LNX-13-POLICY", "Linux parol siyosati tashkilot talabidan zaif", "O‘rta", "PAM, login.defs va pwquality sozlamalarini tashkilot talabiga moslang.")
    elif unknown:
        control.update(policyCriterion=criterion, reason=control["reason"] + " Siyosat bo‘yicha buzilish topilmadi, lekin o‘qilmagan qiymatlar bor: " + ", ".join(unknown) + "; o‘tdi berilmaydi.")
    else:
        _record(snapshot, device, control, "pass", "Parol uzunligi, muddati, tarixi va bloklash chegarasi siyosat talabiga mos.", criterion)


# ---- LNX-14, LNX-16, LNX-19, LNX-20 ----------------------------------------------------------------------------------

def _logging(snapshot, device, policy, rules):
    control = _control(device, "LNX-14", ("pass", "observed"))
    if control is None or not (rules.get("auditdRequired") or rules.get("remoteLoggingRequired")):
        return
    facts = control["evidence"]["details"]
    criterion = _criterion(policy, {"auditdRequired": bool(rules.get("auditdRequired")), "remoteLoggingRequired": bool(rules.get("remoteLoggingRequired"))})
    # Only an explicit "not running" answer of systemd is a finding: a missing or unrecognisable answer is unknown, never a negative.
    if rules.get("auditdRequired") and facts.get("auditdActive") is not True:
        if facts.get("auditdState") in _NOT_RUNNING:
            _record(snapshot, device, control, "finding", "Siyosat auditd ishlashini talab qiladi, lekin auditd faol emas.", criterion,
                    "LNX-14-AUDITD", "auditd talab qilinadi, lekin ishlamayapti", "O‘rta", "auditd xizmatini o‘rnating va yoqing.")
            return
        control.update(outcome="observed", status="observed", policyCriterion=criterion,
                       reason=control["reason"] + " Siyosat auditd ishlashini talab qiladi, lekin auditd holati aniqlanmadi (systemctl aniq javob bermadi): topilma qayd etilmaydi va o‘tdi berilmaydi.")
    if rules.get("remoteLoggingRequired") and not (type(facts.get("remoteForwardingRules")) is int and facts["remoteForwardingRules"] > 0):
        control.update(outcome="tentative", status="tentative", policyCriterion=criterion,
                       reason=control["reason"] + " Siyosat jurnalni uzoq serverga yuborishni talab qiladi: rsyslog yuborish qoidasi topilmadi. Boshqa vositalar (syslog-ng, journal-remote, agent) tekshirilmadi, shuning uchun bu nomzod holat.")
    elif control.get("policyCriterion") != criterion:
        control.update(policyCriterion=criterion)


def _encryption(snapshot, device, policy, rules):
    control = _control(device, "LNX-16")
    if control is None or not rules.get("diskEncryptionRequired"):
        return
    facts = control["evidence"]["details"]
    plain = [name for name in facts.get("unencryptedMounts", []) if isinstance(name, str)]
    plain += [f"swap ({name})" for name in facts.get("unencryptedSwap", []) if isinstance(name, str)]
    criterion = _criterion(policy, {"diskEncryptionRequired": True})
    if plain:
        _record(snapshot, device, control, "finding", f"Siyosat disk shifrlashni talab qiladi, lekin shifrlanmagan hajmlar bor: {_listed(plain)}.", criterion,
                "LNX-16-POLICY", "Disk shifrlash talabi bajarilmagan", "O‘rta", "Hajmlarni LUKS bilan shifrlashni rejalashtiring yoki bulut/saqlash tizimi darajasidagi shifrlashni hujjatlang.")


def _time(snapshot, device, policy, rules):
    allowed = rules.get("allowedTimeServers")
    control = _control(device, "LNX-19", ("pass",))
    if allowed is None or control is None:
        return
    facts = control["evidence"]["details"]
    sources = [name for name in facts.get("configuredSources", []) if isinstance(name, str)]
    permitted = [entry.strip().casefold() for entry in allowed]
    extra = sorted(name for name in sources if name.casefold() not in permitted)
    criterion = _criterion(policy, {"allowedTimeServers": list(allowed)})
    if extra:
        _record(snapshot, device, control, "finding", f"Sozlangan vaqt manbalari siyosatda ruxsat etilmagan: {_listed(extra)}.", criterion,
                "LNX-19-POLICY", "Ruxsat etilmagan vaqt serveri sozlangan", "Past", "Vaqt manbalarini tashkilotning tasdiqlangan serverlariga o‘zgartiring.")
    elif not sources or facts.get("sourcesReadable") is not True:
        control.update(outcome="tentative", status="tentative", policyCriterion=criterion,
                       reason=control["reason"] + " Vaqt manbalari konfiguratsiyadan o‘qilmadi, ruxsat etilgan serverlar bilan solishtirib bo‘lmadi.")
    else:
        control.update(policyCriterion=criterion)


def _containers(snapshot, device, policy, rules):
    allowed = rules.get("allowedPrivilegedContainers")
    control = _control(device, "LNX-20")
    if allowed is None or control is None:
        return
    facts = control["evidence"]["details"]
    permitted = {entry.strip().casefold() for entry in allowed}
    extra = sorted(row["name"] for row in facts.get("riskyContainers", []) if isinstance(row, dict) and str(row.get("name", "")).casefold() not in permitted)
    criterion = _criterion(policy, {"allowedPrivilegedContainers": list(allowed)})
    if extra:
        _record(snapshot, device, control, "finding", f"Siyosatda ruxsat etilmagan imtiyozli yoki host rejimli konteynerlar: {_listed(extra)}.", criterion,
                "LNX-20-POLICY", "Ruxsat etilmagan imtiyozli konteyner", "Yuqori", "Konteyner sozlamalarini cheklang yoki uni siyosatdagi ruxsat ro‘yxatiga asosli ravishda qo‘shing.")
    elif facts.get("complete") is True:
        _record(snapshot, device, control, "pass", "Imtiyozli yoki host rejimli konteynerlarning hammasi siyosatda ruxsat etilgan.", criterion)
    else:
        control.update(policyCriterion=criterion, reason=control["reason"] + " Konteynerlar ro‘yxati to‘liq emas: o‘tdi berilmaydi.")


def apply_linux_policy(snapshot, policy):
    from .linux_configuration import apply_imported_backup
    if snapshot.get("demo"):
        return
    rules = _usable(policy.get("linuxPolicy"))
    if rules is None:
        return
    if snapshot.get("source") == "network":
        for device in snapshot.get("devices", []):
            for step in (_sudo, _services, _passwords, _logging, _encryption, _time, _containers):
                step(snapshot, device, policy, rules)
    elif configuration_snapshot_format(snapshot) == PLATFORM_CONFIGURATION_FORMAT:
        for device in snapshot.get("devices", []):
            apply_imported_backup(snapshot, device, policy, rules)
