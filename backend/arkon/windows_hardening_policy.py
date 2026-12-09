"""Organisation criteria for the Windows hardening controls (WIN-19 ... WIN-33), applied to the copy that is read (see ``windows_policy``).

The live controls of ``windows_hardening`` stay ``observed`` where the verdict depends on the organisation; this module compares the
stored facts with the criteria in ``windowsPolicy`` and writes the verdict, the criterion and the policy version on the copy. With no
criterion a control is left as the audit stored it, so a missing rule never becomes a pass. Whatever the evidence does not show (a list
that is cut, a value that was not read, a service whose state is not a verdict) leaves the control without a verdict.

Criteria (all optional):

``usbStoragePolicy``        ``block`` (USB storage must be blocked) or ``readOnly`` (blocked or write-protected is enough)  -> WIN-19
``requiredGpos``            GPO names that must be applied (live RSoP or ``gpresult`` import)                              -> WIN-20
``securityLogMinMB``        smallest Security log size in MB; a log that never overwrites old events is also a finding   -> WIN-21
``requiredAuditSettings``   ``Subcategory=Success|Failure|Success and Failure`` from the ``auditpol`` import              -> WIN-21
``forbiddenServices``       services this organisation does not allow to run                                              -> WIN-23
``allowedServices``         services the organisation accepts even if the signed list names them                         -> WIN-23
``allowedAutoruns``         names or program paths allowed to start automatically (``*`` at the end matches a prefix)      -> WIN-24
``allowedScheduledTasks``   task paths allowed (tasks under ``\\Microsoft\\`` are not compared)                            -> WIN-25
``tpmRequired``             the machine must have a TPM                                                                    -> WIN-27
``credentialGuardRequired`` Credential Guard must run                                                                      -> WIN-28
``backupMaxAgeDays``        oldest acceptable last successful backup of the operator's backup evidence                     -> WIN-30
``screenLockMaxSeconds``    longest acceptable inactivity time before the screen locks                                     -> WIN-32
"""
from __future__ import annotations

from .windows_controls import DERIVED_METHOD
from .windows_hardening import service_enabled
from .windows_policy import _criterion, _intact, _listed, _record, _source_rows

IMPORT_METHOD = "offline_platform_configuration"
AUDIT_BITS = {"success": 1, "failure": 2, "success and failure": 3}


def audit_rule(entry):
    """(subcategory text, required bits) of ``Subcategory=Success|Failure|Success and Failure``; None when it is not that shape."""
    if not isinstance(entry, str) or "=" not in entry:
        return None
    name, _, setting = entry.rpartition("=")
    name, bits = " ".join(name.split()), AUDIT_BITS.get(" ".join(setting.split()).casefold())
    return (name, bits) if name and bits and name.isprintable() else None


def _rules(entries):
    return [" ".join(entry.split()).casefold() for entry in entries or [] if isinstance(entry, str) and entry.strip()]


def _matches(rules, *texts):
    for rule in rules:
        wildcard, base = rule.endswith("*"), rule.rstrip("*").rstrip()
        for text in texts:
            if isinstance(text, str):
                folded = " ".join(text.split()).casefold()
                if folded.startswith(base) if wildcard else folded == base:
                    return True
    return False


def _derived(device, identifier, outcomes=("observed",)):
    """The one stored derived control of ``identifier`` with an untouched evidence record, or None."""
    same = [item for item in device.get("checks", []) if item.get("id") == identifier]
    if len(same) != 1 or same[0].get("outcome") not in outcomes:
        return None
    proof = same[0].get("evidence")
    details = proof.get("details") if isinstance(proof, dict) else None
    if (not isinstance(proof, dict) or proof.get("method") != DERIVED_METHOD or not isinstance(details, dict) or details.get("control") != identifier
            or not isinstance(details.get("sources"), list) or not _intact(proof)):
        return None
    return same[0]


def _details(control):
    return control["evidence"]["details"]


def _empty_list(snapshot, device, control, criterion, what):
    """An empty list is never a result: a Windows machine always has services and scheduled tasks, so the list was not read or was filtered out.

    The organisation criterion stays on the control with the reason, and the control is left ``observed`` (a stale ``pass`` is withdrawn)."""
    _record(snapshot, device, control, "observed", f"{what} ro‘yxati bo‘sh qaytdi; bo‘sh ro‘yxat tashkilot talabi bajarilganini isbotlamaydi (ro‘yxat o‘qilmagan yoki filtrlangan bo‘lishi mumkin). "
            "O‘tdi deb belgilanmadi.", criterion)


# ---- live controls ---------------------------------------------------------------------------------------------------

def _usb(snapshot, device, policy, rules):
    wanted, control = rules.get("usbStoragePolicy"), _derived(device, "WIN-19")
    if wanted not in ("block", "readOnly") or control is None:
        return
    state, exact = _details(control).get("state"), _details(control).get("exact")
    criterion = _criterion(policy, {"usbStoragePolicy": wanted})
    need = "bloklangan bo‘lishi" if wanted == "block" else "bloklangan yoki faqat o‘qish rejimida bo‘lishi"
    names = {"blocked": "bloklangan", "readOnly": "faqat o‘qish rejimida", "allowed": "cheklanmagan"}
    ok = state == "blocked" or (state == "readOnly" and wanted == "readOnly")
    if ok:
        _record(snapshot, device, control, "pass", f"USB saqlash qurilmalari {names[state]}; tashkilot talabi: {need} kerak.", criterion)
    elif state == "allowed" or (state == "readOnly" and exact):
        _record(snapshot, device, control, "finding", f"USB saqlash qurilmalari {names[state]}, tashkilot talabi esa {need} kerak.", criterion, "WIN-POLICY-USB",
                "USB saqlash qurilmalari tashkilot siyosatiga mos emas", "O‘rta",
                "USB saqlash qurilmalarini siyosatga muvofiq cheklash (USBSTOR drayveri yoki guruh siyosati) haqida qaror qiling. Audit sozlamani o‘zgartirmaydi.")
    else:
        _record(snapshot, device, control, "observed", "USB siyosatining ba’zi qiymatlari o‘qilmadi, shu sababli tashkilot talabi bilan solishtirilmadi.", criterion)


def _gpo(snapshot, device, policy, rules):
    required, control = rules.get("requiredGpos"), _derived(device, "WIN-20")
    if not required or control is None:
        return
    details = _details(control)
    applied = details.get("applied")
    if details.get("origin") != "rsop" or details.get("listComplete") is not True or not isinstance(applied, list) or details.get("appliedCount") != len(applied):
        return
    have = {name.casefold() for name in applied if isinstance(name, str)}
    missing = [name for name in required if name.strip().casefold() not in have]
    criterion = _criterion(policy, {"requiredGpos": list(required)})
    if missing:
        denied = [name for name in details.get("denied", []) if isinstance(name, str) and name.casefold() in {item.strip().casefold() for item in missing}]
        extra = f" Ulardan {len(denied)} tasi ruxsat yoki filtr sababli qo‘llanmagan." if denied else ""
        _record(snapshot, device, control, "finding", f"Talab qilingan {len(missing)} ta GPO qo‘llanmagan: {_listed(missing)}.{extra}", criterion, "WIN-POLICY-GPO",
                "Talab qilingan guruh siyosati qo‘llanmagan", "O‘rta",
                f"GPO ({_listed(missing)}) qurilmaga qo‘llanishi kerak. Qo‘llanish doirasi, filtr va ruxsatlarni administrator tekshirsin; audit siyosatni o‘zgartirmaydi.")
    else:
        _record(snapshot, device, control, "pass", f"Talab qilingan {len(required)} ta GPO ning hammasi qo‘llangan (RSoP).", criterion)


def _log(snapshot, device, policy, rules):
    minimum, control = rules.get("securityLogMinMB"), _derived(device, "WIN-21")
    if minimum is None or control is None:
        return
    details = _details(control)
    size, mode = details.get("maxFileSizeMB"), details.get("overwritePolicy")
    if type(size) is not int or mode not in ("whenneeded", "outdated", "never"):
        return
    criterion = _criterion(policy, {"securityLogMinMB": minimum})
    problems = []
    if size < minimum:
        problems.append(f"jurnal hajmi {size} MB, talab kamida {minimum} MB")
    if mode == "never":
        problems.append("to‘lgan jurnal eski hodisalarni almashtirmaydi")
    if problems:
        _record(snapshot, device, control, "finding", "Security jurnali sozlamasi tashkilot talabiga mos emas: " + "; ".join(problems) + ".", criterion, "WIN-POLICY-SECURITY-LOG",
                "Security jurnali sozlamasi tashkilot talabiga mos emas", "O‘rta",
                "Jurnal hajmini oshirish va almashtirish rejimini siyosatga moslash haqida qaror qiling. Audit sozlamani o‘zgartirmaydi.")
    else:
        _record(snapshot, device, control, "pass", f"Security jurnali hajmi {size} MB (talab kamida {minimum} MB) va to‘lganda eski hodisalar almashtiriladi.", criterion)


def _services(snapshot, device, policy, rules):
    forbidden, allowed = _rules(rules.get("forbiddenServices")), _rules(rules.get("allowedServices"))
    control = _derived(device, "WIN-23", ("observed", "finding", "pass"))
    if control is None or not (forbidden or allowed):
        return
    details = _details(control)
    rows = _source_rows(device, control, "WIN-SERVICES", "services")
    if rows is None:
        return
    criterion = _criterion(policy, {"forbiddenServices": list(rules.get("forbiddenServices") or []), "allowedServices": list(rules.get("allowedServices") or [])})
    if not rows:
        return _empty_list(snapshot, device, control, criterion, "Xizmatlar")
    signed = {}
    if details.get("signedListRead"):
        for entry in details.get("hits", []):
            if isinstance(entry, dict) and isinstance(entry.get("service"), str):
                signed[entry["service"].casefold()] = entry["service"]
    hit, unclear = [], []
    for row in rows:
        name = row.get("Name")
        if isinstance(name, str) and _matches(forbidden, name):
            state = service_enabled(row)
            if state is True:
                hit.append(name)
            elif state is None:
                unclear.append(name)
    live_forbidden = [name for name in hit if not _matches(allowed, name) and name.casefold() not in signed]
    live_signed = [name for key, name in signed.items() if not _matches(allowed, name)]
    if live_forbidden:
        _record(snapshot, device, control, "finding", f"Tashkilot taqiqlagan {len(live_forbidden)} ta xizmat yoqilgan: {_listed(live_forbidden)}." + (f" Imzolangan ro‘yxat bo‘yicha yana {len(live_signed)} ta." if live_signed else ""),
                criterion, "WIN-POLICY-SERVICES", "Tashkilot taqiqlagan xizmat yoqilgan", "O‘rta",
                f"Xizmat ({_listed(live_forbidden)}) tashkilot siyosatida taqiqlangan. Uni to‘xtatish yoki rasman istisno qilish haqida qaror qiling; audit xizmatni to‘xtatmaydi.")
        return
    if control["outcome"] == "finding":
        if live_signed:
            control["policyCriterion"] = criterion
            return
        # Every service of the signed list that runs is accepted by the organisation: the finding is withdrawn, but this is an exception, not a pass.
        device["findings"] = [item for item in device.get("findings", []) if item.get("checkId") != "WIN-23"]
        snapshot["findings"] = [item for item in snapshot.get("findings", []) if not (item.get("checkId") == "WIN-23" and item.get("ip") == device.get("ip"))]
        _record(snapshot, device, control, "observed", f"Imzolangan ro‘yxatdagi yoqilgan xizmat(lar) ({_listed(list(signed.values()))}) tashkilot tomonidan qabul qilingan istisno. Bu o‘tdi emas.", criterion)
        return
    if control["outcome"] == "pass":
        control["policyCriterion"] = criterion
        return
    if forbidden and not unclear and not signed and not details.get("signedListRead"):
        _record(snapshot, device, control, "pass", f"Tashkilot taqiqlagan xizmatlardan birortasi yoqilmagan (xizmatlar ro‘yxati to‘liq o‘qilgan). Ro‘yxatda yo‘q xizmatlar baholanmadi.", criterion)
    else:
        if not forbidden:
            # Only exceptions are configured: nothing was compared against a list of forbidden services, so no verdict is given.
            text = "Tashkilot taqiqlagan xizmatlar ro‘yxati berilmagan: faqat istisno (ruxsat etilgan) xizmatlar hisobga olindi, xizmatlar tashkilot talabi bo‘yicha baholanmadi."
        else:
            note = f" {len(unclear)} ta taqiqlangan xizmatning holati noaniq." if unclear else ""
            text = f"Tashkilot taqiqlagan xizmatlar yoqilgan holda topilmadi.{note}"
        _record(snapshot, device, control, "observed", f"{text} O‘tdi deb belgilanmadi.", criterion)


def _autoruns(snapshot, device, policy, rules):
    allowed, control = _rules(rules.get("allowedAutoruns")), _derived(device, "WIN-24")
    if not allowed or control is None:
        return
    details = _details(control)
    entries = details.get("entries")
    if (not isinstance(entries, list) or details.get("entryCount") != len(entries) or details.get("listComplete") is not True or details.get("runKeysRead") is not True
            or details.get("startupCommandsRead") is not True or details.get("machineWideFromWritablePath")):
        return
    criterion = _criterion(policy, {"allowedAutoruns": list(rules["allowedAutoruns"])})
    if not entries:
        return _empty_list(snapshot, device, control, criterion, "Avtomatik ishga tushuvchi yozuvlar")
    unlisted = sorted({entry["name"] for entry in entries if isinstance(entry, dict) and not _matches(allowed, entry.get("name"), entry.get("path"))}, key=str.casefold)
    if unlisted:
        _record(snapshot, device, control, "finding", f"{len(unlisted)} ta avtomatik ishga tushuvchi yozuv tashkilotning ruxsat etilgan ro‘yxatida yo‘q: {_listed(unlisted)}.", criterion,
                "WIN-POLICY-AUTORUNS", "Avtomatik ishga tushuvchi dastur ruxsat etilgan ro‘yxatda yo‘q", "Past",
                f"Yozuv ({_listed(unlisted)}) ruxsat etilgan ro‘yxatda yo‘q. Uni ro‘yxatga kiriting yoki olib tashlash haqida qaror qiling; audit reyestrni o‘zgartirmaydi.")
    else:
        _record(snapshot, device, control, "pass", f"{len(entries)} ta avtomatik ishga tushuvchi yozuvning hammasi tashkilotning ruxsat etilgan ro‘yxatida. Foydalanuvchining shaxsiy Run kalitlari bu ro‘yxatda emas.", criterion)


def _tasks(snapshot, device, policy, rules):
    allowed, control = _rules(rules.get("allowedScheduledTasks")), _derived(device, "WIN-25")
    if not allowed or control is None:
        return
    details = _details(control)
    tasks = details.get("tasks")
    if not isinstance(tasks, list) or details.get("taskCount") != len(tasks) or details.get("listComplete") is not True or details.get("systemFromWritablePath"):
        return
    criterion = _criterion(policy, {"allowedScheduledTasks": list(rules["allowedScheduledTasks"])})
    if not tasks:
        return _empty_list(snapshot, device, control, criterion, "Rejalashtirilgan vazifalar")
    own = [entry["task"] for entry in tasks if isinstance(entry, dict) and isinstance(entry.get("task"), str) and not entry["task"].casefold().startswith("\\microsoft\\")]
    unlisted = sorted({name for name in own if not _matches(allowed, name)}, key=str.casefold)
    if unlisted:
        _record(snapshot, device, control, "finding", f"{len(unlisted)} ta rejalashtirilgan vazifa tashkilotning ruxsat etilgan ro‘yxatida yo‘q: {_listed(unlisted)}.", criterion,
                "WIN-POLICY-TASKS", "Rejalashtirilgan vazifa ruxsat etilgan ro‘yxatda yo‘q", "Past",
                f"Vazifa ({_listed(unlisted)}) ruxsat etilgan ro‘yxatda yo‘q. Uni ro‘yxatga kiriting yoki olib tashlash haqida qaror qiling; audit vazifani o‘zgartirmaydi.")
    else:
        shown = (f"Microsoft papkasidan tashqari {len(own)} ta vazifaning hammasi tashkilotning ruxsat etilgan ro‘yxatida." if own
                 else f"Barcha {len(tasks)} ta vazifa Microsoft papkasida; undan tashqari vazifa yo‘q.")
        _record(snapshot, device, control, "pass", f"{shown} Microsoft papkasidagi vazifalar solishtirilmadi.", criterion)


def _tpm(snapshot, device, policy, rules):
    control = _derived(device, "WIN-27")
    if rules.get("tpmRequired") is not True or control is None:
        return
    details = _details(control)
    if details.get("present") is False and details.get("instanceCount") == 0 and details.get("listComplete") is True:
        _record(snapshot, device, control, "finding", "Tashkilot TPM talab qiladi, lekin qurilmada TPM topilmadi.", _criterion(policy, {"tpmRequired": True}), "WIN-POLICY-TPM",
                "Talab qilingan TPM topilmadi", "O‘rta", "TPM bor-yo‘qligini (virtual qurilmada vTPM) va firmware sozlamasini tekshiring. Audit TPM ni boshqarmaydi.")


def _guard(snapshot, device, policy, rules):
    control = _derived(device, "WIN-28")
    if rules.get("credentialGuardRequired") is not True or control is None:
        return
    details = _details(control)
    if details.get("credentialGuardRunning") is False and details.get("credentialGuardConfigured") is False and details.get("listComplete") is True:
        _record(snapshot, device, control, "finding", "Tashkilot Credential Guard talab qiladi, lekin u ishlamayapti va sozlanmagan.", _criterion(policy, {"credentialGuardRequired": True}),
                "WIN-POLICY-CREDENTIAL-GUARD", "Talab qilingan Credential Guard ishlamayapti", "O‘rta",
                "Credential Guard ni yoqish uchun Windows nashri va apparat talablarini tekshiring. Audit sozlamani o‘zgartirmaydi.")


def _screen_lock(snapshot, device, policy, rules):
    limit, control = rules.get("screenLockMaxSeconds"), _derived(device, "WIN-32")
    if limit is None or control is None:
        return
    details = _details(control)
    machine, users = details.get("machineInactivitySeconds"), details.get("users")
    if not isinstance(users, list) or details.get("listComplete") is not True:
        return
    criterion = _criterion(policy, {"screenLockMaxSeconds": limit})
    bad = [user["sid"] for user in users if isinstance(user, dict) and (user.get("state") == "noLock" or (user.get("state") == "locks" and type(user.get("timeoutSeconds")) is int and user["timeoutSeconds"] > limit))]
    problem = None
    if machine is not None and machine <= limit:
        _record(snapshot, device, control, "pass", f"Kompyuter darajasida ekran {machine} soniyadan keyin bloklanadi (talab: ko‘pi bilan {limit} s).", criterion)
        return
    if machine is not None and (not users or bad):
        problem = f"kompyuter darajasida bloklash {machine} s (talab: ko‘pi bilan {limit} s)"
    elif machine is None and bad:
        problem = f"{len(bad)} ta yuklangan foydalanuvchida ekran bloklash yoqilmagan yoki {limit} s dan uzoq ({_listed(bad, 3)})"
    if problem:
        _record(snapshot, device, control, "finding", f"Ekran avtomatik bloklash tashkilot talabiga mos emas: {problem}.", criterion, "WIN-POLICY-SCREEN-LOCK",
                "Ekran avtomatik bloklash tashkilot talabiga mos emas", "O‘rta",
                "Faol bo‘lmaslik muddatini (InactivityTimeoutSecs yoki ekran saqlovchi) talabga moslash haqida qaror qiling. Audit sozlamani o‘zgartirmaydi.")
    else:
        _record(snapshot, device, control, "observed", "Kompyuter darajasida talabga mos bloklash muddati yo‘q; yuklangan foydalanuvchilarda ayb topilmadi, lekin boshqa foydalanuvchilar noma’lum. O‘tdi deb belgilanmadi.", criterion)


def apply_live_hardening(snapshot, device, policy, rules):
    for step in (_usb, _gpo, _log, _services, _autoruns, _tasks, _tpm, _guard, _screen_lock):
        step(snapshot, device, policy, rules)


# ---- imported evidence -------------------------------------------------------------------------------------------------

def _imported(device, identifier):
    same = [item for item in device.get("checks", []) if item.get("id") == identifier]
    if len(same) != 1 or same[0].get("assessment") != "observed":
        return None
    proof = same[0].get("evidence")
    details = proof.get("details") if isinstance(proof, dict) else None
    if not isinstance(proof, dict) or proof.get("method") != IMPORT_METHOD or proof.get("source") != "import" or not isinstance(details, dict):
        return None
    return same[0]


def _assess(control, assessment, text, criterion):
    control.update(assessment=assessment, policyCriterion=criterion, reason=f"{text} Bu operator taqdim etgan fayl dalili; qurilmaning jonli holati emas.")


def _imported_gpo(snapshot, device, policy, rules):
    required, control = rules.get("requiredGpos"), _imported(device, "WIN-20")
    if not required or control is None:
        return
    details = control["evidence"]["details"]
    applied = details.get("applied")
    if details.get("origin") != "gpresult" or details.get("listComplete") is not True or not isinstance(applied, list):
        return
    have = {name.casefold() for name in applied if isinstance(name, str)}
    missing = [name for name in required if name.strip().casefold() not in have]
    criterion = _criterion(policy, {"requiredGpos": list(required)})
    if missing:
        _assess(control, "finding", f"Talab qilingan {len(missing)} ta GPO qo‘llanmagan: {_listed(missing)}.", criterion)
    else:
        _assess(control, "pass", f"Talab qilingan {len(required)} ta GPO ning hammasi gpresult dalilida qo‘llangan.", criterion)


def _imported_audit(snapshot, device, policy, rules):
    required, control = rules.get("requiredAuditSettings"), _imported(device, "WIN-21")
    if not required or control is None:
        return
    rows = control["evidence"]["details"].get("auditPolicy")
    if control["evidence"]["details"].get("origin") != "auditpol" or not isinstance(rows, list):
        return
    by_name = {row["subcategory"].casefold(): row for row in rows if isinstance(row, dict) and isinstance(row.get("subcategory"), str)}
    by_guid = {row["guid"].casefold(): row for row in rows if isinstance(row, dict) and isinstance(row.get("guid"), str)}
    bad, unknown = [], []
    for entry in required:
        rule = audit_rule(entry)
        if rule is None:
            continue
        name, bits = rule
        row = by_name.get(name.casefold()) or by_guid.get("{" + name.strip("{}").lower() + "}")
        if row is None or type(row.get("value")) is not int:
            unknown.append(name)
        elif row["value"] & bits != bits:
            bad.append(f"{name}: {row.get('setting')}")
    criterion = _criterion(policy, {"requiredAuditSettings": list(required)})
    if bad:
        _assess(control, "finding", "Audit siyosati tashkilot talabiga mos emas: " + "; ".join(bad) + ".", criterion)
    elif unknown:
        _assess(control, "not_checked", f"Faylda {len(unknown)} ta talab qilingan kichik toifa topilmadi: {_listed(unknown)}.", criterion)
    else:
        _assess(control, "pass", f"Talab qilingan {len(required)} ta audit sozlamasi faylda mos.", criterion)


def _imported_backup(snapshot, device, policy, rules):
    limit, control = rules.get("backupMaxAgeDays"), _imported(device, "WIN-30")
    if limit is None or control is None:
        return
    age = control["evidence"]["details"].get("ageDays")
    if type(age) is not int or age < 0:
        return
    criterion = _criterion(policy, {"backupMaxAgeDays": limit})
    if age <= limit:
        _assess(control, "pass", f"Oxirgi muvaffaqiyatli zaxira {age} kun oldin (talab: ko‘pi bilan {limit} kun). Tiklash sinovi tekshirilmagan.", criterion)
    else:
        _assess(control, "finding", f"Oxirgi muvaffaqiyatli zaxira {age} kun oldin, talab ko‘pi bilan {limit} kun.", criterion)


def apply_imported_hardening(snapshot, device, policy, rules):
    for step in (_imported_gpo, _imported_audit, _imported_backup):
        step(snapshot, device, policy, rules)
