"""Raw checks of the Windows hardening passes (WIN-18 ... WIN-33): row cleaning, completeness rules and the pass runner.

The two constant read-only scripts live in ``windows_hardening_scripts``; they read hardening registry settings, start-up entries,
scheduled tasks, TPM, Credential Guard, the Security log's configuration, RSoP, NetBIOS, VSS and the clock. Each answer becomes a raw
``WIN-*`` check whose evidence keeps the cleaned rows; ``windows_hardening`` and its sibling modules judge the controls from those stored
checks and open no connection themselves.

Task arguments and start-up command lines never reach the stored evidence: only the program path and whether arguments exist are kept (a
command line may carry a secret). Key protectors, recovery passwords, LAPS passwords and password hashes are never requested.
"""
from __future__ import annotations

import re
from typing import Callable

from .network import check, evidence
from .windows_extended import _int, _text
from .windows_hardening_scripts import (CLASS_KEYS, DWORD, ROW_LIMIT, RUN_KEYS, SETTINGS, SETTINGS_KEYS, STRING, USER_AREAS, USER_SID, USER_VALUES,
                                        WINDOWS_CLASSES_SCRIPT, WINDOWS_SETTINGS_SCRIPT)

HARDENING_TITLES = {
    "settings": "Windows xavfsizlik sozlamalari (reyestr)",
    "userSettings": "Kirgan foydalanuvchilarning ekran saqlovchi sozlamalari",
    "autorunKeys": "Avtomatik ishga tushish: Run va RunOnce reyestri",
    "startupCommands": "Avtomatik ishga tushuvchi buyruqlar (Win32_StartupCommand)",
    "scheduledTasks": "Rejalashtirilgan vazifalar (Task Scheduler)",
    "bitlockerMethod": "BitLocker shifrlash usuli",
    "systemDrive": "Tizim diski",
    "tpm": "TPM holati",
    "deviceGuard": "Device Guard va Credential Guard holati",
    "eventLog": "Xavfsizlik jurnali sozlamalari",
    "gpo": "Qo‘llanilgan guruh siyosatlari (RSoP)",
    "netbios": "NetBIOS over TCP/IP sozlamalari",
    "shadowCopies": "VSS soya nusxalari",
    "clock": "Soat farqi (UTC)",
}
RAW_IDS = frozenset("WIN-" + key.upper() for key in HARDENING_TITLES)
# Raw checks of optional components (a machine may have no TPM, no RSoP data, no VSS): they do not decide the status of the whole Windows module.
OPTIONAL_RAW_IDS = RAW_IDS
HARDENING_SCRIPTS = (("settings", WINDOWS_SETTINGS_SCRIPT, SETTINGS_KEYS), ("classes", WINDOWS_CLASSES_SCRIPT, CLASS_KEYS))

_PROGRAM = re.compile(r'^(.*?\.(?:exe|com|bat|cmd|msi|dll|vbs|vbe|js|jse|wsf|ps1|scr|lnk|cpl|hta))(?=[\s,"]|$)', re.IGNORECASE)
_QUOTED_ARGUMENTS = re.compile(r"^(.*?\.(?:exe|com|bat|cmd|msi|dll|vbs|vbe|js|jse|wsf|ps1|scr|lnk|cpl|hta))\s+\S", re.IGNORECASE)
_ABSOLUTE = re.compile(r"^(?:[A-Za-z]:\\|\\\\|%[A-Za-z0-9_]+%\\)")
_REGISTRY_STATUS = {"permission_denied": ("permission_denied", "Ma’lumotga kirish huquqi yo‘q."),
                    "not_present": ("not_checked", "Bu Windows tizimida kerakli CIM sinfi, nom maydoni yoki reyestr bo‘limi mavjud emas.")}
_RUN_SOURCES = frozenset(RUN_KEYS)
_TASK_STATES = frozenset({"ready", "running", "disabled", "queued", "unknown"})


def program_path(command):
    """(program path, whether arguments follow) of a command line, or (None, False) when it is not usable text.

    Only the path is kept: a command line can carry a password or token, so the arguments are never stored."""
    if not isinstance(command, str):
        return None, False
    text = command.strip()
    if not text or len(text) > 1024 or not text.isprintable():
        return None, False
    if text.startswith('"'):
        end = text.find('"', 1)
        if end < 2:
            return None, False
        inner = text[1:end].strip()
        # A whole command line put in one pair of quotes ("C:\\x.exe /key:v") still has the program first: whatever follows the executable name is an argument and is dropped.
        cut = _QUOTED_ARGUMENTS.match(inner)
        if cut:
            return cut.group(1).strip() or None, True
        return inner or None, bool(text[end + 1:].strip())
    found = _PROGRAM.match(text)
    if found:
        candidate = found.group(1).strip()
        # A path with spaces is trusted only when it starts like a real path and has no option-like piece; otherwise the first word is the program.
        if " " not in candidate or (_ABSOLUTE.match(candidate) and not re.search(r"\s[-/]", candidate)):
            return candidate, bool(text[found.end():].strip())
    first, _, rest = text.partition(" ")
    return first, bool(rest.strip())


def _path(command):
    path, arguments = program_path(command)
    if path is None or len(path) > 520 or "�" in path:
        return None, False
    return path, arguments


def _settings_row(row):
    spec = SETTINGS.get(row.get("Id")) if isinstance(row.get("Id"), str) else None
    result, value = _int(row.get("Result")), row.get("Value")
    if spec is None or result is None or not -1 <= result <= 0xFFFF:
        return None
    if result == 0:
        if spec[2] == DWORD and not (type(value) is int and 0 <= value <= 0xFFFFFFFF):
            return None
        if spec[2] == STRING and not (isinstance(value, str) and len(value) <= 512 and value.isprintable() and "\ufffd" not in value):
            return None
    return {"Id": row["Id"], "Result": result, "Value": value if result == 0 else None}


def _user_row(row):
    sid, area, name = row.get("Sid"), row.get("Area"), row.get("Name")
    result, value = _int(row.get("Result")), row.get("Value")
    if (not isinstance(sid, str) or not re.fullmatch(USER_SID, sid) or area not in USER_AREAS or name not in USER_VALUES
            or result is None or not -1 <= result <= 0xFFFF):
        return None
    if result == 0 and (not isinstance(value, str) or len(value) > 16 or not value.isascii() or not value.isprintable()):
        return None
    return {"Sid": sid, "Area": area, "Name": name, "Result": result, "Value": value if result == 0 else None}


def _autorun_row(row):
    name, kind, source = _text(row.get("Name"), 256), _int(row.get("Type")), row.get("Source")
    path, arguments = _path(row.get("Command"))
    if source not in _RUN_SOURCES or not name or kind not in (1, 2) or path is None:
        return None
    return {"Source": source, "Name": name, "Type": kind, "Path": path, "HasArguments": arguments}


def _startup_row(row):
    name, location = _text(row.get("Name"), 256), _text(row.get("Location"), 512)
    user = row.get("User")
    user = _text(user, 256) if isinstance(user, str) and user.strip() else ""
    path, arguments = _path(row.get("Command"))
    if not name or not location or user is None or path is None:
        return None
    return {"Name": name, "Location": location, "User": user, "Path": path, "HasArguments": arguments}


def _task_row(row):
    path, name = row.get("Path"), _text(row.get("Name"), 256)
    state, user, level = row.get("State"), row.get("UserId"), row.get("RunLevel")
    count, executes = _int(row.get("ActionCount")), row.get("Executes")
    if (not isinstance(path, str) or not path.startswith("\\") or len(path) > 512 or not path.isprintable() or not name
            or not isinstance(state, str) or state.strip().casefold() not in _TASK_STATES
            or not isinstance(user, str) or len(user) > 256 or not user.isprintable()
            or not isinstance(level, str) or level.strip().casefold() not in ("", "limited", "highest")
            or count is None or not 0 <= count <= 1000 or not isinstance(executes, list) or len(executes) > 4):
        return None
    programs = []
    for item in executes:
        if not isinstance(item, str):
            return None
        if item.strip():
            program, _arguments = _path(item)
            if program is None:
                return None
            programs.append(program)
        else:
            programs.append("")
    return {"Path": path, "Name": name, "State": state.strip().casefold(), "UserId": user.strip(), "RunLevel": level.strip().casefold(),
            "ActionCount": count, "Programs": programs}


def _bitlocker_row(row):
    letter, result, method = _text(row.get("DriveLetter"), 8), _int(row.get("Result")), row.get("Method")
    if not letter or result is None or not -1 <= result <= 0xFFFFFFFF or not (method is None or (type(method) is int and 0 <= method <= 255)):
        return None
    return {"DriveLetter": letter, "Result": result, "Method": method}


def _drive_row(row):
    drive = _text(row.get("SystemDrive"), 8)
    return {"SystemDrive": drive} if drive and re.fullmatch(r"[A-Za-z]:", drive) else None


def _flag(value):
    return value if value is None or type(value) is bool else "invalid"


def _tpm_row(row):
    spec = row.get("SpecVersion")
    spec = _text(spec, 128) if isinstance(spec, str) and spec.strip() else ""
    enabled, active = _flag(row.get("IsEnabled")), _flag(row.get("IsActivated"))
    enabled_result, active_result = _int(row.get("IsEnabledResult")), _int(row.get("IsActivatedResult"))
    if spec is None or "invalid" in (enabled, active) or enabled_result is None or active_result is None:
        return None
    return {"SpecVersion": spec, "IsEnabled": enabled, "IsEnabledResult": enabled_result, "IsActivated": active, "IsActivatedResult": active_result}


def _guard_row(row):
    status, running, configured = row.get("VbsStatus"), row.get("Running"), row.get("Configured")
    if not (status is None or (type(status) is int and 0 <= status <= 10)):
        return None
    lists = []
    for value in (running, configured):
        if value is None:
            value = []
        if not isinstance(value, list) or len(value) > 16 or any(type(item) is not int or not 0 <= item <= 255 for item in value):
            return None
        lists.append(sorted(set(value)))
    return {"VbsStatus": status, "Running": lists[0], "Configured": lists[1]}


def _log_row(row):
    name, size, policy, days = _text(row.get("LogfileName"), 64), row.get("MaxFileSize"), row.get("OverWritePolicy"), row.get("OverWriteOutDated")
    if (not name or type(size) is not int or not 0 < size <= 1 << 40 or not isinstance(policy, str) or policy.strip().casefold() not in ("whenneeded", "outdated", "never")
            or not (days is None or (type(days) is int and 0 <= days <= 0xFFFFFFFF))):
        return None
    return {"LogfileName": name, "MaxFileSize": size, "OverWritePolicy": policy.strip().casefold(), "OverWriteOutDated": days}


def _gpo_row(row):
    name, guid = _text(row.get("Name"), 256), row.get("Guid")
    guid = _text(guid, 64) if isinstance(guid, str) and guid.strip() else ""
    version = row.get("Version")
    flags = [_flag(row.get(field)) for field in ("Enabled", "AccessDenied", "FilterAllowed")]
    if not name or guid is None or "invalid" in flags or not (version is None or (type(version) is int and 0 <= version <= 0xFFFFFFFF)):
        return None
    return {"Name": name, "Guid": guid, "Enabled": flags[0], "AccessDenied": flags[1], "FilterAllowed": flags[2], "Version": version}


def _netbios_row(row):
    index, option, dhcp = _int(row.get("Index")), row.get("TcpipNetbiosOptions"), row.get("DHCPEnabled")
    description = row.get("Description")
    description = _text(description, 256) if isinstance(description, str) and description.strip() else ""
    if index is None or not 0 <= index <= 100000 or description is None or not (option is None or (type(option) is int and 0 <= option <= 2)) or _flag(dhcp) == "invalid":
        return None
    return {"Index": index, "Description": description, "TcpipNetbiosOptions": option, "DHCPEnabled": dhcp}


def _shadow_row(row):
    stamp, volume = row.get("InstallDate"), row.get("VolumeName")
    volume = _text(volume, 128) if isinstance(volume, str) and volume.strip() else ""
    if not isinstance(stamp, str) or not stamp or len(stamp) > 64 or volume is None:
        return None
    return {"InstallDate": stamp, "VolumeName": volume}


def _clock_row(row):
    values = [row.get(field) for field in ("RemoteUtc", "ProbeStartUtc", "ProbeEndUtc")]
    if any(not isinstance(value, str) or not 20 <= len(value) <= 40 for value in values):
        return None
    return {"RemoteUtc": values[0], "ProbeStartUtc": values[1], "ProbeEndUtc": values[2]}


_ROW_CLEANERS = {"settings": _settings_row, "userSettings": _user_row, "autorunKeys": _autorun_row, "startupCommands": _startup_row,
                 "scheduledTasks": _task_row, "bitlockerMethod": _bitlocker_row, "systemDrive": _drive_row, "tpm": _tpm_row,
                 "deviceGuard": _guard_row, "eventLog": _log_row, "gpo": _gpo_row, "netbios": _netbios_row, "shadowCopies": _shadow_row,
                 "clock": _clock_row}
_UNIQUE = {"settings": lambda row: row["Id"], "userSettings": lambda row: (row["Sid"], row["Area"], row["Name"]),
           "autorunKeys": lambda row: (row["Source"], row["Name"].casefold()),
           "startupCommands": lambda row: (row["Name"].casefold(), row["Location"].casefold(), row["User"].casefold(), row["Path"].casefold()),
           "scheduledTasks": lambda row: (row["Path"].casefold(), row["Name"].casefold()), "bitlockerMethod": lambda row: row["DriveLetter"].casefold(),
           "systemDrive": lambda row: row["SystemDrive"].casefold(), "tpm": lambda row: row["SpecVersion"], "deviceGuard": lambda row: 0,
           "eventLog": lambda row: row["LogfileName"].casefold(), "gpo": lambda row: (row["Guid"] or row["Name"]).casefold(),
           "netbios": lambda row: row["Index"], "shadowCopies": lambda row: (row["VolumeName"].casefold(), row["InstallDate"]), "clock": lambda row: 0}
# Keys where two rows are legitimate on their own (a machine can hold two identical-looking entries): the unique key above still marks them, so a
# list with a repeated row never reads as complete.


def _observation(ip: str, key: str, record: dict):
    """(outcome, rows, evidence or None, reason). An empty reason means a complete, clean answer; controls keep that rule."""
    status = record.get("status")
    if isinstance(status, str) and status in _REGISTRY_STATUS:
        return _REGISTRY_STATUS[status][0], [], None, _REGISTRY_STATUS[status][1]
    if status != "observed":
        return "error", [], None, "CIM so‘rovi xato bilan tugadi."
    raw = record.get("data")
    if not isinstance(raw, list):
        return "not_checked", [], None, "CIM yozuvlari ro‘yxati noto‘g‘ri."
    clean = [_ROW_CLEANERS[key](item) if isinstance(item, dict) else None for item in raw[:ROW_LIMIT]]
    rows = [row for row in clean if row is not None]
    keys = [_UNIQUE[key](row) for row in rows]
    duplicates = len(set(keys)) != len(keys)
    truncated = True if len(raw) > ROW_LIMIT else record.get("truncated")
    details = {"query": key, "records": rows, "truncated": truncated if isinstance(truncated, bool) else None}
    for extra in ("readErrors", "users"):
        if type(record.get(extra)) is int:
            details[extra] = record[extra]
    proof = evidence("winrm_https_cim", ip, details)
    problems = []
    if truncated is True:
        problems.append("ro‘yxat chegara sababli kesilgan")
    elif truncated is not False:
        problems.append("ro‘yxatning to‘liqligi tasdiqlanmagan")
    if len(rows) != len(raw):
        problems.append("ba’zi yozuvlar yaroqsiz")
    if duplicates:
        problems.append("yozuvlar takrorlangan")
    if type(record.get("readErrors")) is int and record["readErrors"] > 0:
        problems.append(f"{record['readErrors']} ta yozuv o‘qilmadi")
    return "observed", rows, proof, ("Yozuvlar to‘liq emas: " + "; ".join(problems) + ".") if problems else ""


def interpret_hardening_records(ip: str, records: list) -> dict:
    """Raw ``WIN-*`` checks of the third pass. A key that came twice gives one ``not_checked`` check, never a chosen answer."""
    checks = []
    grouped: dict[str, list[dict]] = {}
    for record in records:
        key = record.get("key") if isinstance(record, dict) else None
        if isinstance(key, str) and key in HARDENING_TITLES:
            grouped.setdefault(key, []).append(record)
    for key, items in grouped.items():
        identifier, title = "WIN-" + key.upper(), HARDENING_TITLES[key]
        if len(items) > 1:
            proof = evidence("winrm_https_cim", ip, {"query": key, "recordCount": len(items)})
            checks.append(check(identifier, title, "not_checked", proof, "CIM klassi natijasi takrorlangan, yagona kuzatuv tasdiqlanmadi."))
            continue
        outcome, _rows, proof, reason = _observation(ip, key, items[0])
        checks.append(check(identifier, title, outcome, proof, reason))
    return {"checks": checks, "inventory": {}}


def _one_script(ip, payload, timeout, credential, gate, run_process, name, script, keys):
    """(raw checks, limitations) of one hardening script. A failure here never changes another script or the first two passes."""
    identifier = "WIN-HARDENING-" + name.upper()
    title = "Windows xavfsizlik sozlamalarini o‘qish: " + ("reyestr va jurnal" if name == "settings" else "TPM, vazifalar, siyosat va soat")
    summary = f"Windows xavfsizlik sozlamalarini o‘qish ({name})"
    if not gate():
        return [check(identifier, title, "not_checked", reason="Audit to‘xtatilgan.")], []
    request = {**payload, "budgetSeconds": max(3.0, timeout - 6.0)}
    try:
        answer, outcome, reason = run_process(script, request, timeout, credential)
    finally:
        request.clear()
    if answer is None:
        return [check(identifier, title, outcome, reason=reason)], [reason]
    records = answer.get("records") if isinstance(answer, dict) else None
    if not isinstance(answer, dict) or answer.get("connected") is not True or not isinstance(records, list):
        return ([check(identifier, title, "error", reason="Xavfsizlik sozlamalarini o‘qish uchun WinRM HTTPS ulanishi yoki CIM javobi tasdiqlanmadi.")],
                [summary + " bajarilmadi."])
    try:
        result = interpret_hardening_records(ip, [record for record in records if isinstance(record, dict) and record.get("key") in keys])
    except Exception:
        # A damaged answer must not take the already collected passes with it: it becomes one honest check.
        return [check(identifier, title, "error", reason="Xavfsizlik sozlamalari javobi yaroqsiz shaklda keldi; yozuvlar baholanmadi.")], [summary + " yaroqsiz javob qaytardi."]
    return result["checks"], ([] if result["checks"] else [summary + " yozuv qaytarmadi."])


def hardening_pass(ip: str, payload: dict, timeout: float, credential: dict, gate: Callable[[], bool], run_process: Callable) -> dict:
    """Third and fourth read-only pass. They run only after the first pass connected; each is its own process and failure domain."""
    checks, limitations = [], []
    for name, script, keys in HARDENING_SCRIPTS:
        got, limits = _one_script(ip, payload, timeout, credential, gate, run_process, name, script, keys)
        checks.extend(got)
        limitations.extend(limits)
    return {"checks": checks, "inventory": {}, "limitations": limitations}
