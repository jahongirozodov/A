"""Offline assessment of what Group Policy objects *declare* (AD-025 ... AD-044 evidence supplied by the operator: ``activeDirectory.gpos``).

The directory holds the Group Policy *objects*; their settings are files in SYSVOL, which the audit never reads. The operator exports them (``GptTmpl.inf``
and the machine and user ``Registry.pol`` of a GPO) and imports the text; this module only parses what is given and never contacts anything:

``{"gpos": [{"name": "Default Domain Policy", "gptTmplInf": "<text>", "registryPol": "<base64>", "userRegistryPol": "<base64>"}], "complete": true}``

Rules:

* **Declaration, not configuration.** A GPO that declares a value says what the policy asks for. Which machines receive it (link, inheritance, security filtering,
  WMI filter, enforcement and the order of several GPOs) is not evaluated, and a machine's actual state is judged by the live Windows controls; the two are never
  merged into one verdict. Every result says so.
* **Only a fixed list of settings is read.** Every other line of a file is dropped, never stored; no secret can be kept because none is on the list.
* **A damaged, truncated, oversized or repeated input is not read** and its settings count as undeclared: it gives ``not_checked``, never a pass. A setting
  declared with different values by different GPOs is a conflict, shown as such.
* ``pass`` needs a complete export (``complete: true``), every value of the rule declared and none of them conflicting; ``finding`` is only an explicit weak
  declaration (clear-text passwords, NTLMv1/LM, no LDAP signing, firewall off, unsafe Point and Print).
"""
from __future__ import annotations

import base64
import binascii
import re
import struct

from .fgpp_configuration import evaluate_fgpp_configuration

MAX_GPOS = 100
MAX_INF_CHARS = 65_536
MAX_POL_CHARS = 200_000
MAX_POL_ENTRIES = 5_000
Assessment = tuple[str, str, str, dict, str]
TITLES = {
    "AD-GPO-INVENTORY": "GPO e’loni importi", "AD-GPO-PASSWORD": "GPO e’loni: parol va bloklash siyosati", "AD-GPO-NTLM": "GPO e’loni: NTLM siyosati",
    "AD-GPO-LDAP": "GPO e’loni: LDAP imzolash va kanal bog‘lash", "AD-GPO-PRINT": "GPO e’loni: Print Spooler va Point and Print", "AD-GPO-FIREWALL": "GPO e’loni: Windows Firewall",
    "AD-GPO-USB": "GPO e’loni: USB saqlash qurilmalari", "AD-GPO-ANTIVIRUS": "GPO e’loni: antivirus (Microsoft Defender)", "AD-GPO-AUDIT": "GPO e’loni: audit siyosati",
    "AD-GPO-SCREENLOCK": "GPO e’loni: ekran bloklash", "AD-GPO-CREDENTIAL-GUARD": "GPO e’loni: Credential Guard", "AD-GPO-LAPS": "GPO e’loni: LAPS",
}
_SCOPE = ("Bu GPO e’loni: u kimga tatbiq etilishi (ulanish, meros, filtr, tartib) hisoblanmagan va mashinaning amaldagi sozlamasini tasdiqlamaydi; "
          "amaldagi holat alohida Windows nazoratlarida.")
_SYSTEM_ACCESS = ("MinimumPasswordLength", "PasswordComplexity", "MaximumPasswordAge", "MinimumPasswordAge", "PasswordHistorySize", "LockoutBadCount", "ResetLockoutCount",
                  "LockoutDuration", "ClearTextPassword")
_EVENT_AUDIT = ("AuditSystemEvents", "AuditLogonEvents", "AuditObjectAccess", "AuditPrivilegeUse", "AuditPolicyChange", "AuditAccountManage", "AuditProcessTracking",
                "AuditDSAccess", "AuditAccountLogon")
_LSA = r"hklm\system\currentcontrolset\control\lsa"
_NTDS = r"hklm\system\currentcontrolset\services\ntds\parameters"
_PRINT = r"hklm\software\policies\microsoft\windows nt\printers\pointandprint"
_FIREWALL = r"hklm\software\policies\microsoft\windowsfirewall"
_USB = r"hklm\software\policies\microsoft\windows\removablestoragedevices"
_DEFENDER = r"hklm\software\policies\microsoft\windows defender"
_DESKTOP = r"hkcu\software\policies\microsoft\windows\control panel\desktop"
_GUARD = r"hklm\software\policies\microsoft\windows\deviceguard"
_LAPS = r"hklm\software\microsoft\windows\currentversion\policies\laps"
REGISTRY = {
    "lmCompatibilityLevel": _LSA + r"\lmcompatibilitylevel", "restrictSendingNtlm": _LSA + r"\msv1_0\restrictsendingntlmtraffic",
    "restrictReceivingNtlm": _LSA + r"\msv1_0\restrictreceivingntlmtraffic", "ldapServerIntegrity": _NTDS + r"\ldapserverintegrity",
    "ldapChannelBinding": _NTDS + r"\ldapenforcechannelbinding", "noWarningNoElevationOnInstall": _PRINT + r"\nowarningnoelevationoninstall",
    "updatePromptSettings": _PRINT + r"\updatepromptsettings", "restrictDriverInstallation": _PRINT + r"\restrictdriverinstallationtoadministrators",
    "firewallDomain": _FIREWALL + r"\domainprofile\enablefirewall", "firewallPrivate": _FIREWALL + r"\privateprofile\enablefirewall",
    "firewallPublic": _FIREWALL + r"\publicprofile\enablefirewall", "usbDenyAll": _USB + r"\deny_all",
    "usbDenyWrite": _USB + r"\{53f56307-b6bf-11d0-94f2-00a0c91efb8b}\deny_write", "disableAntiSpyware": _DEFENDER + r"\disableantispyware",
    "disableRealtimeMonitoring": _DEFENDER + r"\real-time protection\disablerealtimemonitoring",
    "inactivityTimeoutSecs": r"hklm\software\microsoft\windows\currentversion\policies\system\inactivitytimeoutsecs",
    "screenSaveTimeOut": _DESKTOP + r"\screensavetimeout", "screenSaverIsSecure": _DESKTOP + r"\screensaverissecure",
    "enableVirtualizationBasedSecurity": _GUARD + r"\enablevirtualizationbasedsecurity", "lsaCfgFlags": _GUARD + r"\lsacfgflags",
    "lapsBackupDirectory": _LAPS + r"\backupdirectory", "lapsPasswordLength": _LAPS + r"\passwordlength", "lapsPasswordAgeDays": _LAPS + r"\passwordagedays",
    "lapsLegacyEnabled": r"hklm\software\policies\microsoft services\admpwd\admpwdenabled",
}
_BY_PATH = {path: name for name, path in REGISTRY.items()}
_SECTION = re.compile(r"^\[([^\]\r\n]{1,64})\]\s*$")
_INTEGER = re.compile(r"-?[0-9]{1,10}")
_REG_SZ, _REG_DWORD = 1, 4


# ---- parsing ---------------------------------------------------------------------------------------------------------

def _path(raw):
    """The lower-case registry path of a ``GptTmpl.inf`` ``[Registry Values]`` name (``MACHINE\\...`` or ``USER\\...``); None for anything else."""
    folded = " ".join(str(raw).replace("/", "\\").split()).casefold() if isinstance(raw, str) else ""
    for prefix, hive in (("machine\\", "hklm\\"), ("user\\", "hkcu\\")):
        if folded.startswith(prefix):
            return hive + folded[len(prefix):]
    return None


def parse_gpt_tmpl(text):
    """``{"System Access": {name: int}, "Event Audit": {name: int}, "Registry": {path: (type, value)}}`` of a ``GptTmpl.inf`` text; None when it is not usable.

    Only the listed settings are kept. A setting that appears twice in a section is dropped (the file is ambiguous), and a value that is not a number
    (or, for a registry value, not a type and a value) is dropped too."""
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_INF_CHARS or "\x00" in text:
        return None
    result, section, seen, sections = {"System Access": {}, "Event Audit": {}, "Registry": {}}, None, set(), 0
    dropped = set()
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = line.strip().lstrip("﻿")
        if not line or line.startswith(";"):
            continue
        header = _SECTION.match(line)
        if header:
            section, sections = header.group(1).strip().casefold(), sections + 1
            continue
        name, separator, value = line.partition("=")
        name, value = name.strip().strip('"'), value.strip()
        if not separator or section not in {"system access", "event audit", "registry values"}:
            continue
        if section == "registry values":
            path = _path(name)
            if path not in _BY_PATH:
                continue
            key = ("registry", path)
            kind, _, data = value.partition(",")
            kind, data = kind.strip(), data.strip()
            if not _INTEGER.fullmatch(kind) or int(kind) not in (_REG_SZ, _REG_DWORD):
                dropped.add(key)
                continue
            if int(kind) == _REG_DWORD:
                parsed = (_REG_DWORD, int(data)) if _INTEGER.fullmatch(data) and 0 <= int(data) <= 0xFFFFFFFF else None
            else:
                parsed = (_REG_SZ, data.strip('"')) if 0 < len(data) <= 256 and data.strip('"').isprintable() else None
            target, field = result["Registry"], path
        else:
            known = _SYSTEM_ACCESS if section == "system access" else _EVENT_AUDIT
            field = next((item for item in known if item.casefold() == name.casefold()), None)
            if field is None:
                continue
            key = (section, field)
            parsed = int(value) if _INTEGER.fullmatch(value) else None
            target = result["System Access" if section == "system access" else "Event Audit"]
        if key in seen:
            dropped.add(key)
        seen.add(key)
        if parsed is None:
            dropped.add(key)
        else:
            target[field] = parsed
    if not sections:
        return None
    for kind, field in dropped:
        {"system access": result["System Access"], "event audit": result["Event Audit"], "registry": result["Registry"]}[kind].pop(field, None)
    return result


def _wide(raw, position):
    """(text, position after the terminating NUL) of a NUL-terminated UTF-16LE string; None when it is not terminated."""
    end = position
    while end + 1 < len(raw):
        if raw[end:end + 2] == b"\x00\x00":
            try:
                return raw[position:end].decode("utf-16-le"), end + 2
            except UnicodeDecodeError:
                return None
        end += 2
    return None


def parse_registry_pol(encoded, hive):
    """``{path: (type, value)}`` of the listed settings of a base64 ``Registry.pol``; None when it is not a well-formed policy file.

    ``hive`` is ``hklm`` for the machine file and ``hkcu`` for the user file. The whole file must parse: one damaged entry makes the file unreadable."""
    if not isinstance(encoded, str) or not encoded.strip() or len(encoded) > MAX_POL_CHARS:
        return None
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 8 or raw[:4] != b"PReg" or struct.unpack("<I", raw[4:8])[0] != 1:
        return None
    found, position, count = {}, 8, 0
    opening, semicolon, closing = "[".encode("utf-16-le"), ";".encode("utf-16-le"), "]".encode("utf-16-le")
    while position < len(raw):
        count += 1
        if count > MAX_POL_ENTRIES or raw[position:position + 2] != opening:
            return None
        key = _wide(raw, position + 2)
        if key is None or raw[key[1]:key[1] + 2] != semicolon:
            return None
        name = _wide(raw, key[1] + 2)
        if name is None or raw[name[1]:name[1] + 2] != semicolon:
            return None
        head = name[1] + 2
        if len(raw) < head + 14 or raw[head + 4:head + 6] != semicolon or raw[head + 10:head + 12] != semicolon:
            return None
        kind, size = struct.unpack("<I", raw[head:head + 4])[0], struct.unpack("<I", raw[head + 6:head + 10])[0]
        data_start = head + 12
        if size > 65_536 or len(raw) < data_start + size + 2 or raw[data_start + size:data_start + size + 2] != closing:
            return None
        position = data_start + size + 2
        path = f"{hive}\\{key[0]}\\{name[0]}".casefold()
        if name[0].startswith("**") or path not in _BY_PATH:
            continue
        data = raw[data_start:data_start + size]
        if kind == _REG_DWORD and size == 4:
            found[path] = (_REG_DWORD, struct.unpack("<I", data)[0])
        elif kind == _REG_SZ and size >= 2:
            try:
                value = data.decode("utf-16-le").rstrip("\x00")
            except UnicodeDecodeError:
                return None
            if 0 < len(value) <= 256 and value.isprintable():
                found[path] = (_REG_SZ, value)
    return found


# ---- reading the supplied list ---------------------------------------------------------------------------------------

def _name(value):
    return value.strip() if isinstance(value, str) and 0 < len(value.strip()) <= 256 and value.isprintable() and "�" not in value else None


def _read(settings):
    """(declarations, inventory): ``declarations`` maps a setting to ``[(gpo name, value)]``; None when the list itself is unusable."""
    gpos = settings.get("gpos") if isinstance(settings, dict) else None
    if not isinstance(gpos, list) or not gpos or len(gpos) > MAX_GPOS:
        return None, {"reason": f"GPO ro‘yxati yo‘q, bo‘sh yoki {MAX_GPOS} ta yozuv chegarasidan oshgan."}
    declared, invalid, names, parsed = {}, [], [], {"gptTmplInf": 0, "registryPol": 0, "userRegistryPol": 0}
    for ordinal, row in enumerate(gpos, 1):
        name = _name(row.get("name")) if isinstance(row, dict) else None
        if name is None:
            invalid.append(f"#{ordinal}: nomi yo‘q yoki yaroqsiz")
            continue
        if name.casefold() in {item.casefold() for item in names}:
            invalid.append(f"#{ordinal}: «{name}» nomi takrorlangan")
            continue
        names.append(name)
        sources = []
        if "gptTmplInf" in row:
            inf = parse_gpt_tmpl(row["gptTmplInf"])
            if inf is None:
                invalid.append(f"{name}: GptTmpl.inf o‘qilmadi (bo‘sh, kesilgan yoki juda katta)")
            else:
                parsed["gptTmplInf"] += 1
                sources += [("sa:" + key, (_REG_DWORD, value)) for key, value in inf["System Access"].items()]
                sources += [("ea:" + key, (_REG_DWORD, value)) for key, value in inf["Event Audit"].items()]
                sources += [("reg:" + _BY_PATH[path], value) for path, value in inf["Registry"].items()]
        for field, hive in (("registryPol", "hklm"), ("userRegistryPol", "hkcu")):
            if field in row:
                pol = parse_registry_pol(row[field], hive)
                if pol is None:
                    invalid.append(f"{name}: {'Registry.pol' if hive == 'hklm' else 'foydalanuvchi Registry.pol'} o‘qilmadi (base64, sarlavha yoki yozuv buzilgan)")
                else:
                    parsed[field] += 1
                    sources += [("reg:" + _BY_PATH[path], value) for path, value in pol.items()]
        for key, value in sources:
            declared.setdefault(key, []).append((name, value))
    return declared, {"names": names, "count": len(gpos), "invalid": invalid, "parsed": parsed, "complete": settings.get("complete") is True}


def _numbers(declared, key):
    """(values, gpos) of the numeric declarations of a setting; a string registry value is read as a number when it is one."""
    values = {}
    for name, (kind, value) in declared.get(key, []):
        number = value if kind == _REG_DWORD else int(value) if isinstance(value, str) and _INTEGER.fullmatch(value) else None
        if type(number) is int:
            values.setdefault(number, []).append(name)
    return values


def _row(declared, key, label):
    values = _numbers(declared, key)
    if not values:
        return None
    return {"setting": label, "values": sorted(values), "declaredBy": sorted({name for names in values.values() for name in names})[:10], "conflict": len(values) > 1}


def _settings(declared, *entries):
    rows = [row for row in (_row(declared, *entry) for entry in entries) if row is not None]
    return rows, [row["setting"] for row in rows if row["conflict"]]


def _value(rows, label):
    row = next((item for item in rows if item["setting"] == label), None)
    return row["values"][0] if row is not None and not row["conflict"] else None


def _any(rows, label, predicate):
    row = next((item for item in rows if item["setting"] == label), None)
    return row is not None and any(predicate(value) for value in row["values"])


# ---- the groups ------------------------------------------------------------------------------------------------------

def _result(identifier, assessment, reason, rows, conflicts, inventory):
    details = {"declarations": rows, "conflicts": conflicts, "exportComplete": inventory["complete"], "declarationOnly": True}
    return identifier, TITLES[identifier], assessment, details, f"{reason} {_SCOPE}"


def _nothing(identifier, inventory, what):
    reason = f"Taqdim etilgan GPO larda {what} e’lon qilinmagan" + ("" if inventory["complete"] else " (eksport to‘liqligi tasdiqlanmagan, shu sababli «e’lon qilinmagan» deb ham xulosa qilinmaydi)") + "."
    return identifier, TITLES[identifier], "not_checked", {"declarations": [], "conflicts": [], "exportComplete": inventory["complete"], "declarationOnly": True}, f"{reason} {_SCOPE}"


def _password(declared, inventory):
    rows, conflicts = _settings(declared, *[("sa:" + name, name) for name in _SYSTEM_ACCESS])
    if not rows:
        return _nothing("AD-GPO-PASSWORD", inventory, "parol va bloklash sozlamasi ([System Access])")
    shown = ", ".join(f"{row['setting']}={'/'.join(str(value) for value in row['values'])}" for row in rows)
    if _any(rows, "ClearTextPassword", lambda value: value == 1) or _any(rows, "PasswordComplexity", lambda value: value == 0):
        weak = [name for name, test in (("parol qaytariladigan shaklda saqlanishi (ClearTextPassword=1)", _any(rows, "ClearTextPassword", lambda value: value == 1)),
                                        ("murakkablik o‘chirilgan (PasswordComplexity=0)", _any(rows, "PasswordComplexity", lambda value: value == 0))) if test]
        return _result("AD-GPO-PASSWORD", "finding", "GPO zaif parol siyosatini e’lon qiladi: " + "; ".join(weak) + f". E’lon qilingan qiymatlar: {shown}.", rows, conflicts, inventory)
    return _result("AD-GPO-PASSWORD", "observed", f"GPO larda e’lon qilingan parol va bloklash qiymatlari: {shown}." + (f" Bir nechta GPO turlicha qiymat e’lon qilgan: {', '.join(conflicts)}." if conflicts else ""),
                   rows, conflicts, inventory)


def _ntlm(declared, inventory):
    rows, conflicts = _settings(declared, ("reg:lmCompatibilityLevel", "LmCompatibilityLevel"), ("reg:restrictSendingNtlm", "RestrictSendingNTLMTraffic"),
                                ("reg:restrictReceivingNtlm", "RestrictReceivingNTLMTraffic"))
    if not rows:
        return _nothing("AD-GPO-NTLM", inventory, "NTLM sozlamasi")
    shown = ", ".join(f"{row['setting']}={'/'.join(str(value) for value in row['values'])}" for row in rows)
    if _any(rows, "LmCompatibilityLevel", lambda value: 0 <= value < 3):
        return _result("AD-GPO-NTLM", "finding", f"GPO LM/NTLMv1 javoblariga ruxsat beradigan darajani e’lon qiladi (LmCompatibilityLevel < 3). E’lon qilingan: {shown}.", rows, conflicts, inventory)
    return _result("AD-GPO-NTLM", "observed", f"GPO larda e’lon qilingan NTLM qiymatlari: {shown}." + (f" Turlicha e’lonlar: {', '.join(conflicts)}." if conflicts else ""), rows, conflicts, inventory)


def _ldap(declared, inventory):
    rows, conflicts = _settings(declared, ("reg:ldapServerIntegrity", "LDAPServerIntegrity"), ("reg:ldapChannelBinding", "LdapEnforceChannelBinding"))
    if not rows:
        return _nothing("AD-GPO-LDAP", inventory, "LDAP imzolash yoki kanal bog‘lash sozlamasi")
    shown = ", ".join(f"{row['setting']}={'/'.join(str(value) for value in row['values'])}" for row in rows)
    if _any(rows, "LDAPServerIntegrity", lambda value: value < 2) or _any(rows, "LdapEnforceChannelBinding", lambda value: value == 0):
        return _result("AD-GPO-LDAP", "finding", f"GPO LDAP imzolashni majburiy qilmaydi yoki kanal bog‘lashni o‘chiradi. E’lon qilingan: {shown}.", rows, conflicts, inventory)
    if inventory["complete"] and not conflicts and _value(rows, "LDAPServerIntegrity") == 2 and _value(rows, "LdapEnforceChannelBinding") == 2:
        return _result("AD-GPO-LDAP", "pass", f"GPO LDAP imzolash va kanal bog‘lashni majburiy deb e’lon qiladi ({shown}).", rows, conflicts, inventory)
    return _result("AD-GPO-LDAP", "observed", f"GPO larda e’lon qilingan: {shown}; ikkala qiymat «majburiy» (2) deb to‘liq e’lon qilinmagan yoki e’lonlar ziddiyatli, o‘tdi deb belgilanmadi.", rows, conflicts, inventory)


def _print(declared, inventory):
    rows, conflicts = _settings(declared, ("reg:noWarningNoElevationOnInstall", "NoWarningNoElevationOnInstall"), ("reg:updatePromptSettings", "UpdatePromptSettings"),
                                ("reg:restrictDriverInstallation", "RestrictDriverInstallationToAdministrators"))
    if not rows:
        return _nothing("AD-GPO-PRINT", inventory, "Point and Print sozlamasi")
    shown = ", ".join(f"{row['setting']}={'/'.join(str(value) for value in row['values'])}" for row in rows)
    if (_any(rows, "NoWarningNoElevationOnInstall", lambda value: value == 1) or _any(rows, "UpdatePromptSettings", lambda value: value == 2)
            or _any(rows, "RestrictDriverInstallationToAdministrators", lambda value: value == 0)):
        return _result("AD-GPO-PRINT", "finding", f"GPO Point and Print uchun xavfli qiymatni e’lon qiladi (ogohlantirishsiz drayver o‘rnatish yoki administrator bo‘lmaganlarga ruxsat). E’lon qilingan: {shown}.",
                       rows, conflicts, inventory)
    return _result("AD-GPO-PRINT", "observed", f"GPO larda e’lon qilingan Point and Print qiymatlari: {shown}. Print Spooler xizmatining o‘zi (yoqilgan yoki o‘chirilgan) bu faylda yo‘q.", rows, conflicts, inventory)


def _firewall(declared, inventory):
    rows, conflicts = _settings(declared, ("reg:firewallDomain", "Domain profili"), ("reg:firewallPrivate", "Private profili"), ("reg:firewallPublic", "Public profili"))
    if not rows:
        return _nothing("AD-GPO-FIREWALL", inventory, "Windows Firewall profili sozlamasi")
    shown = ", ".join(f"{row['setting']}: {'yoqilgan' if row['values'] == [1] else 'o‘chirilgan' if row['values'] == [0] else '/'.join(str(value) for value in row['values'])}" for row in rows)
    if any(0 in row["values"] for row in rows):
        return _result("AD-GPO-FIREWALL", "finding", f"GPO Windows Firewall profillaridan birini o‘chirib qo‘yishni e’lon qiladi. E’lon qilingan: {shown}.", rows, conflicts, inventory)
    if inventory["complete"] and not conflicts and len(rows) == 3 and all(row["values"] == [1] for row in rows):
        return _result("AD-GPO-FIREWALL", "pass", f"GPO barcha uch Firewall profilini yoqilgan deb e’lon qiladi ({shown}).", rows, conflicts, inventory)
    return _result("AD-GPO-FIREWALL", "observed", f"GPO larda e’lon qilingan Firewall profillari: {shown}; uchala profil yoqilgan deb to‘liq e’lon qilinmagan, o‘tdi deb belgilanmadi.", rows, conflicts, inventory)


def _usb(declared, inventory):
    rows, conflicts = _settings(declared, ("reg:usbDenyAll", "Deny_All (barcha olinadigan saqlash)"), ("reg:usbDenyWrite", "Deny_Write (olinadigan disklar)"))
    if not rows:
        return _nothing("AD-GPO-USB", inventory, "USB/olinadigan saqlash sozlamasi")
    shown = ", ".join(f"{row['setting']}={'/'.join(str(value) for value in row['values'])}" for row in rows)
    return _result("AD-GPO-USB", "observed", f"GPO larda e’lon qilingan olinadigan saqlash qiymatlari: {shown}. USB siyosati tashkilotga bog‘liq: mezon Windows siyosatida (usbStoragePolicy), shu sababli baholanmadi.",
                   rows, conflicts, inventory)


def _antivirus(declared, inventory):
    rows, conflicts = _settings(declared, ("reg:disableAntiSpyware", "DisableAntiSpyware"), ("reg:disableRealtimeMonitoring", "DisableRealtimeMonitoring"))
    if not rows:
        return _nothing("AD-GPO-ANTIVIRUS", inventory, "Microsoft Defender sozlamasi")
    shown = ", ".join(f"{row['setting']}={'/'.join(str(value) for value in row['values'])}" for row in rows)
    off = _any(rows, "DisableAntiSpyware", lambda value: value == 1) or _any(rows, "DisableRealtimeMonitoring", lambda value: value == 1)
    note = " GPO Microsoft Defender ni o‘chirishni e’lon qiladi; boshqa antivirus ishlatilayotgan bo‘lsa bu ataylab bo‘lishi mumkin, shu sababli xulosa qilinmadi." if off else ""
    return _result("AD-GPO-ANTIVIRUS", "observed", f"GPO larda e’lon qilingan Defender qiymatlari: {shown}.{note}", rows, conflicts, inventory)


def _audit(declared, inventory):
    rows, conflicts = _settings(declared, *[("ea:" + name, name) for name in _EVENT_AUDIT], ("reg:inactivityTimeoutSecs", "InactivityTimeoutSecs"))
    rows = [row for row in rows if row["setting"] != "InactivityTimeoutSecs"]
    if not rows:
        return _nothing("AD-GPO-AUDIT", inventory, "audit siyosati ([Event Audit])")
    meaning = {0: "audit yo‘q", 1: "muvaffaqiyat", 2: "muvaffaqiyatsizlik", 3: "muvaffaqiyat va muvaffaqiyatsizlik"}
    shown = ", ".join(f"{row['setting']}={'/'.join(meaning.get(value, str(value)) for value in row['values'])}" for row in rows)
    return _result("AD-GPO-AUDIT", "observed", f"GPO larda e’lon qilingan eski (asosiy) audit siyosati: {shown}. Kengaytirilgan audit (audit.csv) bu importda o‘qilmaydi va uni eski siyosat bekor qilishi mumkin; "
                   "tashkilot mezoni (requiredAuditSettings) Windows siyosatida.", rows, conflicts, inventory)


def _screen(declared, inventory):
    rows, conflicts = _settings(declared, ("reg:inactivityTimeoutSecs", "InactivityTimeoutSecs (kompyuter, soniya)"), ("reg:screenSaveTimeOut", "ScreenSaveTimeOut (foydalanuvchi, soniya)"),
                                ("reg:screenSaverIsSecure", "ScreenSaverIsSecure (foydalanuvchi)"))
    if not rows:
        return _nothing("AD-GPO-SCREENLOCK", inventory, "ekran bloklash sozlamasi")
    shown = ", ".join(f"{row['setting']}={'/'.join(str(value) for value in row['values'])}" for row in rows)
    return _result("AD-GPO-SCREENLOCK", "observed", f"GPO larda e’lon qilingan ekran bloklash qiymatlari: {shown}. Mezon (screenLockMaxSeconds) Windows siyosatida, shu sababli baholanmadi.", rows, conflicts, inventory)


def _guard(declared, inventory):
    rows, conflicts = _settings(declared, ("reg:enableVirtualizationBasedSecurity", "EnableVirtualizationBasedSecurity"), ("reg:lsaCfgFlags", "LsaCfgFlags"))
    if not rows:
        return _nothing("AD-GPO-CREDENTIAL-GUARD", inventory, "Credential Guard sozlamasi")
    shown = ", ".join(f"{row['setting']}={'/'.join(str(value) for value in row['values'])}" for row in rows)
    return _result("AD-GPO-CREDENTIAL-GUARD", "observed", f"GPO larda e’lon qilingan: {shown}. Credential Guard ishlayotgani bu e’londan chiqmaydi (apparat va OT talablari): amaldagi holat WIN-28 da. "
                   "Domen kontrollerlarida u qo‘llab-quvvatlanmaydi.", rows, conflicts, inventory)


def _laps(declared, inventory):
    rows, conflicts = _settings(declared, ("reg:lapsBackupDirectory", "BackupDirectory"), ("reg:lapsPasswordLength", "PasswordLength"), ("reg:lapsPasswordAgeDays", "PasswordAgeDays"),
                                ("reg:lapsLegacyEnabled", "AdmPwdEnabled (eski LAPS)"))
    if not rows:
        return _nothing("AD-GPO-LAPS", inventory, "LAPS sozlamasi")
    shown = ", ".join(f"{row['setting']}={'/'.join(str(value) for value in row['values'])}" for row in rows)
    if _any(rows, "BackupDirectory", lambda value: value == 0):
        return _result("AD-GPO-LAPS", "finding", f"GPO Windows LAPS ni o‘chirilgan deb e’lon qiladi (BackupDirectory=0). E’lon qilingan: {shown}.", rows, conflicts, inventory)
    return _result("AD-GPO-LAPS", "observed", f"GPO larda e’lon qilingan LAPS qiymatlari: {shown}. Parol saqlanganini kompyuter obyektidagi muddat atributi (AD-040) ko‘rsatadi; parolning o‘zi hech qachon o‘qilmaydi.",
                   rows, conflicts, inventory)


_GROUPS = (_password, _ntlm, _ldap, _print, _firewall, _usb, _antivirus, _audit, _screen, _guard, _laps)


def evaluate_gpo_declarations(settings: object) -> list[Assessment]:
    """The GPO-declaration results of one imported ``activeDirectory`` section that carries ``gpos``."""
    declared, inventory = _read(settings)
    if declared is None:
        text = f"{inventory['reason']} E’lonlar baholanmadi."
        return [(identifier, TITLES[identifier], "not_checked", {"declarationOnly": True}, f"{text} {_SCOPE}") for identifier in TITLES]
    inventory["complete"] = settings.get("complete") is True
    bad = len(inventory["invalid"])
    reason = (f"{inventory['count']} ta GPO yozuvi, ulardan GptTmpl.inf: {inventory['parsed']['gptTmplInf']}, Registry.pol: {inventory['parsed']['registryPol']}, "
              f"foydalanuvchi Registry.pol: {inventory['parsed']['userRegistryPol']} ta o‘qildi." + (f" {bad} ta fayl yoki yozuv o‘qilmadi: {'; '.join(inventory['invalid'][:3])}." if bad else "")
              + ("" if inventory["complete"] else " Eksport to‘liqligi tasdiqlanmagan (complete: true yo‘q): «e’lon qilinmagan» va «o‘tdi» xulosalari chiqarilmaydi."))
    parsed_any = sum(inventory["parsed"].values())
    first = ("AD-GPO-INVENTORY", TITLES["AD-GPO-INVENTORY"], "observed" if parsed_any and not bad else "not_checked",
             {"gpoCount": inventory["count"], "names": inventory["names"][:100], "parsed": inventory["parsed"], "invalid": inventory["invalid"][:20], "exportComplete": inventory["complete"],
              "declarationOnly": True, "sysvolRead": False}, f"{reason} {_SCOPE}")
    results = [first]
    for group in _GROUPS:
        item = group(declared, inventory)
        if bad and item[2] == "pass":
            item = (item[0], item[1], "observed", item[3], item[4] + " Ba’zi fayllar o‘qilmagani uchun o‘tdi deb belgilanmadi.")
        results.append(item)
    return results


def evaluate_active_directory(settings: object) -> list[Assessment]:
    """The ``activeDirectory`` section: fine-grained password policies (``policies``) and GPO declarations (``gpos``), each only when supplied.

    A section with neither key keeps the earlier behaviour (the fine-grained policy list is reported as missing); a section with ``gpos`` only does not
    invent a verdict about fine-grained policies."""
    has_gpos = isinstance(settings, dict) and "gpos" in settings
    results = list(evaluate_fgpp_configuration(settings)) if not has_gpos or "policies" in settings else []
    if has_gpos:
        results.extend(evaluate_gpo_declarations(settings))
    return results
