"""Controlled Windows CIM and registry answers for the WIN-02 ... WIN-17 tests (no process, no network)."""
from __future__ import annotations

import time

from backend.arkon import collectors
from backend.arkon.windows_extended import interpret_extended_records

IP = "127.0.0.1"
OS_ROW = {"Caption": "Microsoft Windows 10 Pro", "Version": "10.0.19045", "BuildNumber": "19045", "LastBootUpTime": None,
          "CSName": "PC1", "OSArchitecture": "64-bit"}
BUILD_ROW = {"CurrentBuildNumber": "19045", "CurrentBuildNumberResult": 0, "UBR": 3803, "UBRResult": 0}
COMPUTER_ROW = {"Name": "PC1", "Domain": "WORKGROUP", "PartOfDomain": False, "Manufacturer": "Fixture", "Model": "Box",
                "DomainRole": 1, "SystemType": "x64-based PC"}
ACCOUNT_ROWS = [
    {"Name": "Administrator", "Disabled": False, "Lockout": False, "PasswordRequired": True, "PasswordExpires": False, "SID": "S-1-5-21-1-2-3-500"},
    {"Name": "alice", "Disabled": False, "Lockout": False, "PasswordRequired": True, "PasswordExpires": True, "SID": "S-1-5-21-1-2-3-1001"},
    {"Name": "Guest", "Disabled": True, "Lockout": False, "PasswordRequired": False, "PasswordExpires": False, "SID": "S-1-5-21-1-2-3-501"},
]


def observed(key, rows, *, truncated=False, **extra):
    return {"key": key, "status": "observed", "data": rows, "truncated": truncated, **extra}


def failed(key, status):
    return {"key": key, "status": status, "errorType": "CimException"}


def base_records(*, updates=None, build=BUILD_ROW, os_row=OS_ROW, services=None, defender=None, accounts=ACCOUNT_ROWS, shares=None):
    records = [observed("os", [os_row]), observed("computer", [COMPUTER_ROW]),
               observed("updates", updates if updates is not None else [{"HotFixID": "KB5031356", "InstalledOn": "10/10/2023", "Description": "Security Update"}]),
               observed("localAccounts", accounts)]
    if build is not None:
        records.append(observed("osBuild", [build]))
    if services is not None:
        records.append(observed("services", services))
    if defender is not None:
        records.append(observed("defender", defender))
    if shares is not None:
        records.append(observed("shares", shares))
    return records


def device_checks(base=None, extended=()):
    """The raw checks of one device, built by the real interpreters of both Windows passes."""
    result = collectors._interpret_windows_records(IP, 5986, base if base is not None else base_records())
    checks = list(result["checks"]) + list(interpret_extended_records(IP, list(extended))["checks"])
    return checks


def by_id(checks):
    return {item["id"]: item for item in checks}


def software_row(name, version="1.0", key=None, hive="64", publisher="Fixture"):
    return {"Hive": hive, "Key": key or name, "DisplayName": name, "DisplayVersion": version, "Publisher": publisher}


def software(*rows, truncated=False, errors=0):
    return observed("software", list(rows), truncated=truncated, readErrors=errors, hivesRead=2)


def rdp(deny=0, nla=1, layer=2, level=3, port=3389, policy=(), failures=()):
    """RDP registry answers. ``failures`` is ``(source, name, result)`` entries: that value could not be read (result 2 means not set,
    5 access denied, anything else a read error); they replace the row of the same source and name or are added."""
    def row(source, name, value):
        return ({"Source": source, "Name": name, "Result": 0, "Value": value} if value is not None
                else {"Source": source, "Name": name, "Result": 2, "Value": None})
    rows = [row("Local", "fDenyTSConnections", deny), row("Local", "UserAuthentication", nla), row("Local", "SecurityLayer", layer),
            row("Local", "MinEncryptionLevel", level), row("Local", "PortNumber", port)]
    rows.extend(row("Policy", name, value) for name, value in policy)
    for source, name, result in failures:
        rows = [item for item in rows if (item["Source"], item["Name"]) != (source, name)]
        rows.append({"Source": source, "Name": name, "Result": result, "Value": None})
    return observed("rdp", rows)


def member(name, sid, domain="PC1", kind="Win32_UserAccount", disabled=False):
    return {"Name": name, "Domain": domain, "SID": sid, "Class": kind, "Disabled": disabled}


def admins(*rows, groups=1, truncated=False):
    return observed("localAdmins", list(rows), groups=groups, truncated=truncated)


def ace(sid, mask, kind=0, name=""):
    return {"Sid": sid, "Name": name, "Domain": "", "Mask": mask, "Type": kind}


def share(name, *aces, result=0, count=None):
    return {"Share": name, "Result": result, "Aces": list(aces), "AceCount": len(aces) if count is None else count}


def share_acl(*rows, errors=0, truncated=False):
    return observed("shareAcl", list(rows), readErrors=errors, truncated=truncated)


def logon_ms(days):
    return int((time.time() - days * 86400) * 1000)


def profile(name, days):
    return {"Name": name, "LastLogon": f"/Date({logon_ms(days)})/", "NumberOfLogons": 5}


READ, CHANGE, FULL = 0x1200A9, 0x1301BF, 0x1F01FF
EVERYONE, AUTHENTICATED, ADMINS = "S-1-1-0", "S-1-5-11", "S-1-5-32-544"


# ---- hardening passes (WIN-18 ... WIN-33) ----------------------------------------------------------------------------

from backend.arkon.windows_hardening_read import interpret_hardening_records  # noqa: E402
from backend.arkon.windows_hardening_scripts import SETTINGS  # noqa: E402

UNSET, DENIED = object(), object()
SYSTEM_SID = "S-1-5-21-1-2-3-1001"


def setting(identifier, value=UNSET):
    if value is UNSET:
        return {"Id": identifier, "Result": 2, "Value": None}
    if value is DENIED:
        return {"Id": identifier, "Result": 5, "Value": None}
    return {"Id": identifier, "Result": 0, "Value": value}


def settings(**values):
    """The ``settings`` answer: every known registry value is not set unless given (names use ``_`` for ``.``: ``usb_start=4``)."""
    given = {name.replace("_", ".", 1): value for name, value in values.items()}
    unknown = set(given) - set(SETTINGS)
    assert not unknown, unknown
    return observed("settings", [setting(identifier, given.get(identifier, UNSET)) for identifier in SETTINGS])


def tls(protocol, role, enabled=UNSET, default=UNSET):
    return {f"tls.{protocol}.{role}.Enabled": enabled, f"tls.{protocol}.{role}.DisabledByDefault": default}


def settings_with(values):
    """Like ``settings`` but keyed by the real ids (needed for the SCHANNEL ids that contain dots and spaces)."""
    unknown = set(values) - set(SETTINGS)
    assert not unknown, unknown
    return observed("settings", [setting(identifier, values.get(identifier, UNSET)) for identifier in SETTINGS])


def user_row(area, name, value, sid=SYSTEM_SID, result=0):
    return {"Sid": sid, "Area": area, "Name": name, "Result": result, "Value": value if result == 0 else None}


def user_settings(*rows, users=1, truncated=False):
    return observed("userSettings", list(rows), truncated=truncated, users=users)


def volume(letter="C:", protection=1, conversion=1):
    return {"DriveLetter": letter, "ProtectionStatus": protection, "ConversionStatus": conversion}


def bitlocker_pair(letter="C:", protection=1, conversion=1, method=7, system="C:"):
    """The first-pass BitLocker rows plus the hardening method and system-drive rows."""
    first = observed("bitlocker", [volume(letter, protection, conversion)])
    second = [observed("bitlockerMethod", [{"DriveLetter": letter, "Result": 0, "Method": method}]), observed("systemDrive", [{"SystemDrive": system}])]
    return first, second


def tpm_row(enabled=True, active=True, spec="2.0, 0, 1.38"):
    return {"SpecVersion": spec, "IsEnabled": enabled, "IsEnabledResult": 0, "IsActivated": active, "IsActivatedResult": 0}


def task(name, path="\\Vendor\\", user="SYSTEM", state="Ready", programs=("C:\\Program Files\\Vendor\\run.exe",), level="Highest"):
    return {"Path": path, "Name": name, "State": state, "UserId": user, "RunLevel": level, "ActionCount": len(programs), "Executes": list(programs)}


def autorun_key(name, command, source="run64", kind=1):
    return {"Source": source, "Name": name, "Type": kind, "Command": command}


def startup_command(name, command, location="HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", user="Public"):
    return {"Name": name, "Location": location, "User": user, "Command": command}


def hardening_checks_for(*records):
    """Raw checks of the hardening passes built by the real interpreter."""
    return list(interpret_hardening_records(IP, list(records))["checks"])
