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
