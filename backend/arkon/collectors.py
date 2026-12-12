"""Scoped, optional authenticated collectors. All remote commands are read-only.

Credentials are input-only and are never copied into evidence or snapshots.
Missing dependencies, rights and platform support are explicit check outcomes.
"""
from __future__ import annotations

import base64
import importlib.util
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from . import account_privilege, connection_errors, connection_methods, netsource, redaction
from .ad_directory import collect_directory
from .ad_policy import evaluate_domain_policy, evaluate_ldaps_verification, evaluate_root_dse
from .linux_commands import ABSENT, DENIED, SSH_COMMANDS
from .linux_controls import evaluate_linux_controls
from .network import check, clean_text, evidence, finding
from .scope import address_in_scope
from .windows_time import TICKS_PER_SECOND as _WINDOWS_TICKS_PER_SECOND, timestamp_ticks as _windows_timestamp_ticks


def capabilities() -> list[dict]:
    return [
        {"id": "tcp", "name": "TCP / HTTP / TLS", "available": True, "readOnly": True},
        {"id": "windows", "name": "Windows CIM / WinRM HTTPS", "available": sys.platform == "win32",
         "readOnly": True, "reason": "Windows va masofadagi WinRM HTTPS sozlamasi talab qilinadi."},
        {"id": "ssh", "name": "Linux SSH", "available": importlib.util.find_spec("paramiko") is not None,
         "readOnly": True, "reason": "paramiko va oldindan tasdiqlangan known_hosts fayli talab qilinadi."},
        {"id": "ad", "name": "Active Directory LDAPS", "available": importlib.util.find_spec("ldap3") is not None,
         "readOnly": True, "reason": "ldap3, ishonchli TLS sertifikati va scope ichidagi DC talab qilinadi."},
        {"id": "snmp", "name": "SNMPv3 authPriv", "available": importlib.util.find_spec("pysnmp") is not None, "readOnly": True,
         "reason": "SNMPv3 authPriv hisobi. VLAN va qo‘shni jadvallari uchun bitta IPga bog‘langan model profili talab qilinadi."},
        {"id": "restconf", "name": "RESTCONF HTTPS · ACL", "available": True, "readOnly": True,
         "reason": "Bitta IPga bog‘langan hisob, mos model va ishonchli TLS sertifikati talab qilinadi."},
        {"id": "onvif", "name": "ONVIF HTTPS", "available": True, "readOnly": True,
         "reason": "Tekshirilgan TLS va mos ONVIF hisobi; faqat o‘qish uchun Get amallari (qurilma, xizmatlar, media, yozuv, qabul qilgich)."},
        {"id": "vendor", "name": "Vendor API", "available": False, "readOnly": True,
         "reason": "Vendor-specific API connectorlari amalga oshirilmagan."},
    ]


def _result() -> dict:
    return {"checks": [], "findings": [], "inventory": {}, "limitations": [], "connections": []}


def _unavailable(identifier: str, title: str, reason: str, outcome: str = "not_checked", connection: dict | None = None) -> dict:
    result = _result()
    result["checks"].append(check(identifier, title, outcome, reason=reason))
    result["limitations"].append(reason)
    if connection is not None:
        result["connections"].append(connection)
    return result


# The outcome a failed connection gets: a refused login or right is ``permission_denied`` (the account is the problem); the rest is ``error``.
_CONFIGURATION_ERRORS = {"key_unreadable"}
_ACCOUNT_CAUSES = {"auth_failed", "auth_method_rejected", "access_denied", "account_locked", "account_expired", "account_disabled", "logon_restricted"}


def _failed(identifier: str, title: str, kind: str, ip: str, credential: dict, selection: dict, failure: dict, *, port=None, account=None) -> dict:
    """An attempt that did not connect (or could not start because of the stored configuration), with the classified cause as the check's reason."""
    outcome = "permission_denied" if failure["code"] in _ACCOUNT_CAUSES else "error"
    if failure.get("stage") == "configuration" and failure["code"] not in _CONFIGURATION_ERRORS:
        outcome = "not_checked"  # nothing was sent to the device: the stored account is incomplete or unusable
    reason = connection_errors.reason_text(failure)
    privilege = account_privilege.evaluate(kind, [], connected=False)
    connection = connection_methods.entry(kind, ip, credential, selection, status="failed", port=port, failure=failure, privilege=privilege, account=account)
    return _unavailable(identifier, title, reason, outcome, connection)


def _not_attempted(identifier: str, title: str, kind: str, ip: str, credential: dict, selection: dict, reason: str, outcome: str = "not_checked") -> dict:
    """The collector could not or must not start (platform, dependency, scope, missing input, stop): no failure cause, only the stated reason."""
    return _unavailable(identifier, title, reason, outcome,
                        connection_methods.entry(kind, ip, credential, selection, status="not_attempted", reason=reason))


def _credential_kind(credential: dict) -> str:
    kind = str(credential.get("kind") or credential.get("type") or "").lower()
    return {"winrm": "windows", "cim": "windows", "ldap": "ad", "ldaps": "ad", "linux": "ssh"}.get(kind, kind)


def _port(credential: dict, default: int) -> int:
    value = credential.get("port") or default
    if isinstance(value, bool):
        raise ValueError("Credential port noto‘g‘ri.")
    value = int(value)
    if not 1 <= value <= 65535:
        raise ValueError("Credential port 1–65535 oralig‘ida bo‘lishi kerak.")
    return value


def _safe_error(error: BaseException, credential: dict) -> str:
    text = clean_text(error, 400)
    for key in ("password", "privateKey", "privateKeyPassword", "privateKeyPassphrase", "authKey", "privKey", "token"):
        secret = credential.get(key)
        if isinstance(secret, str) and secret:
            text = text.replace(secret, "[redacted]")
    return redaction.redact_text(text)


# This script is constant. JSON credentials/target arrive over stdin, never in
# process arguments or interpolated PowerShell. No mutation cmdlets are used.
WINDOWS_CIM_ROW_LIMIT = 2000
WINDOWS_CIM_SCRIPT = f"$rowLimit = {WINDOWS_CIM_ROW_LIMIT}\n" + r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
$session = $null
$records = New-Object System.Collections.Generic.List[object]
function Collect-ReadOnly($key, $namespace, $class, $properties, $filter) {
    try {
        $args = @{CimSession=$session;Namespace=$namespace;ClassName=$class;Property=$properties;OperationTimeoutSec=5;ErrorAction='Stop'}
        if ($filter) {$args.Filter = $filter}
        $rows = @(Get-CimInstance @args | Select-Object -First ($rowLimit + 1) -Property $properties)
        $truncated = $rows.Count -gt $rowLimit
        if ($truncated) {$rows = @($rows | Select-Object -First $rowLimit)}
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$truncated})
    } catch {
        $denied = ($_.Exception.StatusCode -eq 2) -or ($_.Exception.HResult -eq -2147024891) -or ($_.Exception.HResult -eq -2147217405)
        $records.Add(@{key=$key;status=$(if($denied){'permission_denied'}else{'error'});errorType=$_.Exception.GetType().Name})
    }
}
# Registry values are read only through StdRegProv Get* methods on one fixed HKLM key.
function Read-RegistryValue($method, $name) {
    if (@('GetStringValue','GetDWORDValue') -notcontains $method) {throw 'Registry method is not allowed.'}
    $arguments = @{hDefKey=[uint32]2147483650;sSubKeyName='SOFTWARE\Microsoft\Windows NT\CurrentVersion';sValueName=$name}
    Invoke-CimMethod -CimSession $session -Namespace 'root/cimv2' -ClassName 'StdRegProv' -MethodName $method -Arguments $arguments -OperationTimeoutSec 5 -ErrorAction Stop
}
function Collect-WindowsBuild($key) {
    try {
        $build = Read-RegistryValue 'GetStringValue' 'CurrentBuildNumber'
        $revision = Read-RegistryValue 'GetDWORDValue' 'UBR'
        $row = @{CurrentBuildNumber=$build.sValue;CurrentBuildNumberResult=$build.ReturnValue;UBR=$revision.uValue;UBRResult=$revision.ReturnValue}
        $records.Add(@{key=$key;status='observed';data=@($row);truncated=$false})
    } catch {
        $denied = ($_.Exception.StatusCode -eq 2) -or ($_.Exception.HResult -eq -2147024891) -or ($_.Exception.HResult -eq -2147217405)
        $records.Add(@{key=$key;status=$(if($denied){'permission_denied'}else{'error'});errorType=$_.Exception.GetType().Name})
    }
}
try {
    $secure = ConvertTo-SecureString -String ([string]$payload.password) -AsPlainText -Force
    $credential = [System.Management.Automation.PSCredential]::new([string]$payload.username, $secure)
    $authentication = [string]$payload.authentication
    if (@('Kerberos','Negotiate','NtlmDomain') -notcontains $authentication) {throw 'Authentication method is not allowed.'}
    $option = New-CimSessionOption -Protocol Wsman -UseSsl
    $session = New-CimSession -ComputerName ([string]$payload.ip) -Port ([int]$payload.port) -Credential $credential -Authentication $authentication -SessionOption $option -OperationTimeoutSec 5
    Collect-ReadOnly 'os' 'root/cimv2' 'Win32_OperatingSystem' @('Caption','Version','BuildNumber','LastBootUpTime','CSName','OSArchitecture') $null
    Collect-WindowsBuild 'osBuild'
    Collect-ReadOnly 'computer' 'root/cimv2' 'Win32_ComputerSystem' @('Name','Domain','PartOfDomain','Manufacturer','Model','DomainRole','SystemType') $null
    Collect-ReadOnly 'updates' 'root/cimv2' 'Win32_QuickFixEngineering' @('HotFixID','InstalledOn','Description') $null
    Collect-ReadOnly 'defender' 'root/Microsoft/Windows/Defender' 'MSFT_MpComputerStatus' @('AntivirusEnabled','AMServiceEnabled','RealTimeProtectionEnabled','AntivirusSignatureLastUpdated') $null
    Collect-ReadOnly 'firewall' 'root/standardcimv2' 'MSFT_NetFirewallProfile' @('Name','Enabled','DefaultInboundAction','DefaultOutboundAction') $null
    Collect-ReadOnly 'bitlocker' 'root/cimv2/Security/MicrosoftVolumeEncryption' 'Win32_EncryptableVolume' @('DriveLetter','ProtectionStatus','ConversionStatus') $null
    Collect-ReadOnly 'localAccounts' 'root/cimv2' 'Win32_UserAccount' @('Name','Disabled','Lockout','PasswordRequired','PasswordExpires','SID') 'LocalAccount=True'
    Collect-ReadOnly 'shares' 'root/cimv2' 'Win32_Share' @('Name','Type','Description') $null
    Collect-ReadOnly 'services' 'root/cimv2' 'Win32_Service' @('Name','DisplayName','StartMode','State') $null
    Collect-ReadOnly 'smb' 'root/Microsoft/Windows/SMB' 'MSFT_SmbServerConfiguration' @('EnableSMB1Protocol','EnableSMB2Protocol','RequireSecuritySignature','EncryptData') $null
    @{connected=$true;records=$records} | ConvertTo-Json -Depth 8 -Compress
} catch {
    $message = [string]$_.Exception.Message
    if ($message.Length -gt 600) {$message = $message.Substring(0,600)}
    @{connected=$false;errorType=$_.Exception.GetType().Name;errorHResult=[int]$_.Exception.HResult;errorText=$message;records=$records} | ConvertTo-Json -Depth 8 -Compress
} finally {
    if ($session) {Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue}
    $payload = $null; $credential = $null; $secure = $null
}
'''


WINDOWS_CIM_TITLES = {
    "os": "Windows OS va build", "osBuild": "Windows kumulyativ yangilanish raqami (UBR)", "computer": "Kompyuter va domen", "updates": "O‘rnatilgan yangilanishlar",
    "defender": "Microsoft Defender holati", "firewall": "Windows Firewall profillari", "bitlocker": "BitLocker holati",
    "localAccounts": "Lokal hisoblar metama’lumoti", "shares": "SMB share inventari", "services": "Windows xizmatlari",
    "smb": "SMB server konfiguratsiyasi",
}
DEFENDER_RECOMMENDATION = (
    "Boshqa antivirus/EDR mavjudligi va tasdiqlangan himoya siyosatini tekshiring; "
    "bu natija boshqa mahsulotlar yo‘qligini isbotlamaydi."
)
WINDOWS_CIM_CONTROLS = {
    "defender": (
        ("AntivirusEnabled", "WIN-ANTIVIRUSENABLED", "Microsoft Defender antivirusi holati",
         "Microsoft Defender antivirusi o‘chirilgan", "O‘rta", DEFENDER_RECOMMENDATION),
        ("RealTimeProtectionEnabled", "WIN-REALTIMEPROTECTIONENABLED", "Defender real-time himoyasi holati",
         "Defender real-time himoyasi o‘chirilgan", "O‘rta", DEFENDER_RECOMMENDATION),
        ("AMServiceEnabled", "WIN-DEFENDER-SERVICE", "Microsoft Defender xizmati holati",
         "Microsoft Defender xizmati o‘chirilgan", "O‘rta", DEFENDER_RECOMMENDATION),
    ),
    "firewall": (
        ("Enabled", "WIN-FIREWALL-PROFILE", "Windows Firewall profillari faolligi",
         "Windows Firewall profillaridan biri o‘chirilgan", "O‘rta",
         "Profillar konfiguratsiyasini tasdiqlangan siyosat bilan solishtiring. "
         "Ushbu kuzatuv profil hozir faol ekanini tasdiqlamaydi."),
    ),
    "smb": (
        ("EnableSMB1Protocol", "WIN-SMB1", "SMBv1 server protokoli holati",
         "SMBv1 server protokoli yoqilgan", "Yuqori",
         "Moslikni tekshirgach SMBv1 ni administrator orqali o‘chiring va SMB2/3 ishlating."),
    ),
    "bitlocker": (
        ("ProtectionStatus", "WIN-BITLOCKER-PROTECTION", "BitLocker disk himoyasi holati",
         "BitLocker volume himoyasi yoqilmagan", "O‘rta",
         "Disk shifrlash siyosati va ProtectionStatus qiymatini tekshiring; kalitlar ushbu auditda olinmaydi."),
    ),
}


def _windows_control_state(key: str, field: str, row: dict) -> bool | None:
    value = row.get(field)
    if key == "bitlocker":
        if type(value) is not int:
            return None
        if value == 0:
            return False
        conversion = row.get("ConversionStatus")
        return True if value == 1 and type(conversion) is int and conversion == 1 else None
    if key == "firewall" and type(value) is int and value in (0, 1):
        return value == 1
    if isinstance(value, bool):
        return not value if key == "smb" else value
    return None


def _windows_complete_control_rows(key: str, rows: list[dict]) -> bool:
    if key in ("defender", "smb"):
        return len(rows) == 1
    if key == "firewall":
        names = [row.get("Name") for row in rows]
        profiles = {name.casefold() for name in names if isinstance(name, str)}
        return len(rows) == 3 and profiles == {"domain", "private", "public"}
    if key == "bitlocker":
        names = [row.get("DriveLetter") for row in rows]
        letters = [name.strip().casefold() for name in names if isinstance(name, str) and name.strip()]
        return bool(rows) and len(set(letters)) == len(letters)
    return bool(rows)


def _windows_usable_value(value: object) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (dict, list)):
        return bool(value)
    return isinstance(value, (bool, int, float))


def _windows_build_row(row: dict) -> bool:
    build, revision = row.get("CurrentBuildNumber"), row.get("UBR")
    return (type(row.get("CurrentBuildNumberResult")) is int and row["CurrentBuildNumberResult"] == 0
            and type(row.get("UBRResult")) is int and row["UBRResult"] == 0
            and isinstance(build, str) and build.isascii() and build.isdecimal() and 1 <= len(build) <= 6
            and not build.startswith("0") and type(revision) is int and 0 <= revision <= 999_999)


def _windows_observation(ip: str, key: str, record: dict) -> tuple[str, list[dict], dict | None, str]:
    status = record.get("status")
    if status != "observed":
        outcome = "permission_denied" if status == "permission_denied" else "error"
        return outcome, [], None, "Ma’lumotga kirish yoki CIM klassi mavjud emas."

    raw_rows = record.get("data")
    if not isinstance(raw_rows, list):
        return "not_checked", [], None, "CIM yozuvlari ro‘yxati noto‘g‘ri."

    rows = [
        row for row in raw_rows[:WINDOWS_CIM_ROW_LIMIT]
        if isinstance(row, dict) and any(_windows_usable_value(value) for value in row.values())
    ]
    if key == "os":
        rows = [row for row in rows if all(
            isinstance(value, str) and value.strip()
            for value in (row.get("Caption"), row.get("Version"))
        )]
    if key == "osBuild":
        results = [row.get(field) for row in rows for field in ("CurrentBuildNumberResult", "UBRResult")]
        if any(type(value) is int and value == 5 for value in results):
            return "permission_denied", [], None, "Windows build qiymatlarini o‘qishga ruxsat berilmadi."
        rows = [row for row in rows if _windows_build_row(row)]
    truncated = True if len(raw_rows) > WINDOWS_CIM_ROW_LIMIT else record.get("truncated")
    proof = evidence("winrm_https_cim", ip, {
        "query": key, "records": rows, "truncated": truncated if isinstance(truncated, bool) else None,
    })
    if key == "os" and not rows:
        return "not_checked", rows, proof, "Windows nomi va versiyasini ko‘rsatadigan yaroqli CIM yozuvi topilmadi."
    if key == "osBuild" and len(rows) != 1:
        return "not_checked", rows, proof, "Windows build raqami va UBR qiymati to‘liq o‘qilmadi."
    if raw_rows and not rows:
        return "not_checked", rows, proof, "CIM ro‘yxatida yaroqli yozuvlar yo‘q."
    if truncated is True:
        reason = "CIM yozuvlari chegarasi sababli ro‘yxat kesilgan."
    elif len(rows) != len(raw_rows):
        reason = "CIM ro‘yxatida noto‘g‘ri yozuvlar bor."
    elif truncated is not False:
        reason = "CIM ro‘yxatining to‘liqligi tasdiqlanmadi."
    else:
        reason = ""
    return "observed", rows, proof, reason


def _windows_signature_check(port: int, row: dict, outcome: str, proof: dict | None, reason: str) -> dict:
    identifier = "WIN-DEFENDER-SIGNATURE-AGE"
    title = "Microsoft Defender antivirus bazasining yangilanish yoshi"
    updated = _windows_timestamp_ticks(row.get("AntivirusSignatureLastUpdated"))
    captured = _windows_timestamp_ticks(proof.get("observedAt")) if proof else None
    if updated is None or updated <= 0 or captured is None or updated > captured:
        return check(identifier, title, outcome, proof,
                     reason or "Antivirus bazasining yangilanish vaqti yaroqsiz yoki mavjud emas.")

    ticks = captured - updated
    seconds = (ticks + _WINDOWS_TICKS_PER_SECOND - 1) // _WINDOWS_TICKS_PER_SECOND
    item = check(identifier, title, "observed", proof, f"Yangilanganidan beri {seconds} soniya o‘tgan.")
    item["measurement"] = {"value": seconds, "unit": "seconds"}
    item["port"] = port
    return item


def _windows_smb_configuration(result: dict, ip: str, port: int, row: dict,
                               outcome: str, proof: dict | None, reason: str) -> None:
    identifier = "WIN-SMB-SIGNING"
    title = "SMB serverida imzolash talabi"
    required = row.get("RequireSecuritySignature")
    if row.get("EnableSMB1Protocol") is False and row.get("EnableSMB2Protocol") is False:
        signing_outcome = "not_applicable"
        signing_reason = "SMBv1 va SMBv2/3 server protokollari o‘chirilgan."
    elif type(required) is bool:
        signing_outcome = "pass" if required else "finding"
        signing_reason = "Bu baho serverda imzo talab qilinadigan sozlamaga tegishli."
        if not required:
            result["findings"].append(finding(ip, port, identifier, "SMB serverida imzolash majburiy emas",
                                               "O‘rta", proof, "SMB serverining imzolash talabini tashkilot siyosati bilan solishtiring."))
    else:
        signing_outcome = outcome
        signing_reason = reason or "Serverning imzolash talabi aniq ko‘rsatilmagan."
    result["checks"].append(check(identifier, title, signing_outcome, proof, signing_reason))

    encrypted = row.get("EncryptData")
    if type(encrypted) is bool:
        encryption_outcome = "observed"
        state = "yoqilgan" if encrypted else "o‘chirilgan"
        encryption_reason = f"Server darajasidagi shifrlash sozlamasi {state}. Har bir ulashuv alohida sozlanishi mumkin."
    else:
        encryption_outcome = outcome
        encryption_reason = reason or "Server darajasidagi shifrlash sozlamasi aniq ko‘rsatilmagan."
    result["checks"].append(check("WIN-SMB-ENCRYPTION", "SMB serverida shifrlash sozlamasi",
                                  encryption_outcome, proof, encryption_reason))


def _windows_firewall_inbound(result: dict, ip: str, port: int, rows: list[dict],
                              outcome: str, proof: dict | None, reason: str) -> None:
    identifier = "WIN-FIREWALL-DEFAULT-INBOUND"
    title = "Windows Firewall standart kiruvchi ulanish siyosati"
    # NetSecurity.Action values for MSFT_NetFirewallProfile: Allow=2, Block=4.
    actions = [row.get("DefaultInboundAction") for row in rows]
    if any(type(action) is int and action == 2 for action in actions):
        outcome = "finding"
        reason = "Kamida bitta profilda qoida bilan mos kelmagan kiruvchi ulanishlarga standart ruxsat berilgan."
        result["findings"].append(finding(ip, port, identifier, title, "O‘rta", proof,
                                           "Profillarning standart kirish siyosatini tashkilot talablariga muvofiq belgilang."))
    elif rows and all(type(action) is int and action == 4 for action in actions) and all(
        _windows_control_state("firewall", "Enabled", row) is True for row in rows
    ):
        outcome = "pass"
        reason = "Uchala profilda qoida bilan mos kelmagan kiruvchi ulanishlar bloklanishi sozlangan."
    else:
        reason = reason or "Kirish siyosatini baholash uchun profillar holati yoki standart amallar yetishmaydi."
    result["checks"].append(check(identifier, title, outcome, proof,
                                  reason + " Faol profil va alohida qoidalar uchun boshqa dalillar talab qilinadi."))


def _interpret_windows_records(ip: str, port: int, records: list) -> dict:
    result = _result()
    by_class: dict[str, list[dict]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        key = record.get("key")
        if isinstance(key, str) and key in WINDOWS_CIM_TITLES:
            by_class.setdefault(key, []).append(record)

    for key, class_records in by_class.items():
        observations = [_windows_observation(ip, key, record) for record in class_records]
        outcome, rows, proof, reason = observations[0]
        if len(observations) > 1:
            outcome = "not_checked"
            reason = "CIM klassi natijasi takrorlangan, yagona kuzatuv tasdiqlanmadi."
            proof = evidence("winrm_https_cim", ip, {"query": key, "recordCount": len(observations)})

        result["checks"].append(check("WIN-" + key.upper(), WINDOWS_CIM_TITLES[key], outcome, proof, reason))
        if outcome == "observed":
            result["inventory"][key] = rows
            if key == "os" and rows:
                result["inventory"]["osName"] = rows[0].get("Caption")
                result["inventory"]["osVersion"] = rows[0].get("Version")
            if key == "computer" and rows:
                computer = rows[0]
                result["inventory"]["hostname"] = computer.get("Name")
                result["inventory"]["vendor"] = computer.get("Manufacturer")
                role = computer.get("DomainRole")
                if type(role) is int and 0 <= role <= 5:  # a missing or out-of-range role is unknown, never "workstation" (LAN-05)
                    result["inventory"]["category"] = "server" if role in (2, 3, 4, 5) else "workstation"

        for field, identifier, title, finding_title, severity, recommendation in WINDOWS_CIM_CONTROLS.get(key, ()):
            control_outcome, control_proof, control_reason = outcome, proof, reason
            negative_proof = next((
                row_proof for status, observed_rows, row_proof, _ in observations
                if status == "observed" and any(
                    _windows_control_state(key, field, row) is False for row in observed_rows
                )
            ), None)
            if negative_proof is not None:
                control_outcome, control_proof = "finding", negative_proof
                result["findings"].append(finding(ip, port, identifier, finding_title, severity, control_proof, recommendation))
            elif outcome == "observed":
                if not reason and _windows_complete_control_rows(key, rows) and all(
                    _windows_control_state(key, field, row) is True for row in rows
                ):
                    control_outcome = "pass"
                else:
                    control_outcome = "not_checked"
                    control_reason = reason or "Nazorat uchun to‘liq va aniq CIM dalili yetishmaydi."
            result["checks"].append(check(identifier, title, control_outcome, control_proof, control_reason))

        if key in ("defender", "smb", "firewall"):
            complete = outcome == "observed" and not reason and _windows_complete_control_rows(key, rows)
            unavailable = "not_checked" if outcome == "observed" else outcome
            if key == "firewall":
                _windows_firewall_inbound(result, ip, port, rows if complete else [], unavailable, proof, reason)
            elif key == "defender":
                result["checks"].append(_windows_signature_check(port, rows[0] if complete else {}, unavailable, proof, reason))
            elif key == "smb":
                _windows_smb_configuration(result, ip, port, rows[0] if complete else {}, unavailable, proof, reason)

    result["limitations"].append("CIM inventari barcha Windows talablarini qamramaydi; yangilanishlar ro‘yxati missing patch yoki CVE tasdig‘i emas.")
    return result


WINDOWS_TIMEOUT_REASON = "CIM collector belgilangan vaqtda yakunlanmadi."


def _windows_process(script: str, payload: dict, timeout: float, credential: dict) -> tuple[dict | None, str, str]:
    """Run one constant PowerShell script with the JSON payload on stdin. (parsed answer, "", "") or (None, outcome, reason)."""
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    process = None
    try:
        process = subprocess.Popen(["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        stdout, _stderr = process.communicate(json.dumps(payload).encode("utf-8"), timeout=timeout)
        if len(stdout) > 4 * 1024 * 1024:
            return None, "error", "CIM natijasi 4 MiB chegarasidan oshdi."
        return json.loads(stdout.decode("utf-8-sig")), "", ""
    except subprocess.TimeoutExpired:
        if process:
            process.kill()
            process.communicate()
        return None, "error", WINDOWS_TIMEOUT_REASON
    except (OSError, ValueError) as error:
        return None, "error", _safe_error(error, credential)


def _windows_extended_pass(ip: str, payload: dict, timeout: float, credential: dict, gate: Callable[[], bool]) -> dict:
    """Second read-only pass (installed programs, RDP, local administrators, share permissions, security products, logons).

    It runs only after the first pass connected. A failure here never changes the first pass: it is one honest check."""
    from .windows_extended import EXTENDED_TITLES, WINDOWS_EXTENDED_SCRIPT, interpret_extended_records
    title = "Windows kengaytirilgan o‘qish (dasturlar, RDP, lokal administratorlar, ulashuv ruxsatlari)"
    if not gate():
        return {"checks": [check("WIN-EXTENDED", title, "not_checked", reason="Audit to‘xtatilgan.")], "inventory": {}, "limitations": []}
    request = {**payload, "budgetSeconds": max(3.0, timeout - 6.0)}
    try:
        answer, outcome, reason = _windows_process(WINDOWS_EXTENDED_SCRIPT, request, timeout, credential)
    finally:
        request.clear()
    if answer is None:
        return {"checks": [check("WIN-EXTENDED", title, outcome, reason=reason)], "inventory": {}, "limitations": [reason]}
    records = answer.get("records") if isinstance(answer, dict) else None
    if not isinstance(answer, dict) or answer.get("connected") is not True or not isinstance(records, list):
        return {"checks": [check("WIN-EXTENDED", title, "error",
                                 reason="Kengaytirilgan o‘qish uchun WinRM HTTPS ulanishi yoki CIM javobi tasdiqlanmadi.")], "inventory": {},
                "limitations": ["Kengaytirilgan Windows o‘qishi (dasturlar, RDP, lokal administratorlar, ulashuv ruxsatlari) bajarilmadi."]}
    try:
        result = interpret_extended_records(ip, [record for record in records if isinstance(record, dict) and record.get("key") in EXTENDED_TITLES])
    except Exception:
        # A damaged answer must not take the already collected first pass with it: it becomes one honest check.
        return {"checks": [check("WIN-EXTENDED", title, "error", reason="Kengaytirilgan o‘qish javobi yaroqsiz shaklda keldi; yozuvlar baholanmadi.")], "inventory": {},
                "limitations": ["Kengaytirilgan Windows o‘qishi (dasturlar, RDP, lokal administratorlar, ulashuv ruxsatlari) yaroqsiz javob qaytardi."]}
    if not result["checks"]:
        # No class of this pass answered at all: say so in the audit limitations; each control then reports its own missing source.
        result["limitations"] = ["Kengaytirilgan Windows o‘qishi (dasturlar, RDP, lokal administratorlar, ulashuv ruxsatlari) yozuv qaytarmadi."]
    return result


def _windows_hardening_pass(ip: str, payload: dict, timeout: float, credential: dict, gate: Callable[[], bool]) -> dict:
    """Third and fourth read-only pass (hardening registry settings, start-up entries, tasks, TPM, Credential Guard, event log, RSoP, clock).

    They run only after the first pass connected. A failure here never changes the earlier passes: it is one honest check per script."""
    from .windows_hardening_read import hardening_pass
    return hardening_pass(ip, payload, timeout, credential, gate, _windows_process)


def _windows_dc_pass(ip: str, payload: dict, timeout: float, credential: dict, gate: Callable[[], bool], inventory: dict) -> dict:
    """Fifth read-only pass, only on a machine the first pass reported as a domain controller (registry values of AD-033, AD-034, AD-036, AD-037, AD-044)."""
    from .windows_dc_read import dc_pass
    return dc_pass(ip, payload, timeout, credential, gate, _windows_process, inventory)


def _windows_failure(answer, ip: str, port: int, outcome_reason: str = "") -> dict:
    """CON-09 for WinRM: the cause of a session that did not connect, from the answer of the script and this audit's own look at the port."""
    if answer is None:
        if outcome_reason == WINDOWS_TIMEOUT_REASON:
            return connection_errors.describe("timeout", stage="winrm", port=port)
        return connection_errors.describe("unknown", stage="winrm", port=port)
    return connection_errors.classify_windows(answer, port=port, reachability=connection_errors.probe_tcp(ip, port))


def collect_windows(ip: str, credential: dict, timeout: float = 15.0,
                    gate: Callable[[], bool] = lambda: True) -> dict:
    title = "Windows CIM"
    selection = connection_methods.select("windows", credential)
    if sys.platform != "win32":
        return _not_attempted("WIN-CONNECT", title, "windows", ip, credential, selection, "Windows CIM collector faqat Windows hostda ishlaydi.")
    if credential.get("domainAdmin"):
        return _not_attempted("WIN-CONNECT", title, "windows", ip, credential, selection, "Domain Admin hisobi endpoint tekshiruvlarida ishlatilmaydi.", "not_applicable")
    if not credential.get("username") or not credential.get("password"):
        return _failed("WIN-CONNECT", title, "windows", ip, credential, selection, connection_errors.describe("credential_incomplete", stage="configuration"))
    if selection["chosen"] is None:
        return _failed("WIN-CONNECT", title, "windows", ip, credential, selection, connection_errors.describe("method_unavailable", stage="configuration"))
    if not gate():
        return _not_attempted("WIN-CONNECT", title, "windows", ip, credential, selection, "Audit to‘xtatilgan.")
    payload = {"ip": str(ipaddress.ip_address(ip)), "port": _port(credential, 5986),
               "username": str(credential["username"]), "password": str(credential["password"]),
               "authentication": selection["wire"]}
    target_port = payload["port"]
    try:
        records, outcome, reason = _windows_process(WINDOWS_CIM_SCRIPT, payload, timeout, credential)
        if records is None:
            return _failed("WIN-CONNECT", title, "windows", ip, credential, selection, _windows_failure(None, ip, target_port, reason), port=target_port)
        if not isinstance(records, dict) or records.get("connected") is not True:
            return _failed("WIN-CONNECT", title, "windows", ip, credential, selection, _windows_failure(records, ip, target_port), port=target_port)
        observations = records.get("records")
        if not isinstance(observations, list):
            return _unavailable("WIN-CONNECT", title, "CIM javobida yozuvlar ro‘yxati yo‘q.", "error",
                                connection_methods.entry("windows", ip, credential, selection, status="failed", port=target_port,
                                                         failure=connection_errors.describe("protocol", stage="winrm", port=target_port)))
        result = _interpret_windows_records(ip, target_port, observations)
        extended = _windows_extended_pass(ip, payload, timeout, credential, gate)
        hardening = _windows_hardening_pass(ip, payload, timeout, credential, gate)
        domain_controller = _windows_dc_pass(ip, payload, timeout, credential, gate, result["inventory"])
    finally:
        payload.clear()
    for later in (extended, hardening, domain_controller):
        result["checks"].extend(later["checks"])
        result["inventory"].update(later["inventory"])
        result["limitations"].extend(later.get("limitations", []))
    computer = result["inventory"].get("computer")
    row = computer[0] if isinstance(computer, list) and len(computer) == 1 else None
    result["connections"].append(connection_methods.entry(
        "windows", ip, credential, selection, status="connected", port=target_port,
        privilege=account_privilege.evaluate("windows", result["checks"], connected=True),
        environment=connection_methods.windows_environment(row), account=connection_methods.windows_account(credential, row)))
    return result


# The fixed table of read-only commands lives in linux_commands (exit 64 = absent on this host, 77 = not allowed to read).


def _ssh_outcome(exit_code, text: str, truncated: bool) -> tuple[str, str]:
    """Outcome and Uzbek reason of one fixed read. Only a complete, non-empty answer with exit code 0 is observed."""
    if exit_code == DENIED:
        return "permission_denied", "Bu hisob ushbu faylni o‘qiy olmaydi. Parol so‘ralmaydi va sudo ishlatilmaydi; o‘qish huquqi berilsa, tekshiruv to‘ldiriladi."
    if exit_code == ABSENT:
        return "not_applicable", "Bu xostda tegishli fayl yoki vosita yo‘q."
    if exit_code == 0 and text.strip():
        return "observed", ""
    return "not_checked", "Buyruq/ruxsat/ma’lumot mavjud emas yoki vaqt chegarasiga yetdi."


def _ssh_read(channel, maximum: int, deadline: float) -> tuple[str, int | None, bool]:
    collected = bytearray()
    complete = False
    while time.monotonic() < deadline:
        if channel.recv_ready():
            chunk = channel.recv(min(16384, maximum + 1 - len(collected)))
            collected.extend(chunk)
            if len(collected) > maximum:
                break
        elif (channel.eof_received or channel.closed) and channel.exit_status_ready() and not channel.recv_ready():
            complete = True
            break
        else:
            time.sleep(0.02)
        if channel.recv_stderr_ready():
            channel.recv_stderr(4096)  # Drain without retaining possible sensitive server output.
    status = channel.recv_exit_status() if channel.exit_status_ready() else None
    channel.close()
    return bytes(collected[:maximum]).decode("utf-8", errors="replace"), status, not complete


def collect_ssh(ip: str, credential: dict, timeout: float = 15.0,
                gate: Callable[[], bool] = lambda: True) -> dict:
    title = "Linux SSH"
    selection = connection_methods.select("ssh", credential)
    try:
        import paramiko
    except ImportError:
        return _not_attempted("LIN-CONNECT", title, "ssh", ip, credential, selection, "paramiko o‘rnatilmagan; SSH ichki tekshiruvlari bajarilmadi.")
    if credential.get("domainAdmin"):
        return _not_attempted("LIN-CONNECT", title, "ssh", ip, credential, selection, "Domain Admin hisobi endpoint tekshiruvlarida ishlatilmaydi.", "not_applicable")
    known_hosts = credential.get("knownHostsPath")
    if not known_hosts or not Path(str(known_hosts)).is_absolute() or not Path(str(known_hosts)).is_file():
        return _failed("LIN-CONNECT", title, "ssh", ip, credential, selection, connection_errors.describe("known_hosts_missing", stage="configuration"))
    if not credential.get("username"):
        return _failed("LIN-CONNECT", title, "ssh", ip, credential, selection, connection_errors.describe("credential_incomplete", stage="configuration"))
    if selection["chosen"] is None:
        return _failed("LIN-CONNECT", title, "ssh", ip, credential, selection, connection_errors.describe("method_unavailable", stage="configuration"))
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    result = _result()
    connected = False
    port_for_entry = connection_methods.safe_port(credential, "ssh")
    deadline = time.monotonic() + timeout
    try:
        client.load_host_keys(str(known_hosts))
        private_key = None
        if selection["chosen"] == "publickey":
            key_errors = []
            for key_type in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
                try:
                    private_key = key_type.from_private_key(io.StringIO(str(credential["privateKey"])),
                        password=credential.get("privateKeyPassword") or credential.get("privateKeyPassphrase"))
                    break
                except (ValueError, paramiko.SSHException) as error:
                    key_errors.append(error)
            if private_key is None:
                return _failed("LIN-CONNECT", title, "ssh", ip, credential, selection, connection_errors.describe("key_unreadable", stage="configuration"))
        if not gate():
            return _not_attempted("LIN-CONNECT", title, "ssh", ip, credential, selection, "Audit to‘xtatilgan.")
        connect_timeout = min(5.0, timeout)
        target_port = _port(credential, 22)
        # Exactly the chosen method is offered to the server: a key OR a password, never "the key, then the password if it is refused".
        source = netsource.source_for(ip)  # SET-03: the operator's chosen source address (none = the OS route)
        client.connect(hostname=str(ipaddress.ip_address(ip)), port=target_port,
                       username=str(credential["username"]),
                       password=(credential.get("password") or None) if selection["chosen"] == "password" else None,
                       pkey=private_key, allow_agent=False, look_for_keys=False,
                       timeout=connect_timeout, auth_timeout=connect_timeout, banner_timeout=connect_timeout,
                       **({"sock": netsource.create_connection((str(ipaddress.ip_address(ip)), target_port), timeout=connect_timeout)} if source else {}))
        connected = True
        result["checks"].append(check("LIN-CONNECT", "SSH autentifikatsiyasi", "observed",
                                      evidence("ssh_verified_connection", ip, {"hostKeyVerified": True, "authenticated": True, "method": selection["chosen"]})))
        for identifier, title, command, maximum in SSH_COMMANDS:
            if not gate() or time.monotonic() >= deadline:
                result["checks"].append(check(identifier, title, "not_checked", reason="Audit to‘xtatilgan yoki collector vaqti tugagan."))
                continue
            try:
                remaining = min(4.0, deadline - time.monotonic())
                _stdin, stdout, _stderr = client.exec_command(command, timeout=remaining, get_pty=False)
                text, exit_code, truncated = _ssh_read(stdout.channel, maximum, min(deadline, time.monotonic() + remaining))
                original_lines = text.split("\n")
                sanitized_lines = [clean_text(line, 2048) for line in original_lines]
                altered = any(original.strip(" \t\r") != sanitized for original, sanitized in zip(original_lines, sanitized_lines))
                text = "\n".join(sanitized_lines)
                proof = evidence("ssh_read_only", ip, {"check": identifier, "command": command,
                    "output": text, "exitCode": exit_code, "truncated": truncated, "outputAltered": altered})
                outcome, reason = _ssh_outcome(exit_code, text, truncated)
                assessed, findings = ([], []) if exit_code in (ABSENT, DENIED) else evaluate_linux_controls(ip, target_port, identifier, proof)
                if not any(control["id"] == identifier for control in assessed):
                    result["checks"].append(check(identifier, title, outcome, proof, reason))
                result["checks"].extend(assessed)
                result["findings"].extend(findings)
                if truncated:
                    result["checks"].append(check(identifier + "-COVERAGE", title + " qamrovi", "not_checked",
                        reason="Natija vaqt yoki hajm chegarasiga yetdi. Inventar qisman olindi."))
                if outcome != "observed":
                    continue
                result["inventory"][identifier] = text
                if identifier == "LIN-OS":
                    fields = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
                    result["inventory"]["osName"] = fields.get("PRETTY_NAME", fields.get("NAME", "Linux")).strip('"')
                    result["inventory"]["osVersion"] = fields.get("VERSION_ID", "").strip('"')
            except (OSError, paramiko.SSHException) as error:
                result["checks"].append(check(identifier, title, "error", reason=_safe_error(error, credential)))
    except (OSError, ValueError, paramiko.SSHException) as error:
        failure = connection_errors.classify_ssh(error)
        if failure["code"] == "unknown":
            failure["errorType"] = type(error).__name__
        return _failed("LIN-CONNECT", title, "ssh", ip, credential, selection, failure, port=port_for_entry)
    finally:
        client.close()
    result["limitations"].append("SSH collector faqat belgilangan o‘qish buyruqlarini bajaradi (sudo, yozish, paket yangilash yo‘q); root huquqini talab qiladigan "
                                 "ma’lumotlar (firewall qoidalari, foydalanuvchi cron fayllari, ba’zi sozlamalar) ruxsat berilmasa noma’lum qoladi.")
    result["connections"].append(connection_methods.entry(
        "ssh", ip, credential, selection, status="connected" if connected else "failed", port=target_port,
        privilege=account_privilege.evaluate("ssh", result["checks"], connected=connected)))
    return result


AD_ROOT_ATTRIBUTES = ["defaultNamingContext", "rootDomainNamingContext", "dnsHostName", "domainFunctionality", "forestFunctionality"]
AD_ROOT_LEVELS = ["domainFunctionality", "forestFunctionality"]
AD_POLICY_ATTRIBUTES = ["minPwdLength", "pwdProperties", "maxPwdAge", "minPwdAge", "pwdHistoryLength", "lockoutThreshold", "lockoutDuration",
                        "lockOutObservationWindow", "objectSid"]
AD_POLICY_INTERVALS = ["maxPwdAge", "minPwdAge", "lockoutDuration", "lockOutObservationWindow"]

def _scalar(value):
    return value[0] if isinstance(value, list) and value else (None if isinstance(value, list) else value)


def _ldap_value(value, name=""):
    if isinstance(value, list):
        return [_ldap_value(item, name) for item in value[:100]]
    if isinstance(value, bytes):
        if name.lower() == "objectsid":
            from ldap3.protocol.formatters.formatters import format_sid
            formatted = format_sid(value)
            if isinstance(formatted, str):
                return formatted
        return clean_text(value.decode("utf-8", errors="replace"), 2048)
    if isinstance(value, (int, bool, float)) or value is None:
        return value
    return clean_text(value, 2048)


def _ldap_attributes(raw: dict, allowed: list[str]) -> dict:
    # An agent must never persist unrequested secret attributes, even if a
    # malformed server/mock returns them alongside the requested metadata.
    allowed_names = {name.split(";", 1)[0].lower(): name.split(";", 1)[0] for name in allowed}
    result = {}
    for name, value in raw.items():
        base = str(name).split(";", 1)[0].lower()
        if base in allowed_names:
            key = allowed_names[base]
            if base == "member" and ";range=" in name.lower():
                key += ";" + name.split(";", 1)[1]
            result[key] = _ldap_value(value, key)
    return result


def _ad_policy_value(name, value):
    if name == "objectSid":
        return _ldap_value(value, name)
    if isinstance(value, list):
        if len(value) != 1 or isinstance(value[0], list):
            return None
        single = _ad_policy_value(name, value[0])
        return [single] if single is not None else None
    if name in AD_POLICY_INTERVALS and isinstance(value, timedelta) and value >= timedelta(0):
        if value == timedelta.max:
            return -(1 << 63)
        return -((value.days * 86_400 + value.seconds) * 10_000_000 + value.microseconds * 10)
    if isinstance(value, bytes):
        try:
            value = value.decode("ascii")
        except UnicodeError:
            return None
    if type(value) is int or (isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,19}", value)):
        return value
    return None


def _ad_policy_values(raw, allowed):
    allowed_names = {name.casefold(): name for name in allowed}
    attrs = {}
    for name, value in raw.items():
        base, separator, _option = str(name).partition(";")
        key = allowed_names.get(base.casefold())
        if key:
            attrs[key] = None if separator or key in attrs else _ad_policy_value(key, value)
    return attrs


def _ad_base_record(connection, ldap3, base_dn, query, attributes):
    try:
        succeeded = connection.search(base_dn, query, search_scope=ldap3.BASE, dereference_aliases=ldap3.DEREF_NEVER,
                                     attributes=attributes, size_limit=1, time_limit=3)
    except ldap3.core.exceptions.LDAPInsufficientAccessRightsResult:
        return None, "permission_denied"
    except (OSError, ldap3.core.exceptions.LDAPException):
        return None, "error"

    code = connection.result.get("result") if isinstance(connection.result, dict) else None
    if code == 50:
        return None, "permission_denied"
    if code not in (None, 0):
        return None, "error"
    if succeeded is not True:
        return None, "not_checked"
    entries = [item for item in (connection.response or []) if isinstance(item, dict) and item.get("type") == "searchResEntry"]
    if len(entries) != 1 or not isinstance(entries[0].get("attributes"), Mapping):
        return None, "not_checked"
    return entries[0], "observed"


def _ad_root_observation(connection, ldap3, ip):
    entry, outcome = _ad_base_record(connection, ldap3, "", "(objectClass=*)", AD_ROOT_ATTRIBUTES)
    if entry is None:
        reason = "RootDSE yozuvini o‘qish uchun ruxsat yetarli emas." if outcome == "permission_denied" else (
            "Yagona RootDSE yozuvi olinmadi."
        )
        return {}, None, outcome, reason
    names = [name for name in AD_ROOT_ATTRIBUTES if name not in AD_ROOT_LEVELS]
    root = _ldap_attributes(entry["attributes"], names)
    root.update(_ad_policy_values(entry["attributes"], AD_ROOT_LEVELS))
    proof = evidence("ldaps_rootdse", ip, {"attributes": root})
    if any(value is not None for value in root.values()):
        return root, proof, "observed", ""
    return root, proof, "not_checked", "RootDSE bo‘yicha yaroqli atributlar olinmadi."


def _ad_policy_observation(connection, ldap3, ip, base_dn):
    entry, outcome = _ad_base_record(connection, ldap3, base_dn, "(objectClass=domainDNS)", AD_POLICY_ATTRIBUTES)
    if entry is None:
        reason = {
            "permission_denied": "Domenning asosiy siyosatini o‘qish uchun berilgan ruxsat yetarli emas.",
            "error": "Domenning asosiy siyosati bo‘yicha LDAPS natijasi olinmadi.",
            "not_checked": "Asosiy domen siyosatini bildiradigan yagona LDAPS yozuvi olinmadi.",
        }[outcome]
        return None, None, outcome, reason

    attrs = _ad_policy_values(entry["attributes"], AD_POLICY_ATTRIBUTES)
    raw = entry.get("raw_attributes")
    if isinstance(raw, Mapping):
        attrs.update(_ad_policy_values(raw, AD_POLICY_INTERVALS))
    proof = evidence("ldaps_domain_policy", ip, {"baseDn": base_dn, "attributes": attrs, "fineGrainedPoliciesAssessed": False})
    if any(value is not None for value in attrs.values()):
        return attrs, proof, "observed", ""
    return attrs, proof, "not_checked", "Asosiy domen siyosatining tanlangan atributlari olinmadi."


def collect_ad(ip: str, credential: dict, timeout: float = 15.0,
               gate: Callable[[], bool] = lambda: True) -> dict:
    title = "AD LDAPS"
    selection = connection_methods.select("ad", credential)
    try:
        import ldap3
    except ImportError:
        return _not_attempted("AD-CONNECT", title, "ad", ip, credential, selection, "ldap3 o‘rnatilmagan; Active Directory ichki tekshiruvlari bajarilmadi.")
    if not address_in_scope(ip, credential.get("scope") or credential.get("scopes") or []):
        return _not_attempted("AD-CONNECT", title, "ad", ip, credential, selection, "AD hisobi target scope uchun ruxsat bermaydi.", "not_applicable")
    if not credential.get("username") or not credential.get("password"):
        return _failed("AD-CONNECT", title, "ad", ip, credential, selection, connection_errors.describe("credential_incomplete", stage="configuration"))
    expected = credential.get("expectedHostname") or ip
    if not isinstance(expected, str) or any(value in expected for value in ("*", "/", "\r", "\n", "\x00")):
        return _failed("AD-CONNECT", title, "ad", ip, credential, selection, connection_errors.describe("tls_name_invalid", stage="configuration"))
    if selection["chosen"] is None:
        return _failed("AD-CONNECT", title, "ad", ip, credential, selection, connection_errors.describe("method_unavailable", stage="configuration"))
    ca_file = credential.get("caFile") or credential.get("caCertPath")
    connection = None
    result = _result()
    deadline = time.monotonic() + max(1, min(60, timeout))
    if not gate():
        return _not_attempted("AD-CONNECT", title, "ad", ip, credential, selection, "Audit to‘xtatilgan.")
    bound = False
    failure = None
    target_port = connection_methods.safe_port(credential, "ad")
    try:
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT,
                        ca_certs_file=ca_file, valid_names=[expected], sni=expected)
        target_port = _port(credential, 636)
        server = ldap3.Server(str(ipaddress.ip_address(ip)), port=target_port, use_ssl=True,
                             tls=tls, get_info=ldap3.NONE, connect_timeout=min(timeout, 5.0))
        # No referrals: neither scope nor credentials can escape the pinned DC.
        source = netsource.source_for(ip)  # SET-03: the operator's chosen source address (none = the OS route)
        connection = ldap3.Connection(server, user=str(credential["username"]), password=str(credential["password"]),
            authentication=ldap3.SIMPLE, auto_referrals=False, auto_range=False, read_only=True,
            receive_timeout=max(1, min(5, int(timeout))), raise_exceptions=True,
            **({"source_address": source[0]} if source else {}))
        if not connection.bind():
            raise PermissionError("LDAPS bind rad etildi.")
        bound = True
        bind_proof = evidence("ldaps_verified_bind", ip, {"tlsVerified": True, "expectedIdentity": expected, "referralsFollowed": False, "method": selection["chosen"]})
        result["checks"].append(check("AD-CONNECT", "LDAPS autentifikatsiyasi", "observed", bind_proof))
        result["checks"].append(evaluate_ldaps_verification(bind_proof))
        if not gate() or time.monotonic() >= deadline:
            return result
        root, proof, root_outcome, root_reason = _ad_root_observation(connection, ldap3, ip)
        result["checks"].append(check("AD-ROOTDSE", "AD domen/forest metama’lumoti", root_outcome, proof, root_reason))
        result["checks"].extend(evaluate_root_dse(proof))
        result["inventory"]["directory"] = root
        base_dn = credential.get("baseDn") or root.get("defaultNamingContext")
        if isinstance(base_dn, list):
            base_dn = base_dn[0] if len(base_dn) == 1 else None
        attrs, proof, outcome = None, None, "not_checked"
        if root_outcome in {"error", "permission_denied"}:
            reason = root_reason
        elif not isinstance(base_dn, str) or not base_dn.strip():
            reason = "defaultNamingContext aniqlanmadi."
        elif not gate() or time.monotonic() >= deadline:
            reason = "Audit to‘xtatilgan yoki collector vaqti tugagan."
        else:
            attrs, proof, outcome, reason = _ad_policy_observation(connection, ldap3, ip, base_dn)
        result["checks"].append(check("AD-PASSWORD-POLICY", "Domenning asosiy parol siyosati", outcome, proof, reason))
        assessed, findings = evaluate_domain_policy(ip, target_port, proof, outcome, reason)
        result["checks"].extend(assessed)
        result["findings"].extend(findings)
        if attrs is not None:
            result["inventory"]["domainPasswordPolicy"] = attrs
        if credential.get("advanced") is False:
            result["checks"].append(check("AD-ADVANCED", "AD katalogini o‘qish", "not_checked",
                reason="Hisob uchun katalog o‘qish o‘chirib qo‘yilgan (advanced=false); katalogga tayangan AD nazoratlari (AD-001…AD-032, AD-035, AD-039, AD-040, AD-042) baholanmaydi."))
        elif not isinstance(base_dn, str) or not base_dn.strip():
            result["checks"].append(check("AD-DIR-ROOT", "Katalog xizmati metama’lumoti (RootDSE)", "not_checked",
                reason="defaultNamingContext aniqlanmagani sababli katalog o‘qilmadi."))
        else:
            try:
                directory, queries = collect_directory(connection, ldap3, ip, base_dn.strip(), gate, deadline)
            except Exception as error:  # an unexpected directory answer must not erase what the bind and the policy read already proved
                directory, queries = [check("AD-DIR-ROOT", "Katalog xizmati metama’lumoti (RootDSE)", "error",
                                            reason=f"Katalogni o‘qishda kutilmagan xato ({type(error).__name__}); katalogga tayangan AD nazoratlari baholanmaydi.")], 0
            result["checks"].extend(directory)
            result["inventory"]["directoryQueries"] = queries
            result["limitations"].append("Katalog faqat shu LDAPS serverdan o‘qiladi (yo‘naltirishlarga ergashilmaydi, boshqa DC yoki trust manziliga ulanilmaydi); "
                                         "hisob ruxsati bo‘lmagan, cheklovga yetgan yoki o‘qilmagan bo‘limlar ro‘yxatda alohida ko‘rsatiladi.")
    except Exception as error:
        failure = connection_errors.classify_ldap(error)
        if failure["code"] == "unknown":
            failure["errorType"] = type(error).__name__
        outcome = "permission_denied" if failure["code"] in _ACCOUNT_CAUSES else "error"
        reason = connection_errors.reason_text(failure)
        if bound:
            reason = "Bog‘lanishdan keyin o‘qish to‘xtadi. " + reason
        result["checks"].append(check("AD-CONNECT", title, outcome, reason=reason))
    finally:
        if connection:
            try:
                connection.unbind()
            except Exception:
                pass
    result["limitations"].append("AD collector faqat katalog ma’lumotini o‘qiydi; FGPP, GPO, AD CS, LDAP imzolash va kanal bog‘lash talabi, DNS server sozlamalari va boshqa DClardagi holat baholanmagan.")
    result["connections"].append(connection_methods.entry(
        "ad", ip, credential, selection, status="connected" if bound else "failed", port=target_port, failure=failure,
        privilege=account_privilege.evaluate("ad", result["checks"], connected=bound),
        environment={"kind": "domain", "label": "Domen (Active Directory)", "note": "LDAPS orqali domen kontrolleriga ulandi."} if bound else None))
    return result


def collect_for_host(ip: str, credentials: list[dict], timeout: float = 15.0,
                     gate: Callable[[], bool] = lambda: True) -> dict:
    from .snmp import collect_snmp
    from .onvif import collect_onvif
    from .restconf_acl import collect_restconf
    combined = _result()
    handlers = {"windows": collect_windows, "ssh": collect_ssh, "ad": collect_ad, "snmp": collect_snmp,
                "onvif": lambda target, credential, limit, stop: collect_onvif(target, credential, limit, stop, extended=True),
                "restconf": collect_restconf}
    for credential in credentials:
        if not gate():
            break
        kind = _credential_kind(credential)
        scope = credential.get("scope") or credential.get("scopes") or []
        if not address_in_scope(ip, scope):
            continue
        if credential.get("domainAdmin") and kind != "ad":
            value = _unavailable("AUTH-SCOPE", "Hisob vakolati", "Domain Admin hisobi faqat AD collector uchun ishlatiladi.", "not_applicable")
        elif kind not in handlers:
            value = _unavailable("AUTH-" + kind.upper(), f"{kind or 'Noma’lum'} collector", "Ushbu autentifikatsiya collectori amalga oshirilmagan.")
        else:
            try:
                value = handlers[kind](ip, credential, timeout, gate)
            except Exception as error:
                value = _unavailable("AUTH-" + kind.upper(), f"{kind} collector", _safe_error(error, credential), "error")
        for key in ("checks", "findings", "limitations", "connections"):
            combined[key].extend(value.get(key, []))
        combined["inventory"].update(value.get("inventory", {}))
    return combined
