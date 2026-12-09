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

from .ad_policy import evaluate_domain_policy, evaluate_ldaps_verification, evaluate_root_dse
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
    return {"checks": [], "findings": [], "inventory": {}, "limitations": []}


def _unavailable(identifier: str, title: str, reason: str, outcome: str = "not_checked") -> dict:
    result = _result()
    result["checks"].append(check(identifier, title, outcome, reason=reason))
    result["limitations"].append(reason)
    return result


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
    return text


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
    $option = New-CimSessionOption -Protocol Wsman -UseSsl
    $session = New-CimSession -ComputerName ([string]$payload.ip) -Port ([int]$payload.port) -Credential $credential -SessionOption $option -OperationTimeoutSec 5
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
    @{connected=$false;errorType=$_.Exception.GetType().Name;records=$records} | ConvertTo-Json -Depth 8 -Compress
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
                result["inventory"]["category"] = "server" if computer.get("DomainRole", 0) in (2, 3, 4, 5) else "workstation"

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
        return None, "error", "CIM collector belgilangan vaqtda yakunlanmadi."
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


def collect_windows(ip: str, credential: dict, timeout: float = 15.0,
                    gate: Callable[[], bool] = lambda: True) -> dict:
    if sys.platform != "win32":
        return _unavailable("WIN-CONNECT", "Windows CIM", "Windows CIM collector faqat Windows hostda ishlaydi.")
    if credential.get("domainAdmin"):
        return _unavailable("WIN-CONNECT", "Windows CIM", "Domain Admin hisobi endpoint tekshiruvlarida ishlatilmaydi.", "not_applicable")
    if not credential.get("username") or not credential.get("password"):
        return _unavailable("WIN-CONNECT", "Windows CIM", "Windows username va password kiritilmagan.")
    if not gate():
        return _unavailable("WIN-CONNECT", "Windows CIM", "Audit to‘xtatilgan.")
    payload = {"ip": str(ipaddress.ip_address(ip)), "port": _port(credential, 5986),
               "username": str(credential["username"]), "password": str(credential["password"])}
    target_port = payload["port"]
    try:
        records, outcome, reason = _windows_process(WINDOWS_CIM_SCRIPT, payload, timeout, credential)
        if records is None:
            return _unavailable("WIN-CONNECT", "Windows CIM", reason, outcome)
        if not isinstance(records, dict) or records.get("connected") is not True:
            return _unavailable("WIN-CONNECT", "Windows CIM", "WinRM HTTPS ulanishi tasdiqlanmadi: TLS, tarmoq yoki hisob ruxsatlarini tekshiring.", "error")
        observations = records.get("records")
        if not isinstance(observations, list):
            return _unavailable("WIN-CONNECT", "Windows CIM", "CIM javobida yozuvlar ro‘yxati yo‘q.", "error")
        result = _interpret_windows_records(ip, target_port, observations)
        extended = _windows_extended_pass(ip, payload, timeout, credential, gate)
        hardening = _windows_hardening_pass(ip, payload, timeout, credential, gate)
    finally:
        payload.clear()
    for later in (extended, hardening):
        result["checks"].extend(later["checks"])
        result["inventory"].update(later["inventory"])
        result["limitations"].extend(later.get("limitations", []))
    return result


SSH_COMMANDS = (
    ("LIN-OS", "Linux OS", "cat /etc/os-release", 16384),
    ("LIN-KERNEL", "Kernel versiyasi", "uname -srmo", 4096),
    ("LIN-IDENTITY", "Hisob va guruhlar", "id", 4096),
    ("LIN-SSH", "SSHD amaldagi konfiguratsiyasi", "arkon_sshd_config=$(/usr/sbin/sshd -T 2>/dev/null) || exit $?; printf '%s\\n' \"$arkon_sshd_config\" | awk '/^(permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|challengeresponseauthentication|permitemptypasswords|maxauthtries|logingracetime|x11forwarding|allowtcpforwarding|gatewayports|usepam|clientaliveinterval|clientalivecountmax) / {print}'", 32768),
    ("LIN-SERVICES", "Faol systemd xizmatlari", "systemctl list-units --type=service --state=running --no-pager --no-legend", 65536),
    ("LIN-TIME", "Vaqt sinxronizatsiyasi", "timedatectl show -p NTPSynchronized -p NTP --no-pager", 4096),
    ("LIN-SELINUX", "SELinux holati", "getenforce", 4096),
    ("LIN-PACKAGES", "Paketlar inventari",
     "if command -v dpkg-query >/dev/null 2>&1; then "
     "LC_ALL=C dpkg-query -W -f='dpkg\\t${binary:Package}\\t${db:Status-Status}\\t${Version}\\t${source:Package}\\t${source:Version}\\n'; "
     "elif command -v rpm >/dev/null 2>&1; then "
     "LC_ALL=C rpm -qa --queryformat 'rpm\\t%{NAME}\\t%{EPOCH}\\t%{VERSION}-%{RELEASE}\\t%{SOURCERPM}\\n'; "
     "else exit 127; fi", 262144),
)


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
    try:
        import paramiko
    except ImportError:
        return _unavailable("LIN-CONNECT", "Linux SSH", "paramiko o‘rnatilmagan; SSH ichki tekshiruvlari bajarilmadi.")
    if credential.get("domainAdmin"):
        return _unavailable("LIN-CONNECT", "Linux SSH", "Domain Admin hisobi endpoint tekshiruvlarida ishlatilmaydi.", "not_applicable")
    known_hosts = credential.get("knownHostsPath")
    if not known_hosts or not Path(str(known_hosts)).is_absolute() or not Path(str(known_hosts)).is_file():
        return _unavailable("LIN-CONNECT", "Linux SSH", "Tasdiqlangan known_hosts faylining mavjud lokal to‘liq yo‘li talab qilinadi.")
    if not credential.get("username"):
        return _unavailable("LIN-CONNECT", "Linux SSH", "SSH username kiritilmagan.")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    result = _result()
    deadline = time.monotonic() + timeout
    try:
        client.load_host_keys(str(known_hosts))
        private_key = None
        if credential.get("privateKey"):
            key_errors = []
            for key_type in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
                try:
                    private_key = key_type.from_private_key(io.StringIO(str(credential["privateKey"])),
                        password=credential.get("privateKeyPassword") or credential.get("privateKeyPassphrase"))
                    break
                except (ValueError, paramiko.SSHException) as error:
                    key_errors.append(error)
            if private_key is None:
                return _unavailable("LIN-CONNECT", "Linux SSH", "Private key formati yoki paroli tasdiqlanmadi.", "error")
        if not gate():
            return _unavailable("LIN-CONNECT", "Linux SSH", "Audit to‘xtatilgan.")
        connect_timeout = min(5.0, timeout)
        target_port = _port(credential, 22)
        client.connect(hostname=str(ipaddress.ip_address(ip)), port=target_port,
                       username=str(credential["username"]), password=credential.get("password") or None,
                       pkey=private_key, allow_agent=False, look_for_keys=False,
                       timeout=connect_timeout, auth_timeout=connect_timeout, banner_timeout=connect_timeout)
        result["checks"].append(check("LIN-CONNECT", "SSH autentifikatsiyasi", "observed",
                                      evidence("ssh_verified_connection", ip, {"hostKeyVerified": True, "authenticated": True})))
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
                outcome = "observed" if exit_code == 0 and text.strip() else "not_checked"
                assessed, findings = evaluate_linux_controls(ip, target_port, identifier, proof)
                if not any(control["id"] == identifier for control in assessed):
                    result["checks"].append(check(identifier, title, outcome, proof,
                        "Buyruq/ruxsat/ma’lumot mavjud emas yoki vaqt chegarasiga yetdi." if outcome == "not_checked" else ""))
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
    except paramiko.AuthenticationException:
        return _unavailable("LIN-CONNECT", "Linux SSH", "SSH autentifikatsiyasi rad etildi.", "permission_denied")
    except (OSError, ValueError, paramiko.SSHException) as error:
        return _unavailable("LIN-CONNECT", "Linux SSH", _safe_error(error, credential), "error")
    finally:
        client.close()
    result["limitations"].append("SSH collector faqat ko‘rsatilgan buyruqlarni tekshiradi; CVE, barcha firewall va backup holatlari tasdiqlanmagan.")
    return result


AD_ROOT_ATTRIBUTES = ["defaultNamingContext", "rootDomainNamingContext", "dnsHostName", "domainFunctionality", "forestFunctionality"]
AD_ROOT_LEVELS = ["domainFunctionality", "forestFunctionality"]
AD_POLICY_ATTRIBUTES = ["minPwdLength", "pwdProperties", "maxPwdAge", "minPwdAge", "pwdHistoryLength", "lockoutThreshold", "lockoutDuration", "objectSid"]
AD_POLICY_INTERVALS = ["maxPwdAge", "minPwdAge", "lockoutDuration"]
AD_ADVANCED_ATTRIBUTES = {
    "AD-PRIVILEGED-GROUPS": ["cn", "distinguishedName", "objectSid", "adminCount", "member;range=0-99"],
    "AD-DOMAIN-CONTROLLERS": ["cn", "distinguishedName", "dNSHostName", "operatingSystem", "operatingSystemVersion", "userAccountControl", "objectSid"],
    "AD-TRUSTS": ["cn", "distinguishedName", "trustPartner", "trustDirection", "trustType", "trustAttributes", "whenChanged"],
    "AD-ACCOUNT-METADATA": ["sAMAccountName", "distinguishedName", "userAccountControl", "lastLogonTimestamp", "pwdLastSet", "whenCreated", "adminCount", "objectSid"],
}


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


def _sid_filter(sid: str) -> str:
    parts = sid.split("-")
    if len(parts) < 4 or parts[0] != "S":
        raise ValueError("SID noto‘g‘ri.")
    revision, authority = int(parts[1]), int(parts[2])
    subs = [int(part) for part in parts[3:]]
    if len(subs) > 15:
        raise ValueError("SID noto‘g‘ri.")
    blob = bytes((revision, len(subs))) + authority.to_bytes(6, "big") + b"".join(part.to_bytes(4, "little") for part in subs)
    return "".join(f"\\{byte:02x}" for byte in blob)


def _filetime(value):
    value = _scalar(value)
    if isinstance(value, datetime):
        return value.replace(tzinfo=value.tzinfo or timezone.utc).astimezone(timezone.utc)
    try:
        number = int(value)
        if number <= 0:
            return None
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=number // 10)
    except (ValueError, TypeError, OverflowError):
        try:
            result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            return result.replace(tzinfo=result.tzinfo or timezone.utc).astimezone(timezone.utc)
        except (ValueError, TypeError):
            return None


def _ad_advanced(connection, ldap3, ip: str, base_dn: str, domain_sid: str | None,
                 gate: Callable[[], bool], deadline: float) -> dict:
    result = _result()
    if not isinstance(domain_sid, str) or not re.fullmatch(r"S-\d+(?:-\d+){2,15}", domain_sid):
        domain_sid = None
    builtin_sids = [f"S-1-5-32-{rid}" for rid in (544, 548, 549, 550, 551)]
    sids = builtin_sids + ([f"{domain_sid}-{rid}" for rid in (512, 518, 519, 520)] if domain_sid else [])
    sid_conditions = "".join(f"(objectSid={_sid_filter(sid)})" for sid in sids)
    queries = (
        ("AD-PRIVILEGED-GROUPS", "Imtiyozli/protected guruhlar va a’zolik", f"(&(objectClass=group)(|(adminCount=1){sid_conditions}))"),
        ("AD-DOMAIN-CONTROLLERS", "Domen controller obyektlari", "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))"),
        ("AD-TRUSTS", "Domen trust obyektlari", "(objectClass=trustedDomain)"),
        ("AD-ACCOUNT-METADATA", "Hisob flaglari va faollik nomzodlari", "(&(objectCategory=person)(objectClass=user))"),
    )
    total = 0
    total_members = 0
    for identifier, title, query in queries:
        rows, cookie, pages, truncated, referrals_ignored = [], None, 0, False, False
        previous_cookies = set()
        error_reason = None
        error_outcome = "not_checked"
        row_limit = min(250, 1000 - total)
        if row_limit <= 0 or not gate() or time.monotonic() >= deadline:
            result["checks"].append(check(identifier, title, "not_checked", reason="AD advanced umumiy 1000 yozuv yoki vaqt chegarasiga yetdi."))
            continue
        try:
            while len(rows) < row_limit and pages < 3:
                if not gate() or time.monotonic() >= deadline:
                    truncated = True
                    break
                pages += 1
                size = min(100, row_limit - len(rows))
                connection.search(base_dn, query, search_scope=ldap3.SUBTREE,
                    dereference_aliases=ldap3.DEREF_NEVER, attributes=AD_ADVANCED_ATTRIBUTES[identifier],
                    paged_size=size, paged_cookie=cookie, size_limit=row_limit,
                    time_limit=max(1, min(3, int(deadline - time.monotonic()))))
                response = connection.response or []
                entries = [entry for entry in response if entry.get("type", "searchResEntry") == "searchResEntry"]
                referrals_ignored |= any(entry.get("type") == "searchResRef" for entry in response)
                for entry in entries[:size]:
                    attrs = _ldap_attributes(entry.get("attributes", {}), AD_ADVANCED_ATTRIBUTES[identifier])
                    if entry.get("dn"):
                        attrs["distinguishedName"] = clean_text(entry["dn"], 2048)
                    if identifier == "AD-PRIVILEGED-GROUPS":
                        members, member_truncated = [], False
                        member_truncated |= any(isinstance(value, list) and len(value) > 100 for key, value in entry.get("attributes", {}).items()
                                                if key.split(";", 1)[0].lower() == "member")
                        for name in list(attrs):
                            if name.split(";", 1)[0].lower() == "member":
                                values = attrs.pop(name)
                                values = values if isinstance(values, list) else [values]
                                allowed = max(0, min(100, 1000 - total_members))
                                members.extend(values[:allowed])
                                total_members += min(len(values), allowed)
                                member_truncated |= len(values) > allowed or (";range=" in name.lower() and not name.endswith("-*"))
                        attrs["members"] = members
                        attrs["membershipTruncated"] = member_truncated
                        attrs["membershipExpandedRecursively"] = False
                        attrs["classification"] = "known_privileged_sid" if _scalar(attrs.get("objectSid")) in sids else "protected_flag_candidate"
                        attrs["approvedMembershipBaselineApplied"] = False
                        truncated |= member_truncated
                    if identifier == "AD-ACCOUNT-METADATA":
                        raw_flags = _scalar(attrs.get("userAccountControl"))
                        try:
                            flags = int(raw_flags)
                        except (ValueError, TypeError):
                            flags = None
                        if flags is not None:
                            attrs["flags"] = {"disabled": bool(flags & 2), "passwordNotRequired": bool(flags & 32),
                                "passwordNeverExpires": bool(flags & 65536), "unconstrainedDelegation": bool(flags & 524288),
                                "kerberosPreauthNotRequired": bool(flags & 4194304)}
                        logon = _filetime(attrs.get("lastLogonTimestamp"))
                        if logon:
                            days = (datetime.now(timezone.utc) - logon).days
                            attrs["lastLogonTimestampUtc"] = logon.isoformat()
                            attrs["daysSinceReplicatedLogonTimestamp"] = days
                            attrs["inactiveCandidate"] = days >= 90
                        else:
                            attrs["inactiveCandidate"] = None
                        attrs["inactivityThresholdDays"] = 90
                        attrs["manualValidationRequired"] = True
                    rows.append(attrs)
                total += min(len(entries), size)
                truncated |= len(entries) > size
                ldap_result = connection.result or {}
                if ldap_result.get("result", 0) not in (0,):
                    truncated = True
                cookie = ldap_result.get("controls", {}).get("1.2.840.113556.1.4.319", {}).get("value", {}).get("cookie")
                if not cookie:
                    break
                cookie_key = bytes(cookie) if isinstance(cookie, (bytes, bytearray)) else str(cookie)
                if cookie_key in previous_cookies:
                    truncated = True
                    break
                previous_cookies.add(cookie_key)
            truncated |= bool(cookie) or referrals_ignored or len(rows) >= row_limit
        except Exception as error:
            # Module errors do not cancel the other advanced modules.
            error_reason = f"AD metadata so‘rovi cheklangan ({type(error).__name__})."
            error_outcome = "permission_denied" if "InsufficientAccess" in type(error).__name__ else "error"
            truncated = True
        proof = evidence("ldaps_advanced_read_only", ip, {"queryId": identifier, "baseDn": base_dn,
            "filter": query, "attributes": AD_ADVANCED_ATTRIBUTES[identifier], "records": rows,
            "rowLimit": row_limit, "globalRowLimit": 1000, "pageCount": pages, "truncated": truncated,
            "referralsFollowed": False, "aliasesDereferenced": False, "automaticRangeExpansion": False})
        result["checks"].append(check(identifier, title, "observed" if rows or not error_reason else error_outcome, proof,
            error_reason or "Metadata kuzatuvi; tasdiqlangan baseline bilan avtomatik moslik baholanmadi."))
        result["inventory"][identifier] = rows
        if truncated:
            result["checks"].append(check(identifier + "-COVERAGE", title + " qamrovi", "not_checked",
                reason=error_reason or "Natija qisman: yozuv/a’zolik/vaqt chegarasi yoki referral mavjud. To‘liq inventar deb olinmaydi."))
    result["limitations"].extend([
        "Advanced AD so‘rovlari shu LDAPS serverda cheklangan; boshqa DC/trust manzillariga ulanish yo‘q.",
        "Guruh a’zoligi recursive kengaytirilmaydi; approved baseline bo‘lmagani uchun administratorlar ortiqcha deb belgilanmaydi.",
        "adminCount=1 joriy imtiyozni mustaqil isbotlamaydi; lastLogonTimestamp replikatsiyasi kechikishi mumkin, inactiveCandidate qo‘lda tasdiqlanadi.",
    ])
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
    try:
        import ldap3
    except ImportError:
        return _unavailable("AD-CONNECT", "AD LDAPS", "ldap3 o‘rnatilmagan; Active Directory ichki tekshiruvlari bajarilmadi.")
    if not address_in_scope(ip, credential.get("scope") or credential.get("scopes") or []):
        return _unavailable("AD-CONNECT", "AD LDAPS", "AD hisobi target scope uchun ruxsat bermaydi.", "not_applicable")
    if not credential.get("username") or not credential.get("password"):
        return _unavailable("AD-CONNECT", "AD LDAPS", "LDAPS username va password kiritilmagan.")
    expected = credential.get("expectedHostname") or ip
    if not isinstance(expected, str) or any(value in expected for value in ("*", "/", "\r", "\n", "\x00")):
        return _unavailable("AD-CONNECT", "AD LDAPS", "TLS uchun expectedHostname noto‘g‘ri.")
    ca_file = credential.get("caFile") or credential.get("caCertPath")
    connection = None
    result = _result()
    deadline = time.monotonic() + max(1, min(60, timeout))
    if not gate():
        return _unavailable("AD-CONNECT", "AD LDAPS", "Audit to‘xtatilgan.")
    try:
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT,
                        ca_certs_file=ca_file, valid_names=[expected], sni=expected)
        target_port = _port(credential, 636)
        server = ldap3.Server(str(ipaddress.ip_address(ip)), port=target_port, use_ssl=True,
                             tls=tls, get_info=ldap3.NONE, connect_timeout=min(timeout, 5.0))
        # No referrals: neither scope nor credentials can escape the pinned DC.
        connection = ldap3.Connection(server, user=str(credential["username"]), password=str(credential["password"]),
            authentication=ldap3.SIMPLE, auto_referrals=False, auto_range=False, read_only=True,
            receive_timeout=max(1, min(5, int(timeout))), raise_exceptions=True)
        if not connection.bind():
            raise PermissionError("LDAPS bind rad etildi.")
        bind_proof = evidence("ldaps_verified_bind", ip, {"tlsVerified": True, "expectedIdentity": expected, "referralsFollowed": False})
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
            if credential.get("domainAdmin") is True or credential.get("advanced") is True:
                advanced = _ad_advanced(connection, ldap3, ip, base_dn, _scalar(attrs.get("objectSid")), gate, deadline)
                for key in ("checks", "findings", "limitations"):
                    result[key].extend(advanced[key])
                result["inventory"].update(advanced["inventory"])
            else:
                result["checks"].append(check("AD-ADVANCED", "AD advanced metadata", "not_checked",
                    reason="Hisob uchun advanced rejim yoqilmagan. Domain Admin ixtiyoriy; delegatsiya qilingan hisobda advanced=true bilan ishlashi mumkin."))
    except Exception as error:
        name = type(error).__name__
        outcome = "permission_denied" if isinstance(error, PermissionError) or "InvalidCredentials" in name or "InsufficientAccess" in name else "error"
        result["checks"].append(check("AD-CONNECT", "AD LDAPS", outcome, reason=f"LDAPS tekshiruvi cheklangan ({name}); TLS, hisob va ruxsatlarni tekshiring."))
    finally:
        if connection:
            try:
                connection.unbind()
            except Exception:
                pass
    result["limitations"].append("AD collector metadata asosida ishlaydi; FGPP, trust konfiguratsiyasi, replication, GPO va AD CS to‘liq baholanmagan.")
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
        for key in ("checks", "findings", "limitations"):
            combined[key].extend(value.get(key, []))
        combined["inventory"].update(value.get("inventory", {}))
    return combined
