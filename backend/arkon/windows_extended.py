"""Second read-only Windows pass: installed programs, RDP, local administrators, share permissions, security products, logons.

The first pass (``collectors.WINDOWS_CIM_SCRIPT``) is already close to the size a single ``-EncodedCommand`` can carry, so
the records of TZ section 9 that need more queries come from this constant script, run in its own process with the same
stdin protocol (credentials and target as JSON on stdin, never in the arguments). It only reads:

* ``StdRegProv`` ``EnumKey``, ``GetStringValue`` and ``GetDWORDValue`` on a fixed allow-list of ``HKLM`` keys (the two
  ``Uninstall`` hives and the Terminal Server keys). ``Win32_Product`` is never used: it can start an MSI repair.
* ``Get-CimInstance`` of ``Win32_Group`` and its ``Win32_GroupUser`` members (the Administrators group by its well known SID),
  ``Win32_LogicalShareSecuritySetting`` with its ``GetSecurityDescriptor`` method (read-only), ``AntiVirusProduct`` of Windows
  Security Center and ``Win32_NetworkLoginProfile``.

Nothing is installed, started, stopped or changed, and no secret (password hash, key, recovery material) is read.
Each answer becomes a raw ``WIN-*`` check whose evidence keeps the rows; the controls WIN-04, WIN-11, WIN-15, WIN-17 and
the others are judged from those stored checks (``windows_controls``), never from this module.
"""
from __future__ import annotations

import re

from .network import check, clean_text, evidence

ROW_LIMIT = 2000
EXTENDED_TITLES = {
    "software": "O‘rnatilgan dasturlar (reyestr)",
    "rdp": "Masofaviy ish stoli (RDP) sozlamalari",
    "localAdmins": "Lokal administratorlar guruhi a’zolari",
    "shareAcl": "Ulashuvlarning ruxsat ro‘yxati",
    "antivirus": "Windows Security Center himoya mahsulotlari",
    "loginProfiles": "Lokal hisoblarning kirish ma’lumoti",
}

# Constant script. JSON credentials/target arrive over stdin, never in process arguments or interpolated PowerShell.
# Registry reads use StdRegProv Get*/EnumKey on the allow-listed keys only; no mutation cmdlet or method is present.
WINDOWS_EXTENDED_SCRIPT = f"$rowLimit = {ROW_LIMIT}\n" + r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
$payload = [Console]::In.ReadToEnd() | ConvertFrom-Json
$session = $null
$records = New-Object System.Collections.Generic.List[object]
$deadline = [DateTime]::UtcNow.AddSeconds([Math]::Max(3, [double]$payload.budgetSeconds))
function Add-Failure($key, $e) {
    $code = [int]$e.Exception.StatusCode
    $status = if (($code -eq 2) -or ($e.Exception.HResult -eq -2147024891) -or ($e.Exception.HResult -eq -2147217405)) {'permission_denied'} elseif (@(3,5,6) -contains $code) {'not_present'} else {'error'}
    $records.Add(@{key=$key;status=$status;errorType=$e.Exception.GetType().Name})
}
function Collect-Rows($key, $namespace, $class, $properties) {
    try {
        $rows = @(Get-CimInstance -CimSession $session -Namespace $namespace -ClassName $class -Property $properties -OperationTimeoutSec 5 -ErrorAction Stop | Select-Object -First ($rowLimit + 1) -Property $properties)
        $truncated = $rows.Count -gt $rowLimit
        if ($truncated) {$rows = @($rows | Select-Object -First $rowLimit)}
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$truncated})
    } catch { Add-Failure $key $_ }
}
function Read-Registry($method, $subKey, $name) {
    if (@('GetDWORDValue','GetStringValue','EnumKey') -notcontains $method) {throw 'Registry method is not allowed.'}
    if ($subKey -notmatch '^(SOFTWARE\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Uninstall(\\|$)|SYSTEM\\CurrentControlSet\\Control\\Terminal Server(\\|$)|SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services$)') {throw 'Registry key is not allowed.'}
    $arguments = @{hDefKey=[uint32]2147483650;sSubKeyName=$subKey}
    if ($name) {$arguments.sValueName = $name}
    Invoke-CimMethod -CimSession $session -Namespace 'root/cimv2' -ClassName 'StdRegProv' -MethodName $method -Arguments $arguments -OperationTimeoutSec 5 -ErrorAction Stop
}
function Collect-Rdp($key) {
    try {
        $local = 'SYSTEM\CurrentControlSet\Control\Terminal Server'
        $tcp = $local + '\WinStations\RDP-Tcp'
        $policy = 'SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($item in @(@('Local',$local,'fDenyTSConnections'),@('Local',$tcp,'UserAuthentication'),@('Local',$tcp,'SecurityLayer'),@('Local',$tcp,'MinEncryptionLevel'),@('Local',$tcp,'PortNumber'),@('Policy',$policy,'fDenyTSConnections'),@('Policy',$policy,'UserAuthentication'),@('Policy',$policy,'SecurityLayer'),@('Policy',$policy,'MinEncryptionLevel'))) {
            $value = Read-Registry 'GetDWORDValue' $item[1] $item[2]
            $rows.Add(@{Source=$item[0];Name=$item[2];Result=$value.ReturnValue;Value=$value.uValue})
        }
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$false})
    } catch { Add-Failure $key $_ }
}
function Collect-LocalAdmins($key) {
    try {
        $groups = @(Get-CimInstance -CimSession $session -Namespace 'root/cimv2' -ClassName 'Win32_Group' -Filter "LocalAccount=True AND SID='S-1-5-32-544'" -OperationTimeoutSec 5 -ErrorAction Stop)
        $members = @()
        if ($groups.Count -eq 1) {$members = @(Get-CimAssociatedInstance -CimSession $session -InputObject $groups[0] -Association 'Win32_GroupUser' -OperationTimeoutSec 5 -ErrorAction Stop | Select-Object -First ($rowLimit + 1))}
        $truncated = $members.Count -gt $rowLimit
        $rows = @($members | Select-Object -First $rowLimit | ForEach-Object {@{Name=[string]$_.Name;Domain=[string]$_.Domain;SID=[string]$_.SID;Class=[string]$_.CimClass.CimClassName;Disabled=$_.Disabled}})
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$truncated;groups=$groups.Count})
    } catch { Add-Failure $key $_ }
}
function Collect-ShareAcl($key) {
    try {
        $settings = @(Get-CimInstance -CimSession $session -Namespace 'root/cimv2' -ClassName 'Win32_LogicalShareSecuritySetting' -Property 'Name' -OperationTimeoutSec 5 -ErrorAction Stop)
        $rows = New-Object System.Collections.Generic.List[object]
        $truncated = $false
        $errors = 0
        foreach ($setting in $settings) {
            if ($rows.Count -ge 200 -or [DateTime]::UtcNow -gt $deadline) {$truncated = $true; break}
            try {
                $result = Invoke-CimMethod -CimSession $session -InputObject $setting -MethodName 'GetSecurityDescriptor' -OperationTimeoutSec 5 -ErrorAction Stop
                $dacl = $result.Descriptor.DACL
                $aces = @($dacl | Select-Object -First 100 | ForEach-Object {@{Sid=[string]$_.Trustee.SIDString;Name=[string]$_.Trustee.Name;Domain=[string]$_.Trustee.Domain;Mask=[uint32]$_.AccessMask;Type=[int]$_.AceType}})
                $rows.Add(@{Share=[string]$setting.Name;Result=$result.ReturnValue;Aces=$aces;AceCount=$(if ($null -eq $dacl) {-1} else {@($dacl).Count})})
            } catch { $errors++ }
        }
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$truncated;readErrors=$errors})
    } catch { Add-Failure $key $_ }
}
function Collect-Software($key) {
    try {
        $rows = New-Object System.Collections.Generic.List[object]
        $truncated = $false
        $errors = 0
        $hives = 0
        foreach ($hive in @(@('64','SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'),@('32','SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'))) {
            $names = Read-Registry 'EnumKey' $hive[1] $null
            if ($names.ReturnValue -eq 5) {$records.Add(@{key=$key;status='permission_denied'}); return}
            if ($names.ReturnValue -eq 2) {continue}
            if ($names.ReturnValue -ne 0) {$errors++; continue}
            $hives++
            foreach ($sub in @($names.sNames | Where-Object {$_})) {
                if ($rows.Count -ge $rowLimit -or [DateTime]::UtcNow -gt $deadline) {$truncated = $true; break}
                $path = $hive[1] + '\' + $sub
                $name = Read-Registry 'GetStringValue' $path 'DisplayName'
                if ($name.ReturnValue -eq 2 -or ($name.ReturnValue -eq 0 -and -not $name.sValue)) {continue}
                if ($name.ReturnValue -ne 0) {$errors++; continue}
                $version = Read-Registry 'GetStringValue' $path 'DisplayVersion'
                $publisher = Read-Registry 'GetStringValue' $path 'Publisher'
                $rows.Add(@{Hive=$hive[0];Key=[string]$sub;DisplayName=$name.sValue;DisplayVersion=$version.sValue;Publisher=$publisher.sValue})
            }
        }
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$truncated;readErrors=$errors;hivesRead=$hives})
    } catch { Add-Failure $key $_ }
}
try {
    $secure = ConvertTo-SecureString -String ([string]$payload.password) -AsPlainText -Force
    $credential = [System.Management.Automation.PSCredential]::new([string]$payload.username, $secure)
    $authentication = [string]$payload.authentication
    if (@('Kerberos','Negotiate','NtlmDomain') -notcontains $authentication) {throw 'Authentication method is not allowed.'}
    $option = New-CimSessionOption -Protocol Wsman -UseSsl
    $session = New-CimSession -ComputerName ([string]$payload.ip) -Port ([int]$payload.port) -Credential $credential -Authentication $authentication -SessionOption $option -OperationTimeoutSec 5
    Collect-Rdp 'rdp'
    Collect-LocalAdmins 'localAdmins'
    Collect-ShareAcl 'shareAcl'
    Collect-Rows 'antivirus' 'root/SecurityCenter2' 'AntiVirusProduct' @('displayName','productState','timestamp')
    Collect-Rows 'loginProfiles' 'root/cimv2' 'Win32_NetworkLoginProfile' @('Name','LastLogon','NumberOfLogons')
    Collect-Software 'software'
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

_SID = re.compile(r"S-1-[0-9]{1,10}(?:-[0-9]{1,10}){0,15}")
_RDP_ROWS = {("Local", "fDenyTSConnections"), ("Local", "UserAuthentication"), ("Local", "SecurityLayer"),
             ("Local", "MinEncryptionLevel"), ("Local", "PortNumber"), ("Policy", "fDenyTSConnections"),
             ("Policy", "UserAuthentication"), ("Policy", "SecurityLayer"), ("Policy", "MinEncryptionLevel")}
_MEMBER_CLASSES = {"Win32_UserAccount", "Win32_Group", "Win32_SystemAccount"}


def _int(value):
    return value if type(value) is int else None


def _text(value, limit):
    if not isinstance(value, str):
        return None
    cleaned = clean_text(value, limit + 1)
    return cleaned if cleaned and len(cleaned) <= limit and cleaned == value.strip() and "�" not in cleaned else None


def _optional_text(value, limit):
    return None if value is None else _text(value, limit)


def _software_row(row):
    name, key = _text(row.get("DisplayName"), 256), _text(row.get("Key"), 256)
    version, publisher = _optional_text(row.get("DisplayVersion"), 128), _optional_text(row.get("Publisher"), 256)
    if (row.get("Hive") not in ("64", "32") or not name or not key
            or (row.get("DisplayVersion") not in (None, "") and version is None)
            or (row.get("Publisher") not in (None, "") and publisher is None)):
        return None
    return {"Hive": row["Hive"], "Key": key, "DisplayName": name, "DisplayVersion": version, "Publisher": publisher}


def _rdp_row(row):
    result, value = _int(row.get("Result")), row.get("Value")
    source, name = row.get("Source"), row.get("Name")
    if (not isinstance(source, str) or not isinstance(name, str) or (source, name) not in _RDP_ROWS
            or result is None or not -1 <= result <= 0xFFFF):
        return None
    if result == 0 and (type(value) is not int or not 0 <= value <= 0xFFFFFFFF):
        return None
    return {"Source": row["Source"], "Name": row["Name"], "Result": result, "Value": value if result == 0 else None}


def _member_row(row):
    name, domain, sid = _text(row.get("Name"), 256), row.get("Domain"), row.get("SID")
    domain = _text(domain, 256) if isinstance(domain, str) and domain.strip() else ""
    sid = sid if isinstance(sid, str) and (sid == "" or _SID.fullmatch(sid)) else None
    disabled, kind = row.get("Disabled"), row.get("Class")
    if (not name or domain is None or sid is None or not isinstance(kind, str) or kind not in _MEMBER_CLASSES
            or not (disabled is None or type(disabled) is bool)):
        return None
    return {"Name": name, "Domain": domain, "SID": sid, "Class": kind, "Disabled": disabled}


def _ace_row(row):
    sid, mask, kind = row.get("Sid"), row.get("Mask"), row.get("Type")
    if not isinstance(sid, str) or not _SID.fullmatch(sid) or type(mask) is not int or not 0 <= mask <= 0xFFFFFFFF \
            or type(kind) is not int or not 0 <= kind <= 255:
        return None
    return {"Sid": sid, "Name": _text(row.get("Name"), 256) or "", "Domain": _text(row.get("Domain"), 256) or "",
            "Mask": mask, "Type": kind}


def _share_row(row):
    share, result, count, aces = _text(row.get("Share"), 256), _int(row.get("Result")), _int(row.get("AceCount")), row.get("Aces")
    if not share or result is None or count is None or not isinstance(aces, list) or len(aces) > 100 or count < -1:
        return None
    cleaned = [_ace_row(item) if isinstance(item, dict) else None for item in aces]
    if any(item is None for item in cleaned):
        return None
    return {"Share": share, "Result": result, "Aces": cleaned, "AceCount": count}


def _antivirus_row(row):
    name, state, stamp = _text(row.get("displayName"), 256), _int(row.get("productState")), _optional_text(row.get("timestamp"), 64)
    if not name or state is None or not 0 <= state <= 0xFFFFFF or (row.get("timestamp") not in (None, "") and stamp is None):
        return None
    return {"displayName": name, "productState": state, "timestamp": stamp}


def _login_row(row):
    name, logons = _text(row.get("Name"), 256), row.get("NumberOfLogons")
    last = row.get("LastLogon")
    if not name or (last is not None and not isinstance(last, str)) or (logons is not None and (type(logons) is not int or logons < -1)):
        return None
    return {"Name": name, "LastLogon": last, "NumberOfLogons": logons}


_ROW_CLEANERS = {"software": _software_row, "rdp": _rdp_row, "localAdmins": _member_row, "shareAcl": _share_row,
                 "antivirus": _antivirus_row, "loginProfiles": _login_row}
_UNIQUE = {"software": lambda row: (row["Hive"], row["Key"].casefold()), "rdp": lambda row: (row["Source"], row["Name"]),
           "localAdmins": lambda row: (row["Domain"].casefold(), row["Name"].casefold(), row["SID"]),
           "shareAcl": lambda row: row["Share"].casefold(), "antivirus": lambda row: row["displayName"].casefold(),
           "loginProfiles": lambda row: row["Name"].casefold()}


def _observation(ip: str, key: str, record: dict):
    """(outcome, rows, evidence or None, reason). An empty reason means a complete, clean answer; the caller keeps that rule for controls."""
    status = record.get("status")
    if status == "permission_denied":
        return "permission_denied", [], None, "Ma’lumotga kirish huquqi yo‘q."
    if status == "not_present":
        return "not_checked", [], None, "Bu Windows tizimida kerakli CIM sinfi yoki nom maydoni mavjud emas."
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
    for extra in ("readErrors", "hivesRead", "groups"):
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


def interpret_extended_records(ip: str, records: list) -> dict:
    """Raw ``WIN-*`` checks of the second pass. A key that came twice gives one ``not_checked`` check, never a chosen answer."""
    checks, inventory = [], {}
    grouped: dict[str, list[dict]] = {}
    for record in records:
        key = record.get("key") if isinstance(record, dict) else None
        if isinstance(key, str) and key in EXTENDED_TITLES:
            grouped.setdefault(key, []).append(record)
    for key, items in grouped.items():
        identifier, title = "WIN-" + key.upper(), EXTENDED_TITLES[key]
        if len(items) > 1:
            proof = evidence("winrm_https_cim", ip, {"query": key, "recordCount": len(items)})
            checks.append(check(identifier, title, "not_checked", proof, "CIM klassi natijasi takrorlangan, yagona kuzatuv tasdiqlanmadi."))
            continue
        outcome, rows, proof, reason = _observation(ip, key, items[0])
        checks.append(check(identifier, title, outcome, proof, reason))
        if outcome == "observed":
            inventory[key + "Count"] = len(rows)
    return {"checks": checks, "inventory": inventory}
