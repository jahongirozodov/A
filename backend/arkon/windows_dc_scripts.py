"""The constant, read-only PowerShell script of the domain-controller registry pass (AD-033, AD-034, AD-036, AD-037, AD-044).

It runs only against a machine the first Windows pass reported as a domain controller (``Win32_ComputerSystem.DomainRole`` 4 or 5) and reads a fixed table
of ``HKLM`` values with ``StdRegProv`` ``GetDWORDValue`` and ``GetStringValue`` only. The table is the allow-list: the script refuses any other key or hive and
any other method, there is no write method in it, and nothing is read from ``SAM``, ``SECURITY`` or any user hive (so no hash, secret or key). Credentials
and target arrive as JSON on stdin, never in the arguments. The WIN-SETTINGS pass (``windows_hardening_scripts``) is already close to the 32767 character
limit of one ``-EncodedCommand``, which is why this pass is a separate process with its own failure domain.

The values are *evidence of what the registry holds*. The Netlogon, NTDS and NTLM values below are the places the documented Group Policy settings write to; a
value that is not set means the documented default of the installed Windows build applies, which this pass does not know, so "not set" is never a pass.
"""
from __future__ import annotations

from .windows_hardening_scripts import DWORD, STRING, _CONNECT, _FINISH, _LIMITS, _PRELUDE

_NETLOGON = r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"
_NTDS = r"SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
_LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
_MSV1_0 = _LSA + r"\MSV1_0"
_PRINTERS = r"SOFTWARE\Policies\Microsoft\Windows NT\Printers"
_POINT_AND_PRINT = _PRINTERS + r"\PointAndPrint"

# id -> (HKLM key, value name, REG_DWORD or REG_SZ). The script is generated from this table; nothing else is ever read.
DC_SETTINGS = {
    "dc.fullSecureChannel": (_NETLOGON, "FullSecureChannelProtection", DWORD),
    "dc.restrictNtlmInDomain": (_NETLOGON, "RestrictNTLMInDomain", DWORD),
    "dc.sysvolPath": (_NETLOGON, "SysVol", STRING),
    "dc.ldapSigning": (_NTDS, "LDAPServerIntegrity", DWORD),
    "dc.ldapChannelBinding": (_NTDS, "LdapEnforceChannelBinding", DWORD),
    "dc.ntdsDatabase": (_NTDS, "DSA Database file", STRING),
    "dc.ntdsLogs": (_NTDS, "Database log files path", STRING),
    "dc.dsrmLogon": (_LSA, "DsrmAdminLogonBehavior", DWORD),
    "ntlm.restrictSending": (_MSV1_0, "RestrictSendingNTLMTraffic", DWORD),
    "ntlm.restrictReceiving": (_MSV1_0, "RestrictReceivingNTLMTraffic", DWORD),
    "ntlm.auditReceiving": (_MSV1_0, "AuditReceivingNTLMTraffic", DWORD),
    "print.noWarning": (_POINT_AND_PRINT, "NoWarningNoElevationOnInstall", DWORD),
    "print.updatePrompt": (_POINT_AND_PRINT, "UpdatePromptSettings", DWORD),
    "print.restrictDrivers": (_POINT_AND_PRINT, "RestrictDriverInstallationToAdministrators", DWORD),
    "print.remoteRpc": (_PRINTERS, "RegisterSpoolerRemoteRpcEndPoint", DWORD),
}
DC_KEYS = ("dcSettings",)
DC_TITLES = {"dcSettings": "Domen kontrolleri xavfsizlik sozlamalari (reyestr)"}
DC_ROLES = (4, 5)  # Win32_ComputerSystem.DomainRole: backup and primary domain controller

_LINES = "\n".join(f"'{name}|{key}|{value}|{kind}'" for name, (key, value, kind) in DC_SETTINGS.items())
_TABLE = r'''$settingLines = @(
''' + _LINES + r'''
)
$allowedKeys = @($settingLines | ForEach-Object { $_.Split('|')[1] })
function Read-Registry($method, $subKey, $name) {
    if (@('GetDWORDValue','GetStringValue') -notcontains $method) {throw 'Registry method is not allowed.'}
    if ($allowedKeys -notcontains $subKey) {throw 'Registry key is not allowed.'}
    Invoke-CimMethod -CimSession $session -Namespace 'root/cimv2' -ClassName 'StdRegProv' -MethodName $method -Arguments @{hDefKey=[uint32]2147483650;sSubKeyName=$subKey;sValueName=$name} -OperationTimeoutSec 5 -ErrorAction Stop
}
function Read-Safe($method, $subKey, $name) {
    try { Read-Registry $method $subKey $name } catch {
        $denied = ($_.Exception.StatusCode -eq 2) -or ($_.Exception.HResult -eq -2147024891) -or ($_.Exception.HResult -eq -2147217405)
        @{ReturnValue=$(if ($denied) {5} else {-1})}
    }
}
function Collect-DcSettings($key) {
    if (Test-Deadline) {return}
    try {
        $rows = New-Object System.Collections.Generic.List[object]
        $truncated = $false
        foreach ($line in $settingLines) {
            if (Test-Deadline) {$truncated = $true; break}
            $part = $line.Split('|')
            $method = if ($part[3] -eq 'S') {'GetStringValue'} else {'GetDWORDValue'}
            $value = Read-Safe $method $part[1] $part[2]
            $rows.Add(@{Id=$part[0];Result=$value.ReturnValue;Value=$(if ($part[3] -eq 'S') {$value.sValue} else {$value.uValue})})
        }
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$truncated})
    } catch { Add-Failure $key $_ }
}
'''
_STEPS = "    Collect-DcSettings 'dcSettings'\n"

WINDOWS_DC_SCRIPT = _LIMITS + _PRELUDE + _TABLE + _CONNECT + _STEPS + _FINISH
