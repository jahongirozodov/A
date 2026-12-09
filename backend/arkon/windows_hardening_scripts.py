"""Constant read-only PowerShell scripts and fixed registry tables of the Windows hardening passes (WIN-18 ... WIN-33).

Two scripts, each small enough for one ``-EncodedCommand`` (the Windows command line limit is 32767 characters):

``WINDOWS_SETTINGS_SCRIPT``  ``StdRegProv`` ``GetDWORDValue``, ``GetStringValue``, ``GetExpandedStringValue``, ``EnumKey`` and ``EnumValues`` on the
                             fixed ``HKLM`` keys of ``SETTINGS`` (plus the four Run keys and the SCHANNEL protocol keys) and the screen-saver keys of
                             the loaded user hives (``HKU``, a SID that matches ``S-1-5-21-...``); ``Win32_StartupCommand``,
                             ``Win32_NTEventlogFile`` (the Security log's size and overwrite policy; events are never read),
                             ``Win32_NetworkAdapterConfiguration`` and ``Win32_ShadowCopy`` (existence and time only).
``WINDOWS_CLASSES_SCRIPT``   ``MSFT_ScheduledTask``, ``Win32_EncryptableVolume``, ``Win32_Tpm``, ``Win32_DeviceGuard``, ``RSOP_GPO``, ``Win32_UTCTime`` and
                             ``Win32_OperatingSystem`` (system drive), plus three getter methods that report state and change nothing:
                             ``GetEncryptionMethod`` (BitLocker), ``IsEnabled`` and ``IsActivated`` (TPM). Key protectors, recovery passwords and TPM owner
                             secrets are never asked for.

Both take the credential and target as JSON on stdin (never in the arguments), use WinRM over HTTPS and only read. The registry table is the allow-list:
no other key of ``HKLM`` can be read, and an ``HKU`` key must belong to a SID the machine itself lists and match one of two fixed sub-keys.
"""
from __future__ import annotations

ROW_LIMIT = 2000
RUN_ROW_LIMIT = 500
USER_LIMIT = 10
DWORD, STRING = "D", "S"
TLS_PROTOCOLS = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1")
TLS_ROLES = ("Server", "Client")
TLS_VALUES = ("Enabled", "DisabledByDefault")
_POLICY_SYSTEM = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
_REMOVABLE = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
_DISK_CLASS = _REMOVABLE + r"\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
_W32TIME = r"SYSTEM\CurrentControlSet\Services\W32Time\Parameters"
_W32TIME_POLICY = r"SOFTWARE\Policies\Microsoft\W32time\Parameters"
_SCHANNEL = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"

# id -> (HKLM key, value name, REG_DWORD or REG_SZ). The script is generated from this table; nothing else is ever read from HKLM.
SETTINGS = {
    "usb.start": (r"SYSTEM\CurrentControlSet\Services\USBSTOR", "Start", DWORD),
    "usb.denyAll": (_REMOVABLE, "Deny_All", DWORD),
    "usb.denyRead": (_DISK_CLASS, "Deny_Read", DWORD),
    "usb.denyWrite": (_DISK_CLASS, "Deny_Write", DWORD),
    "usb.denyExecute": (_DISK_CLASS, "Deny_Execute", DWORD),
    "usb.writeProtect": (r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies", "WriteProtect", DWORD),
    "uac.enableLua": (_POLICY_SYSTEM, "EnableLUA", DWORD),
    "uac.adminPrompt": (_POLICY_SYSTEM, "ConsentPromptBehaviorAdmin", DWORD),
    "lock.inactivity": (_POLICY_SYSTEM, "InactivityTimeoutSecs", DWORD),
    "boot.secureBoot": (r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled", DWORD),
    "laps.gpoBackup": (r"SOFTWARE\Policies\Microsoft\Windows\LAPS", "BackupDirectory", DWORD),
    "laps.cspBackup": (r"SOFTWARE\Microsoft\Policies\LAPS", "BackupDirectory", DWORD),
    "laps.configBackup": (r"SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config", "BackupDirectory", DWORD),
    "laps.legacy": (r"SOFTWARE\Policies\Microsoft Services\AdmPwd", "AdmPwdEnabled", DWORD),
    "time.type": (_W32TIME, "Type", STRING),
    "time.server": (_W32TIME, "NtpServer", STRING),
    "time.policyType": (_W32TIME_POLICY, "Type", STRING),
    "time.policyServer": (_W32TIME_POLICY, "NtpServer", STRING),
    "legacy.llmnr": (r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", DWORD),
    "legacy.wpadOff": (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp", "DisableWpad", DWORD),
    "legacy.wpadService": (r"SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc", "Start", DWORD),
    "legacy.smb1Client": (r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start", DWORD),
    "legacy.lmCompat": (r"SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel", DWORD),
}
# The fixed lines are written into the script; the SCHANNEL ids are produced by the script's own loops and added to the table here.
FIXED_SETTING_LINES = [f"{name}|{key}|{value}|{kind}" for name, (key, value, kind) in SETTINGS.items()]
for _protocol in TLS_PROTOCOLS:
    for _role in TLS_ROLES:
        for _value in TLS_VALUES:
            SETTINGS[f"tls.{_protocol}.{_role}.{_value}"] = (f"{_SCHANNEL}\\{_protocol}\\{_role}", _value, DWORD)
RUN_KEYS = {
    "run64": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "runOnce64": r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "run32": r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "runOnce32": r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
}
MACHINE_KEYS = frozenset({key for key, _value, _kind in SETTINGS.values()} | set(RUN_KEYS.values()))
USER_SID = r"S-1-5-21-[0-9]+(-[0-9]+){1,4}"
USER_AREAS = {"user": r"Control Panel\Desktop", "policy": r"Software\Policies\Microsoft\Windows\Control Panel\Desktop"}
USER_VALUES = ("ScreenSaveActive", "ScreenSaveTimeOut", "ScreenSaverIsSecure")

_SETTING_LINES = "\n".join(f"'{line}'" for line in FIXED_SETTING_LINES)
_RUN_LINES = ",".join(f"'{name}|{key}'" for name, key in RUN_KEYS.items())
_LIMITS = f"$rowLimit = {ROW_LIMIT}\n$runLimit = {RUN_ROW_LIMIT}\n$userLimit = {USER_LIMIT}\n"

_PRELUDE = r'''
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
function Test-Deadline { [DateTime]::UtcNow -gt $deadline }
function ConvertTo-Number($value) { if ($null -eq $value) {$null} else {[int64]$value} }
function Collect-Rows($key, $namespace, $class, $properties, $filter) {
    if (Test-Deadline) {return}
    try {
        $arguments = @{CimSession=$session;Namespace=$namespace;ClassName=$class;Property=$properties;OperationTimeoutSec=5;ErrorAction='Stop'}
        if ($filter) {$arguments.Filter = $filter}
        $rows = @(Get-CimInstance @arguments | Select-Object -First ($rowLimit + 1) -Property $properties)
        $truncated = $rows.Count -gt $rowLimit
        if ($truncated) {$rows = @($rows | Select-Object -First $rowLimit)}
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$truncated})
    } catch { Add-Failure $key $_ }
}
'''

_REGISTRY_TABLE = r'''$settingLines = @(
''' + _SETTING_LINES + r'''
)
$runKeys = @(''' + _RUN_LINES + r''')
$schannel = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
foreach ($protocol in @('SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1')) { foreach ($role in @('Server','Client')) { foreach ($name in @('Enabled','DisabledByDefault')) {
    $settingLines += ("tls.$protocol.$role.$name|$schannel\$protocol\$role|$name|D")
} } }
$allowedKeys = @($settingLines | ForEach-Object { $_.Split('|')[1] }) + @($runKeys | ForEach-Object { $_.Split('|')[1] })
function Read-Registry($method, $hive, $subKey, $name) {
    if (@('GetDWORDValue','GetStringValue','GetExpandedStringValue','EnumKey','EnumValues') -notcontains $method) {throw 'Registry method is not allowed.'}
    $machine = ($hive -eq 2147483650) -and ($allowedKeys -contains $subKey)
    $user = ($hive -eq 2147483651) -and (($subKey -eq '') -or ($subKey -match '^S-1-5-21-[0-9]+(-[0-9]+){1,4}\\(Control Panel\\Desktop|Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop)$'))
    if (-not ($machine -or $user)) {throw 'Registry key is not allowed.'}
    $arguments = @{hDefKey=[uint32]$hive;sSubKeyName=$subKey}
    if ($name) {$arguments.sValueName = $name}
    Invoke-CimMethod -CimSession $session -Namespace 'root/cimv2' -ClassName 'StdRegProv' -MethodName $method -Arguments $arguments -OperationTimeoutSec 5 -ErrorAction Stop
}
function Read-Safe($method, $hive, $subKey, $name) {
    try { Read-Registry $method $hive $subKey $name } catch {
        $denied = ($_.Exception.StatusCode -eq 2) -or ($_.Exception.HResult -eq -2147024891) -or ($_.Exception.HResult -eq -2147217405)
        @{ReturnValue=$(if ($denied) {5} else {-1})}
    }
}
function Collect-Settings($key) {
    if (Test-Deadline) {return}
    try {
        $rows = New-Object System.Collections.Generic.List[object]
        $truncated = $false
        foreach ($line in $settingLines) {
            if (Test-Deadline) {$truncated = $true; break}
            $part = $line.Split('|')
            $method = if ($part[3] -eq 'S') {'GetStringValue'} else {'GetDWORDValue'}
            $value = Read-Safe $method 2147483650 $part[1] $part[2]
            $rows.Add(@{Id=$part[0];Result=$value.ReturnValue;Value=$(if ($part[3] -eq 'S') {$value.sValue} else {$value.uValue})})
        }
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$truncated})
    } catch { Add-Failure $key $_ }
}
function Collect-Autoruns($key) {
    if (Test-Deadline) {return}
    try {
        $rows = New-Object System.Collections.Generic.List[object]
        $truncated = $false
        $errors = 0
        foreach ($run in $runKeys) {
            $part = $run.Split('|')
            $names = Read-Safe 'EnumValues' 2147483650 $part[1] $null
            if ($names.ReturnValue -eq 2) {continue}
            if ($names.ReturnValue -eq 5) {$records.Add(@{key=$key;status='permission_denied'}); return}
            if ($names.ReturnValue -ne 0) {$errors++; continue}
            $list = @($names.sNames)
            for ($i = 0; $i -lt $list.Count; $i++) {
                if (($rows.Count -ge $runLimit) -or (Test-Deadline)) {$truncated = $true; break}
                $type = [int]$names.Types[$i]
                if (($type -ne 1) -and ($type -ne 2)) {$errors++; continue}
                $method = if ($type -eq 2) {'GetExpandedStringValue'} else {'GetStringValue'}
                $value = Read-Safe $method 2147483650 $part[1] $list[$i]
                if ($value.ReturnValue -ne 0) {$errors++; continue}
                $rows.Add(@{Source=$part[0];Name=[string]$list[$i];Type=$type;Command=[string]$value.sValue})
            }
        }
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$truncated;readErrors=$errors})
    } catch { Add-Failure $key $_ }
}
function Collect-UserSettings($key) {
    if (Test-Deadline) {return}
    try {
        $sids = Read-Safe 'EnumKey' 2147483651 '' $null
        if ($sids.ReturnValue -eq 5) {$records.Add(@{key=$key;status='permission_denied'}); return}
        if ($sids.ReturnValue -ne 0) {$records.Add(@{key=$key;status='error';errorType='RegistryResult'}); return}
        $rows = New-Object System.Collections.Generic.List[object]
        $truncated = $false
        $users = 0
        foreach ($sid in @($sids.sNames)) {
            if ($sid -notmatch '^S-1-5-21-[0-9]+(-[0-9]+){1,4}$') {continue}
            if (($users -ge $userLimit) -or (Test-Deadline)) {$truncated = $true; break}
            $users++
            foreach ($area in @(@('user','Control Panel\Desktop'),@('policy','Software\Policies\Microsoft\Windows\Control Panel\Desktop'))) {
                foreach ($name in @('ScreenSaveActive','ScreenSaveTimeOut','ScreenSaverIsSecure')) {
                    $value = Read-Safe 'GetStringValue' 2147483651 ($sid + '\' + $area[1]) $name
                    $rows.Add(@{Sid=[string]$sid;Area=$area[0];Name=$name;Result=$value.ReturnValue;Value=$value.sValue})
                }
            }
        }
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$truncated;users=$users})
    } catch { Add-Failure $key $_ }
}
'''

_CLASS_FUNCTIONS = r'''
function Invoke-Getter($instance, $method) {
    if (@('GetEncryptionMethod','IsEnabled','IsActivated') -notcontains $method) {throw 'CIM method is not allowed.'}
    try { Invoke-CimMethod -CimSession $session -InputObject $instance -MethodName $method -OperationTimeoutSec 5 -ErrorAction Stop } catch { @{ReturnValue=-1} }
}
function Collect-Tasks($key) {
    if (Test-Deadline) {return}
    try {
        $tasks = @(Get-CimInstance -CimSession $session -Namespace 'root/Microsoft/Windows/TaskScheduler' -ClassName 'MSFT_ScheduledTask' -OperationTimeoutSec 10 -ErrorAction Stop | Select-Object -First ($rowLimit + 1))
        $truncated = $tasks.Count -gt $rowLimit
        $rows = @($tasks | Select-Object -First $rowLimit | ForEach-Object {
            $actions = @($_.Actions | Where-Object {$null -ne $_})
            @{Path=[string]$_.TaskPath;Name=[string]$_.TaskName;State=[string]$_.State;UserId=[string]$_.Principal.UserId;RunLevel=[string]$_.Principal.RunLevel;ActionCount=$actions.Count;Executes=@($actions | Select-Object -First 4 | ForEach-Object {[string]$_.Execute})}
        })
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$truncated})
    } catch { Add-Failure $key $_ }
}
function Collect-BitLockerMethod($key) {
    if (Test-Deadline) {return}
    try {
        $volumes = @(Get-CimInstance -CimSession $session -Namespace 'root/cimv2/Security/MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' -OperationTimeoutSec 5 -ErrorAction Stop | Select-Object -First 64)
        $rows = @($volumes | ForEach-Object {
            $answer = Invoke-Getter $_ 'GetEncryptionMethod'
            @{DriveLetter=[string]$_.DriveLetter;Result=$answer.ReturnValue;Method=(ConvertTo-Number $answer.EncryptionMethod)}
        })
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$false})
    } catch { Add-Failure $key $_ }
}
function Collect-Tpm($key) {
    if (Test-Deadline) {return}
    try {
        $found = @(Get-CimInstance -CimSession $session -Namespace 'root/cimv2/Security/MicrosoftTpm' -ClassName 'Win32_Tpm' -OperationTimeoutSec 5 -ErrorAction Stop | Select-Object -First 2)
        $rows = @($found | ForEach-Object {
            $enabled = Invoke-Getter $_ 'IsEnabled'
            $active = Invoke-Getter $_ 'IsActivated'
            @{SpecVersion=[string]$_.SpecVersion;IsEnabled=$enabled.IsEnabled;IsEnabledResult=$enabled.ReturnValue;IsActivated=$active.IsActivated;IsActivatedResult=$active.ReturnValue}
        })
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$false})
    } catch { Add-Failure $key $_ }
}
function Collect-DeviceGuard($key) {
    if (Test-Deadline) {return}
    try {
        $found = @(Get-CimInstance -CimSession $session -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName 'Win32_DeviceGuard' -OperationTimeoutSec 5 -ErrorAction Stop | Select-Object -First 2)
        $rows = @($found | ForEach-Object {
            @{VbsStatus=(ConvertTo-Number $_.VirtualizationBasedSecurityStatus);Running=@($_.SecurityServicesRunning | ForEach-Object {ConvertTo-Number $_});Configured=@($_.SecurityServicesConfigured | ForEach-Object {ConvertTo-Number $_})}
        })
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$false})
    } catch { Add-Failure $key $_ }
}
function Collect-Gpo($key) {
    if (Test-Deadline) {return}
    try {
        $found = @(Get-CimInstance -CimSession $session -Namespace 'root/rsop/computer' -ClassName 'RSOP_GPO' -OperationTimeoutSec 5 -ErrorAction Stop | Select-Object -First ($rowLimit + 1))
        $truncated = $found.Count -gt $rowLimit
        $rows = @($found | Select-Object -First $rowLimit | ForEach-Object {
            @{Name=[string]$_.name;Guid=[string]$_.guidName;Enabled=$_.enabled;AccessDenied=$_.accessDenied;FilterAllowed=$_.filterAllowed;Version=(ConvertTo-Number $_.version)}
        })
        $records.Add(@{key=$key;status='observed';data=$rows;truncated=$truncated})
    } catch { Add-Failure $key $_ }
}
function Collect-Clock($key) {
    if (Test-Deadline) {return}
    try {
        $start = [DateTime]::UtcNow
        $row = Get-CimInstance -CimSession $session -Namespace 'root/cimv2' -ClassName 'Win32_UTCTime' -OperationTimeoutSec 5 -ErrorAction Stop | Select-Object -First 1
        $end = [DateTime]::UtcNow
        $remote = [DateTime]::new([int]$row.Year,[int]$row.Month,[int]$row.Day,[int]$row.Hour,[int]$row.Minute,[int]$row.Second,[DateTimeKind]::Utc)
        $records.Add(@{key=$key;status='observed';data=@(@{RemoteUtc=$remote.ToString('o');ProbeStartUtc=$start.ToString('o');ProbeEndUtc=$end.ToString('o')});truncated=$false})
    } catch { Add-Failure $key $_ }
}
'''

_CONNECT = r'''
try {
    $secure = ConvertTo-SecureString -String ([string]$payload.password) -AsPlainText -Force
    $credential = [System.Management.Automation.PSCredential]::new([string]$payload.username, $secure)
    $authentication = [string]$payload.authentication
    if (@('Kerberos','Negotiate','NtlmDomain') -notcontains $authentication) {throw 'Authentication method is not allowed.'}
    $option = New-CimSessionOption -Protocol Wsman -UseSsl
    $session = New-CimSession -ComputerName ([string]$payload.ip) -Port ([int]$payload.port) -Credential $credential -Authentication $authentication -SessionOption $option -OperationTimeoutSec 5
'''
_FINISH = r'''    @{connected=$true;records=$records} | ConvertTo-Json -Depth 8 -Compress
} catch {
    $message = [string]$_.Exception.Message
    if ($message.Length -gt 600) {$message = $message.Substring(0,600)}
    @{connected=$false;errorType=$_.Exception.GetType().Name;errorHResult=[int]$_.Exception.HResult;errorText=$message;records=$records} | ConvertTo-Json -Depth 8 -Compress
} finally {
    if ($session) {Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue}
    $payload = $null; $credential = $null; $secure = $null
}
'''
_SETTINGS_STEPS = r'''    Collect-Settings 'settings'
    Collect-Autoruns 'autorunKeys'
    Collect-Rows 'startupCommands' 'root/cimv2' 'Win32_StartupCommand' @('Name','Command','Location','User') $null
    Collect-UserSettings 'userSettings'
    Collect-Rows 'eventLog' 'root/cimv2' 'Win32_NTEventlogFile' @('LogfileName','MaxFileSize','OverWritePolicy','OverWriteOutDated') "LogfileName='Security'"
    Collect-Rows 'netbios' 'root/cimv2' 'Win32_NetworkAdapterConfiguration' @('Index','Description','TcpipNetbiosOptions','DHCPEnabled') 'IPEnabled=True'
    Collect-Rows 'shadowCopies' 'root/cimv2' 'Win32_ShadowCopy' @('InstallDate','VolumeName') $null
'''
_CLASS_STEPS = r'''    Collect-Clock 'clock'
    Collect-Rows 'systemDrive' 'root/cimv2' 'Win32_OperatingSystem' @('SystemDrive') $null
    Collect-BitLockerMethod 'bitlockerMethod'
    Collect-Tpm 'tpm'
    Collect-DeviceGuard 'deviceGuard'
    Collect-Gpo 'gpo'
    Collect-Tasks 'scheduledTasks'
'''

WINDOWS_SETTINGS_SCRIPT = _LIMITS + _PRELUDE + _REGISTRY_TABLE + _CONNECT + _SETTINGS_STEPS + _FINISH
WINDOWS_CLASSES_SCRIPT = _LIMITS + _PRELUDE + _CLASS_FUNCTIONS + _CONNECT + _CLASS_STEPS + _FINISH
# Keys each script answers. A key outside its script's set is ignored when the answer is read, so one script cannot stand in for the other.
SETTINGS_KEYS = frozenset({"settings", "autorunKeys", "startupCommands", "userSettings", "eventLog", "netbios", "shadowCopies"})
CLASS_KEYS = frozenset({"clock", "systemDrive", "bitlockerMethod", "tpm", "deviceGuard", "gpo", "scheduledTasks"})
