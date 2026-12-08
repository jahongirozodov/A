; Inno Setup 6.4+: ISCC /DStageDir=<payload> /DOutputDir=<output> /DAppVersion=<version> arkon_setup.iss
; PyInstaller onedir: also pass /DLayout=compiled /DAppExe=ARKON_Desktop.exe.
; Optional WebView2: verify the Microsoft x64 Evergreen Standalone Installer before
; passing /DWebView2Installer=<file> and /DWebView2Sha256=<verified-file-sha256>.
#if !Defined(StageDir)
  #error StageDir must point to an assembled or extracted application payload.
#elif Trim(StageDir) == ""
  #error StageDir must point to an assembled or extracted application payload.
#endif
#if !Defined(OutputDir)
  #error OutputDir must point to a directory for the installer output.
#elif Trim(OutputDir) == ""
  #error OutputDir must point to a directory for the installer output.
#endif
#ifndef AppVersion
  #define AppVersion "2.0.0"
#endif
#ifndef Layout
  #define Layout "portable"
#endif

#define PayloadDir AddBackslash(StringChange(StageDir, "/", "\"))
#if Pos(LowerCase(PayloadDir), LowerCase(AddBackslash(StringChange(OutputDir, "/", "\")))) == 1
  #error OutputDir must be outside StageDir.
#endif

#if Layout == "portable"
  #if !FileExists(PayloadDir + "runtime\python.exe") || !FileExists(PayloadDir + "runtime\pythonw.exe") || !FileExists(PayloadDir + "run_arkon.py") || !FileExists(PayloadDir + "index.html")
    #error StageDir is missing files required by the portable layout.
  #endif
  #define NativeExe "runtime\pythonw.exe"
  #define BrowserExe "runtime\python.exe"
  #define LaunchArguments '-X utf8 ""{app}\run_arkon.py"" '
#elif Layout == "compiled"
  #ifndef AppExe
    #error AppExe must name the PyInstaller executable at the root of StageDir.
  #endif
  #if Pos("\", AppExe) || Pos("/", AppExe) || Pos(":", AppExe) || RPos(".", AppExe) < 2 || LowerCase(ExtractFileExt(AppExe)) != "exe"
    #error AppExe must be the filename of an .exe in the root of StageDir.
  #endif
  #if !FileExists(PayloadDir + AppExe) || !FileExists(PayloadDir + "_internal\index.html")
    #error StageDir is missing the onedir executable or its _internal application payload.
  #endif
  #define NativeExe AppExe
  #define BrowserExe AppExe
  #define LaunchArguments ""
#else
  #error Layout must be portable or compiled.
#endif

#define ReleaseAppIdSuffix "7E2B30C2-7B8C-48D5-BA16-8FB6F4E105A9"
#define ReleaseAppName "ARKON Desktop Audit"
#ifdef AppIdSuffix
  #ifndef AppInstallName
    #error AppInstallName and AppIdSuffix must be supplied together for a test installer.
  #endif
  #if UpperCase(AppIdSuffix) == ReleaseAppIdSuffix || LowerCase(AppInstallName) == LowerCase(ReleaseAppName) || LowerCase(AppInstallName) == "arkon desktop"
    #error Test installers require an AppIdSuffix and AppInstallName distinct from the release.
  #endif
  #if AppInstallName == "" || AppInstallName != Trim(AppInstallName) || Copy(AppInstallName, Len(AppInstallName)) == "." || Pos("\", AppInstallName) || Pos("/", AppInstallName) || Pos(":", AppInstallName)
    #error AppInstallName must be a single Windows directory name.
  #endif
  #define DataArguments ' --data-dir ""{app}\..\' + AppInstallName + ' data""'
#else
  #ifdef AppInstallName
    #error AppInstallName and AppIdSuffix must be supplied together for a test installer.
  #endif
  #define AppIdSuffix ReleaseAppIdSuffix
  #define AppInstallName ReleaseAppName
  #define DataArguments ""
#endif
#define InstallerAppId "{{" + AppIdSuffix + "}"
#ifndef OutputBaseFilename
  #if Layout == "compiled"
    #define OutputBaseFilename "ARKON_Desktop_Compiled_Setup_" + AppVersion + "_x64"
  #else
    #define OutputBaseFilename "ARKON_Desktop_Setup_" + AppVersion + "_x64"
  #endif
#endif

#ifdef WebView2Installer
  #ifndef WebView2Sha256
    #error WebView2Sha256 is required with WebView2Installer.
  #endif
  #if !FileExists(WebView2Installer)
    #error WebView2Installer does not exist.
  #endif
  #if LowerCase(GetSHA256OfFile(WebView2Installer)) != LowerCase(WebView2Sha256)
    #error WebView2Installer SHA-256 does not match WebView2Sha256.
  #endif
  #define WebView2FileName "MicrosoftEdgeWebView2RuntimeInstallerX64.exe"
#elif Defined(WebView2Sha256)
  #error WebView2Installer is required with WebView2Sha256.
#endif

[Setup]
AppId={#InstallerAppId}
AppName={#AppInstallName}
AppVersion={#AppVersion}
DefaultDirName={localappdata}\Programs\{#AppInstallName}
DefaultGroupName={#AppInstallName}
UsePreviousGroup=no
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
RestartApplications=no
UninstallDisplayIcon={app}\{#NativeExe}

#ifdef WebView2Installer
[Tasks]
Name: "offlinewebview2"; Description: "Microsoft Edge WebView2 Runtime’ni oflayn o‘rnatish"; Check: NeedsWebView2
#endif

[Files]
#ifdef WebView2Installer
Source: "{#WebView2Installer}"; DestName: "{#WebView2FileName}"; Flags: dontcopy noencryption nocompression solidbreak
#endif
Source: "{#PayloadDir}*"; DestDir: "{app}"; Excludes: "\data,\userdata,\user-data,\user_data,\backups,\trust\*.pem,\_internal\trust\*.pem,*.sqlite*,*.db,*.db-*,*.key,*.p12,*.pfx,*.bak,*.arkbak,*.arkbackup,*.arklic,*.arkreq,MicrosoftEdgeWebView2RuntimeInstallerX64.exe"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppInstallName}"; Filename: "{app}\{#NativeExe}"; Parameters: "{#LaunchArguments}--native{#DataArguments}"; WorkingDir: "{app}"; Check: HasWebView2
Name: "{group}\{#AppInstallName} — brauzerda ochish"; Filename: "{app}\{#BrowserExe}"; Parameters: "{#LaunchArguments}--browser{#DataArguments}"; WorkingDir: "{app}"

[Run]
Filename: "{app}\{#NativeExe}"; Parameters: "{#LaunchArguments}--native{#DataArguments}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent unchecked; Description: "{#AppInstallName} dasturini ochish"; Check: HasWebView2
Filename: "{app}\{#BrowserExe}"; Parameters: "{#LaunchArguments}--browser{#DataArguments}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent unchecked; Description: "{#AppInstallName} dasturini brauzerda ochish"; Check: NeedsWebView2

; Live audit data is stored outside {app} in %LOCALAPPDATA%\ARKON.
; There is no uninstall action for that data or the shared WebView2 Runtime.

[Code]
const
  WebView2ClientKey = 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

function WebView2Registered(RootKey: Integer): Boolean;
var
  Version: String;
  PackedVersion: Int64;
begin
  Result := False;
  if RegQueryStringValue(RootKey, WebView2ClientKey, 'pv', Version) then
    if StrToVersion(Trim(Version), PackedVersion) then
      Result := PackedVersion > 0;
end;

function HasWebView2: Boolean;
begin
  Result := WebView2Registered(HKCU) or WebView2Registered(HKLM32);
end;

function NeedsWebView2: Boolean;
begin
  Result := not HasWebView2;
end;

#ifdef WebView2Installer
function InstallOfflineWebView2: Boolean;
var
  InstallerPath: String;
  ExitCode: Integer;
begin
  Result := False;
  try
    ExtractTemporaryFile('{#WebView2FileName}');
    InstallerPath := ExpandConstant('{tmp}\{#WebView2FileName}');
    if not ExecAsOriginalUser(InstallerPath, '/silent /install', ExpandConstant('{tmp}'),
      SW_HIDE, ewWaitUntilTerminated, ExitCode) then
      Log(Format('WebView2 installer could not start (system code %d).', [ExitCode]))
    else begin
      Log(Format('WebView2 installer exited with code %d.', [ExitCode]));
      Result := (ExitCode = 0) and HasWebView2;
      if (ExitCode = 0) and not Result then
        Log('WebView2 Runtime registration was not found after installation.');
    end;
  except
    Log('WebView2 installer error: ' + GetExceptionMessage);
  end;
end;
#endif

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if FileExists(ExpandConstant('{app}\Auditor.Desktop.Host.exe')) or
     FileExists(ExpandConstant('{app}\Auditor.Desktop.Host.dll')) then begin
    Result := 'Tanlangan jildda ARKON Desktop’ning boshqa nashri bor. ARKON Desktop Audit uchun boshqa jildni tanlang.';
    Exit;
  end;
#ifdef WebView2Installer
  if NeedsWebView2 and WizardIsTaskSelected('offlinewebview2') then
    if not InstallOfflineWebView2 then
      Result := 'Microsoft Edge WebView2 Runtime oflayn o‘rnatilmadi. Brauzerda ishlash uchun WebView2 bandini olib tashlab, ARKON o‘rnatkichini qayta ishga tushiring.';
#endif
end;
