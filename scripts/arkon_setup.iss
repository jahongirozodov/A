; Build with Inno Setup 6 on Windows after assembling the portable directory.
; Supply /DPortableRoot=... /DOutputDir=... and a signing tool for a signed release.
#ifndef PortableRoot
  #define PortableRoot "..\dist\ARKON_Desktop"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif
[Setup]
AppId={{7E2B30C2-7B8C-48D5-BA16-8FB6F4E105A9}
AppName=ARKON Desktop
AppVersion=2.0.0
DefaultDirName={localappdata}\Programs\ARKON Desktop
DefaultGroupName=ARKON Desktop
OutputDir={#OutputDir}
OutputBaseFilename=ARKON_Desktop_Setup_2.0.0_x64
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\runtime\pythonw.exe
[Files]
Source: "{#PortableRoot}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{group}\ARKON Desktop"; Filename: "{app}\runtime\pythonw.exe"; Parameters: "-X utf8 ""{app}\run_arkon.py"" --native"; WorkingDir: "{app}"
Name: "{group}\ARKON Local Browser"; Filename: "{app}\runtime\python.exe"; Parameters: "-X utf8 ""{app}\run_arkon.py"" --browser"; WorkingDir: "{app}"
[Run]
Filename: "{app}\runtime\pythonw.exe"; Parameters: "-X utf8 ""{app}\run_arkon.py"" --native"; Flags: nowait postinstall skipifsilent; Description: "ARKON Desktop ni ochish"
; User audit data lives in LOCALAPPDATA\ARKON and is deliberately not removed.
