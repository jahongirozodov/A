param([switch]$Offline, [string]$CertificateThumbprint)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
Set-Location $projectRoot
if (-not (Test-Path '.venv\Scripts\python.exe')) { py -3.14 -m venv .venv; if ($LASTEXITCODE -ne 0) { throw 'Python 3.14 x64 kerak.' } }
$arkonPython = Join-Path $projectRoot '.venv\Scripts\python.exe'
if ($Offline) { & $arkonPython -m pip install --no-index --find-links wheelhouse -r requirements-build.txt }
else { & $arkonPython -m pip install -r requirements-build.txt }
if ($LASTEXITCODE -ne 0) { throw 'Dependency o‘rnatish bajarilmadi.' }
& $arkonPython -m unittest discover -s backend/tests -v
if ($LASTEXITCODE -ne 0) { throw 'Sinovlar bajarilmadi; paket yaratilmaydi.' }
& $arkonPython -m PyInstaller --noconfirm --clean --onedir --name ARKON_Desktop --collect-all nicegui --collect-all webview --collect-all clr_loader --collect-all pythonnet --hidden-import paramiko --hidden-import ldap3 --paths backend --add-data 'index.html;.' --add-data 'assets;assets' --add-data 'docs/check-catalog.json;docs' --add-data 'trust;trust' run_arkon.py
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller bajarilmadi.' }
if ($CertificateThumbprint) {
  $arkonCert = Get-Item "Cert:\CurrentUser\My\$CertificateThumbprint"
  $arkonSignature = Set-AuthenticodeSignature -FilePath 'dist\ARKON_Desktop\ARKON_Desktop.exe' -Certificate $arkonCert -HashAlgorithm SHA256
  if ($arkonSignature.Status -ne 'Valid') { throw 'Raqamli imzo tasdiqlanmadi.' }
} else { Write-Warning 'Imzolash sertifikati berilmadi; bu signed production release emas.' }
Write-Output 'dist\ARKON_Desktop tayyor. Toza Windows VMda sinov talab etiladi.'
