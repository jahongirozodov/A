param(
    [string]$Wheelhouse,
    [string]$PythonPath = $env:ARKON_WINDOWS_PYTHON,
    [string]$OutputDirectory,
    [string]$CertificateThumbprint,
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-package.ps1')

$sourceRoot = Split-Path $PSScriptRoot -Parent
if ($Offline -and -not $Wheelhouse) { throw "Oflayn yig'ish uchun -Wheelhouse katalogini ko'rsating." }
$wheelDirectory = Resolve-ArkonWheelhouse $Wheelhouse
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $sourceRoot 'dist' }
$outputRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$target = Join-Path $outputRoot 'ARKON_Desktop'
if (Test-Path -LiteralPath $target) {
    throw "Yig'ilgan paket allaqachon mavjud: $target. -OutputDirectory orqali boshqa katalogni tanlang."
}

$buildRoot = Join-Path $sourceRoot '.work\windows-build'
$python = Initialize-ArkonVenv (Join-Path $buildRoot 'venv') $PythonPath
Install-ArkonWindowsPackages $python $sourceRoot $wheelDirectory -Build

& (Join-Path $PSScriptRoot 'check.ps1') -PythonPath $python
if ($LASTEXITCODE -ne 0) { throw 'Frontend yoki backend tekshiruvi bajarilmadi. Paket yaratilmaydi.' }

$previousPyInstallerConfig = $env:PYINSTALLER_CONFIG_DIR
Push-Location -LiteralPath $sourceRoot
try {
    $env:PYINSTALLER_CONFIG_DIR = Join-Path $buildRoot 'cache'
    & $python -I -m PyInstaller --onedir --name ARKON_Desktop --distpath $outputRoot `
        --specpath $buildRoot --workpath (Join-Path $buildRoot 'pyinstaller') `
        --collect-all nicegui --collect-all webview --collect-all clr_loader --collect-all pythonnet `
        --hidden-import paramiko --hidden-import ldap3 `
        --hidden-import arkon.i18n_ru_messages --hidden-import arkon.i18n_ru_reports --hidden-import arkon.i18n_ru_checks `
        --hidden-import arkon.i18n_ru_checks_more --hidden-import arkon.i18n_ru_extra --paths (Join-Path $sourceRoot 'backend') `
        --add-data "$(Join-Path $sourceRoot 'index.html');." --add-data "$(Join-Path $sourceRoot 'assets');assets" `
        --add-data "$(Join-Path $sourceRoot 'docs/check-catalog.json');docs" `
        --add-data "$(Join-Path $sourceRoot 'baselines');baselines" `
        --add-data "$(Join-Path $sourceRoot 'trust/README.md');trust" (Join-Path $sourceRoot 'run_arkon.py')
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller paketni yig'a olmadi." }
} finally {
    $env:PYINSTALLER_CONFIG_DIR = $previousPyInstallerConfig
    Pop-Location
}

$executable = Join-Path $target 'ARKON_Desktop.exe'
if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) { throw "Bajariladigan fayl topilmadi: $executable" }
if ($CertificateThumbprint) {
    $certificate = Get-Item -LiteralPath "Cert:\CurrentUser\My\$CertificateThumbprint"
    $signature = Set-AuthenticodeSignature -LiteralPath $executable -Certificate $certificate -HashAlgorithm SHA256
    if ($signature.Status -ne 'Valid') { throw 'Raqamli imzo tasdiqlanmadi.' }
} else {
    Write-Warning 'Bajariladigan fayl imzosiz.'
}
$version = (Get-Content -LiteralPath (Join-Path $sourceRoot 'package.json') -Raw | ConvertFrom-Json).version
$metadata = @{ applicationVersion = $version } | ConvertTo-Json -Compress
[System.IO.File]::WriteAllText((Join-Path $target 'ARKON_BUILD.json'), $metadata)
Write-Output "Windows paketi tayyor: $target"
