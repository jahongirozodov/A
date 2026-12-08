[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$StageDir,
    [Parameter(Mandatory)][string]$OutputDir,
    [ValidateSet('portable', 'compiled')][string]$Layout = 'portable',
    [string]$Version,
    [string]$IsccPath,
    [string]$WebView2Installer,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$WebView2Sha256
)

$ErrorActionPreference = 'Stop'
$stage = Get-Item -LiteralPath $StageDir
if (-not $stage.PSIsContainer -or ($stage.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'StageDir haqiqiy paket papkasi bo''lishi kerak.'
}
if (Test-Path -LiteralPath (Join-Path $stage.FullName 'data')) {
    throw 'StageDir ichida foydalanuvchi data katalogi bor.'
}
$privateNames = @('master.key', 'arkon.sqlite3', 'arkon.sqlite3-wal', 'arkon.sqlite3-shm', 'restore.pending', 'current.arkkb')
$privateExtensions = @('.arkbak', '.arkbackup', '.arkreq', '.arklic')
$unsafe = Get-ChildItem -LiteralPath $stage.FullName -Recurse -Force | Where-Object {
    $_.Name -in $privateNames -or $_.Extension -in $privateExtensions -or
        ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
} | Select-Object -First 1
if ($unsafe) { throw "StageDir ichida paketga kirmaydigan fayl yoki katalog bor: $($unsafe.Name)" }
$trustDirectories = @('trust', '_internal/trust')
foreach ($relativeTrust in $trustDirectories) {
    $trustDirectory = Join-Path $stage.FullName $relativeTrust
    if (Test-Path -LiteralPath $trustDirectory -PathType Container) {
        $trustEntry = Get-ChildItem -LiteralPath $trustDirectory -Force | Where-Object {
            $_.PSIsContainer -or $_.Name -ne 'README.md'
        } | Select-Object -First 1
        if ($trustEntry) { throw 'StageDir ichidagi trust katalogiga faqat README.md kiradi.' }
    }
}

if ($Layout -eq 'compiled') {
    $stageVersion = (Get-Content -LiteralPath (Join-Path $stage.FullName 'ARKON_BUILD.json') -Raw | ConvertFrom-Json).applicationVersion
} else {
    $appInit = Get-Content -LiteralPath (Join-Path $stage.FullName 'backend/arkon/__init__.py') -Raw
    $stageVersion = [regex]::Match($appInit, '(?m)^__version__\s*=\s*["''](\d+\.\d+\.\d+)["'']').Groups[1].Value
}
if ($stageVersion -notmatch '^\d+\.\d+\.\d+$') { throw 'Paket versiyasi X.Y.Z shaklida bo''lishi kerak.' }
if ($Version -and $Version -ne $stageVersion) { throw 'Tanlangan versiya paket ichidagi versiyaga mos emas.' }
$Version = $stageVersion

$webViewArgs = @()
if ($WebView2Installer -or $WebView2Sha256) {
    if (-not ($WebView2Installer -and $WebView2Sha256)) {
        throw 'WebView2Installer va WebView2Sha256 birga beriladi.'
    }
    $installer = Get-Item -LiteralPath $WebView2Installer
    if ($installer.PSIsContainer -or $installer.Name -ne 'MicrosoftEdgeWebView2RuntimeInstallerX64.exe' -or $installer.Length -lt 50MB) {
        throw 'Microsoft WebView2 Evergreen Standalone x64 faylini bering.'
    }
    if ((Get-FileHash -LiteralPath $installer.FullName -Algorithm SHA256).Hash -ne $WebView2Sha256) {
        throw 'WebView2 SHA-256 qiymati mos emas.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $installer.FullName
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -ne 'Microsoft Corporation') {
        throw 'WebView2 faylining Microsoft Authenticode imzosi tasdiqlanmadi.'
    }
    $webViewArgs = @("/DWebView2Installer=$($installer.FullName)", "/DWebView2Sha256=$($WebView2Sha256.ToLowerInvariant())")
}

if (-not $IsccPath) {
    $command = Get-Command ISCC.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $locations = @(
        $command.Source
        (Join-Path $env:LOCALAPPDATA 'Programs/Inno Setup 6/ISCC.exe')
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6/ISCC.exe')
    )
    $IsccPath = $locations | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
}
if (-not $IsccPath) { throw 'ISCC.exe topilmadi. -IsccPath qiymatini bering.' }
$iscc = (Resolve-Path -LiteralPath $IsccPath).ProviderPath

$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDir)
$stagePrefix = $stage.FullName.TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar
$outputPrefix = $output.TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar
if ($outputPrefix.StartsWith($stagePrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'OutputDir paket papkasidan tashqarida bo''lishi kerak.'
}
$filename = "ARKON_Desktop_Setup_${Version}_x64"
if ($Layout -eq 'compiled') { $filename += '_compiled' }
if ($WebView2Installer) { $filename += '_offline' }
if (Test-Path -LiteralPath (Join-Path $output "$filename.exe")) {
    throw 'Installer shu papkada mavjud. Boshqa natija papkasini tanlang.'
}

$compileArgs = @(
    "/DStageDir=$($stage.FullName)"
    "/DOutputDir=$output"
    "/DLayout=$Layout"
    "/DAppVersion=$Version"
    "/DOutputBaseFilename=$filename"
)
if ($Layout -eq 'compiled') { $compileArgs += '/DAppExe=ARKON_Desktop.exe' }
$compileArgs += $webViewArgs + @(Join-Path $PSScriptRoot 'arkon_setup.iss')
& $iscc @compileArgs
exit $LASTEXITCODE
