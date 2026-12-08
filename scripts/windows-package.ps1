function Resolve-ArkonWheelhouse {
    param([string]$Path)

    if ($Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
            throw "Wheelhouse katalogi topilmadi: $Path"
        }
        return (Resolve-Path -LiteralPath $Path).ProviderPath
    }
}

function Initialize-ArkonVenv {
    param([string]$Directory, [string]$PythonPath)

    $python = Join-Path $Directory 'Scripts\python.exe'
    $versionCheck = "import sys, sysconfig; raise SystemExit(not (sys.version_info[:2] == (3, 14) and sysconfig.get_platform() == 'win-amd64'))"
    if ($PythonPath -or -not (Test-Path -LiteralPath $python -PathType Leaf)) {
        $launcherArgs = @()
        if ($PythonPath) {
            if (-not (Test-Path -LiteralPath $PythonPath -PathType Leaf)) {
                throw "Python topilmadi: $PythonPath"
            }
            $launcher = (Resolve-Path -LiteralPath $PythonPath).ProviderPath
        } else {
            $launcher = (Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
            if (-not $launcher) {
                throw "Python 3.14 x64 kerak. To'liq Python faylini -PythonPath orqali ko'rsating."
            }
            $launcherArgs = @('-3.14')
        }
        & $launcher @launcherArgs -I -c $versionCheck
        if ($LASTEXITCODE -ne 0) { throw 'Python 3.14 x64 kerak.' }
        & $launcher @launcherArgs -I -m venv $Directory | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "Lokal Python muhiti yaratilmadi. To'liq Python 3.14 x64 kerak." }
    }

    & $python -I -c $versionCheck
    if ($LASTEXITCODE -ne 0) { throw "Lokal muhitga Python 3.14 x64 kerak: $Directory" }
    & $python -I -c "import sys; from pathlib import Path; raise SystemExit(not (sys.prefix != sys.base_prefix and Path(sys.prefix).resolve() == Path(sys.argv[1]).resolve()))" $Directory
    if ($LASTEXITCODE -ne 0) { throw "Lokal virtual muhit topilmadi: $Directory" }
    return $python
}

function Install-ArkonWindowsPackages {
    param([string]$Python, [string]$SourceRoot, [string]$Wheelhouse, [switch]$Build)

    $pipArgs = @('-I', '-m', 'pip', '--isolated', '--disable-pip-version-check', 'install', '--require-hashes', '--no-cache-dir', '--force-reinstall', '--no-build-isolation', '--only-binary', ':all:')
    if ($Wheelhouse) {
        $pipArgs += @('--no-index', '--find-links', $Wheelhouse)
    }
    $toolsLock = if ($Build) { 'requirements-build-windows.lock' } else { 'requirements-bootstrap-windows.lock' }
    $previousPipConfig = $env:PIP_CONFIG_FILE
    $env:PIP_CONFIG_FILE = 'NUL'
    try {
        & $Python @pipArgs -r (Join-Path $SourceRoot $toolsLock)
        if ($LASTEXITCODE -ne 0) { throw "O'rnatish vositalari lock faylidan o'rnatilmadi." }
        & $Python @pipArgs --no-binary proxy-tools -r (Join-Path $SourceRoot 'requirements-windows.lock')
        if ($LASTEXITCODE -ne 0) { throw "ARKON kutubxonalari lock faylidan o'rnatilmadi." }
        & $Python -I -m pip --isolated --disable-pip-version-check check
        if ($LASTEXITCODE -ne 0) { throw "O'rnatilgan kutubxonalar mosligi tekshiruvi bajarilmadi." }
    } finally {
        $env:PIP_CONFIG_FILE = $previousPipConfig
    }
}
