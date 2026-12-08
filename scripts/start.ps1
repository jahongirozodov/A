param(
    [switch]$Browser,
    [switch]$NoOpen,
    [string]$DataDir,
    [ValidateRange(0, 65535)][int]$Port,
    [string]$PythonPath
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-python.ps1')
$sourceRoot = Split-Path $PSScriptRoot -Parent
$python = Resolve-ArkonPython -SourceRoot $sourceRoot -Override $PythonPath

$launchArgs = @('-B', '-X', 'utf8', (Join-Path $sourceRoot 'run_arkon.py'))
if ($Browser) { $launchArgs += '--browser' } else { $launchArgs += '--native' }
if ($NoOpen) { $launchArgs += '--no-open' }
if ($DataDir) {
    $dataPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DataDir)
    $launchArgs += @('--data-dir', $dataPath)
}
if ($PSBoundParameters.ContainsKey('Port')) { $launchArgs += @('--port', $Port) }

Push-Location -LiteralPath $sourceRoot
try {
    & $python @launchArgs
    $exitCode = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $exitCode
