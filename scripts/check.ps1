param([string]$PythonPath)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-python.ps1')
$sourceRoot = Split-Path $PSScriptRoot -Parent
$failed = $false
$python = $null

try {
    $python = Resolve-ArkonPython -SourceRoot $sourceRoot -Override $PythonPath
} catch {
    Write-Warning $_.Exception.Message
    $failed = $true
}

Push-Location -LiteralPath $sourceRoot
try {
    $npm = Get-Command npm.cmd -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $npm) {
        Write-Warning 'Frontend tekshiruvlari uchun npm.cmd topilmadi.'
        $failed = $true
    } else {
        $frontendChecks = [ordered]@{
            'Frontend build' = @('run', 'build')
            'Frontend sintaksisi' = @('run', 'check')
            'Frontend testlari' = @('test')
        }
        foreach ($name in $frontendChecks.Keys) {
            Write-Host $name
            $checkArgs = $frontendChecks[$name]
            try {
                & $npm.Source @checkArgs
                if ($LASTEXITCODE -ne 0) { throw "Chiqish kodi $LASTEXITCODE." }
            } catch {
                Write-Warning "$name bajarilmadi. $($_.Exception.Message)"
                $failed = $true
            }
        }
    }
    if ($python) {
        Write-Host 'Backend testlari'
        try {
            & $python -B -X utf8 (Join-Path $PSScriptRoot 'dev.py') test
            if ($LASTEXITCODE -ne 0) { throw "Chiqish kodi $LASTEXITCODE." }
        } catch {
            Write-Warning "Backend testlari bajarilmadi. $($_.Exception.Message)"
            $failed = $true
        }
    }
} finally {
    Pop-Location
}

if ($failed) { exit 1 }
exit 0
