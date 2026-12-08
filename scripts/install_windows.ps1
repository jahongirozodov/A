param([string]$Wheelhouse, [string]$PythonPath = $env:ARKON_WINDOWS_PYTHON)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-package.ps1')

$sourceRoot = Split-Path $PSScriptRoot -Parent
$wheelDirectory = Resolve-ArkonWheelhouse $Wheelhouse
$python = Initialize-ArkonVenv (Join-Path $sourceRoot '.venv') $PythonPath
Install-ArkonWindowsPackages $python $sourceRoot $wheelDirectory
Write-Output 'Tayyor. START_ARKON.cmd faylini oching.'
