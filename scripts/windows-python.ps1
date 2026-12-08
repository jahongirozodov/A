function Resolve-ArkonPython {
    param([string]$SourceRoot, [string]$Override)

    if ($Override) {
        if (-not (Test-Path -LiteralPath $Override -PathType Leaf)) {
            throw "Python topilmadi: $Override"
        }
        return (Resolve-Path -LiteralPath $Override).ProviderPath
    }

    $candidates = @(
        (Join-Path $SourceRoot '.venv\Scripts\python.exe')
        (Join-Path $SourceRoot 'runtime\python.exe')
        (Join-Path (Split-Path $SourceRoot -Parent) 'portable\runtime\python.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Resolve-Path -LiteralPath $candidate).ProviderPath
        }
    }
    throw "ARKON Python muhiti topilmadi. -PythonPath orqali mavjud Python faylining yo‘lini ko‘rsating."
}
