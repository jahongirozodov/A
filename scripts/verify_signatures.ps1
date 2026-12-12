<#
.SYNOPSIS
    SEC-12: reports the Authenticode state of the ARKON executables and installer, and fails when a release is not fully signed.

.DESCRIPTION
    Looks at ARKON_Desktop*.exe under -Path (the application, the installer ARKON_Desktop_Setup_*.exe) or at one file. For each file it prints the signature
    status, the signer thumbprint, whether a timestamp is present and the SHA-256 of the file.

    Without -RequireSigned an unsigned or invalid file is a warning (a development build). With -RequireSigned it is an error and the exit code is 1; a release
    is only called signed when this passes. -ExpectedThumbprint also requires that the signer is exactly the certificate the organisation named, and
    -RequireTimestamp that the signature carries a trusted timestamp (without one it stops being valid when the certificate expires).

    Status: never run against a real signed release (no certificate exists in the repository); see docs/SECURITY_REVIEW.md.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [switch]$RequireSigned,
    [switch]$RequireTimestamp,
    [ValidatePattern('^[0-9a-fA-F]{40}$')][string]$ExpectedThumbprint
)

$ErrorActionPreference = 'Stop'
$item = Get-Item -LiteralPath $Path
if ($item.PSIsContainer) {
    $files = @(Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Filter 'ARKON_Desktop*.exe')
} else {
    $files = @($item)
}
if ($files.Count -eq 0) { throw 'Tekshiriladigan ARKON bajariladigan fayli yoki installer topilmadi.' }

$failed = 0
foreach ($file in $files) {
    $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
    $status = [string]$signature.Status
    $thumbprint = ''
    if ($signature.SignerCertificate) { $thumbprint = $signature.SignerCertificate.Thumbprint }
    $timestamped = [bool]$signature.TimeStamperCertificate
    $valid = ($status -eq 'Valid')
    if ($valid -and $ExpectedThumbprint -and $thumbprint -ne $ExpectedThumbprint.ToUpperInvariant()) { $valid = $false; $status = 'UnexpectedSigner' }
    if ($valid -and $RequireTimestamp -and -not $timestamped) { $valid = $false; $status = 'NoTimestamp' }
    Write-Output ('{0}  holat={1}  imzolovchi={2}  vaqt-tamg''asi={3}  SHA256={4}' -f $file.Name, $status, $thumbprint, $timestamped, (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash)
    if (-not $valid) { $failed++ }
}

if ($failed -gt 0) {
    if ($RequireSigned) {
        Write-Error "$failed ta fayl to'liq imzolanmagan. Imzolangan relizga ruxsat yo'q."
        exit 1
    }
    Write-Warning "$failed ta fayl imzosiz yoki imzosi tasdiqlanmadi (ishlab chiqish yig'masi)."
}
