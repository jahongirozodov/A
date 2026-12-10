<#
.SYNOPSIS
    SEC-12: Authenticode-signs the ARKON executables and the installer, and checks every signature it just made.

.DESCRIPTION
    There is no signing certificate in this repository and there never will be: the certificate (a code-signing certificate of the organisation) is supplied
    by the person who releases, from the Windows certificate store (-CertificateThumbprint) or from a .pfx file (-PfxPath, -PfxPassword).

    Without a certificate this script stops with an error. It never writes an "unsigned" file out as if it had been signed, and a signature that does not
    verify afterwards (status other than Valid, wrong signer, no timestamp) is an error too, not a warning.

    Files signed: ARKON_Desktop*.exe (the application and the installer ARKON_Desktop_Setup_*.exe) found under -Path; a single file may be given instead.

    Status: written to the repository rules and read by the tests as text, but NEVER RUN on Windows with a real certificate (see docs/SECURITY_REVIEW.md).

.EXAMPLE
    powershell -NoProfile -File scripts/sign_release.ps1 -Path dist\ARKON_Desktop -CertificateThumbprint <40 hex> -TimestampServer https://timestamp.example/ts
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [ValidatePattern('^[0-9a-fA-F]{40}$')][string]$CertificateThumbprint,
    [string]$PfxPath,
    [securestring]$PfxPassword,
    [string]$TimestampServer,
    [switch]$NoTimestamp
)

$ErrorActionPreference = 'Stop'
$codeSigningUsage = '1.3.6.1.5.5.7.3.3'

if (-not $CertificateThumbprint -and -not $PfxPath) {
    throw 'Imzolash sertifikati ko''rsatilmadi (-CertificateThumbprint yoki -PfxPath). Sertifikatsiz fayl imzolangan deb chiqarilmaydi.'
}
if ($CertificateThumbprint -and $PfxPath) { throw 'Sertifikat manbasi bitta bo''lishi kerak: -CertificateThumbprint yoki -PfxPath.' }
if (-not $NoTimestamp -and -not $TimestampServer) {
    throw 'Vaqt tamg''asi serveri (-TimestampServer) ko''rsatilmadi. Tamg''asiz imzo sertifikat muddati tugagach yaroqsiz bo''ladi; ongli ravishda -NoTimestamp bering.'
}
if ($TimestampServer -and $NoTimestamp) { throw '-TimestampServer va -NoTimestamp birga berilmaydi.' }

if ($PfxPath) {
    if (-not (Test-Path -LiteralPath $PfxPath -PathType Leaf)) { throw "PFX fayli topilmadi: $PfxPath" }
    if (-not $PfxPassword) { throw 'PFX paroli (-PfxPassword, SecureString) berilmadi.' }
    $certificate = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $PfxPath, $PfxPassword
} else {
    $wanted = $CertificateThumbprint.ToUpperInvariant()
    $certificate = @(Get-ChildItem -Path 'Cert:\CurrentUser\My', 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $wanted }) | Select-Object -First 1
    if (-not $certificate) { throw "Sertifikat do'konda topilmadi: $wanted" }
}
if (-not $certificate.HasPrivateKey) { throw 'Sertifikatning maxfiy kaliti yo''q: imzolab bo''lmaydi.' }
if ($certificate.NotAfter -le (Get-Date) -or $certificate.NotBefore -gt (Get-Date)) { throw 'Sertifikat amal qilish muddatida emas.' }
$usage = @($certificate.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } |
    ForEach-Object { $_.EnhancedKeyUsages | ForEach-Object { $_.Value } })
if ($usage -notcontains $codeSigningUsage) { throw 'Sertifikat kodni imzolash (Code Signing) uchun emas.' }

$item = Get-Item -LiteralPath $Path
if ($item.PSIsContainer) {
    $files = @(Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Filter 'ARKON_Desktop*.exe')
} else {
    $files = @($item)
}
if ($files.Count -eq 0) { throw 'Imzolanadigan ARKON bajariladigan fayli yoki installer topilmadi.' }

foreach ($file in $files) {
    $arguments = @{ FilePath = $file.FullName; Certificate = $certificate; HashAlgorithm = 'SHA256' }
    if ($TimestampServer) { $arguments['TimestampServer'] = $TimestampServer }
    $null = Set-AuthenticodeSignature @arguments
    $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
    if ($signature.Status -ne 'Valid') { throw "Imzo tasdiqlanmadi ($($signature.Status)): $($file.Name)" }
    if ($signature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint) { throw "Fayl kutilgan sertifikat bilan imzolanmagan: $($file.Name)" }
    if ($TimestampServer -and -not $signature.TimeStamperCertificate) { throw "Vaqt tamg'asi qo'yilmadi: $($file.Name)" }
    Write-Output ("Imzolandi: {0}  SHA256={1}  imzolovchi={2}" -f $file.Name, (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash, $certificate.Subject)
}
