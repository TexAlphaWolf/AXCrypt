<#
.SYNOPSIS
    Creates a SELF-SIGNED code signing certificate to test the signing
    pipeline locally. NOT meant for distribution.

.DESCRIPTION
    Generates a self-signed certificate in the CurrentUser\My store and prints
    its thumbprint, to pass to sign.ps1 through the CERT_THUMBPRINT variable.

    A self-signed certificate lets you check that signing and timestamping
    work, but it does NOT remove the SmartScreen warning on other PCs: there
    the certificate is not trusted. Distribution needs a certificate issued by
    a public CA (see docs/SIGNING.md).

.EXAMPLE
    pwsh installer\make-test-cert.ps1
    $env:CERT_THUMBPRINT = "<printed thumbprint>"
    pwsh installer\sign.ps1 -Files target\release\axcrypt.exe
#>
[CmdletBinding()]
param(
    [string] $Subject = 'CN=AXCrypt Test (self-signed), O=Tex',
    [int]    $Years   = 3
)

$ErrorActionPreference = 'Stop'

$cert = New-SelfSignedCertificate `
    -Type CodeSigningCert `
    -Subject $Subject `
    -KeyUsage DigitalSignature `
    -KeyAlgorithm RSA -KeyLength 3072 `
    -CertStoreLocation 'Cert:\CurrentUser\My' `
    -NotAfter (Get-Date).AddYears($Years) `
    -HashAlgorithm SHA256

Write-Host ""
Write-Host "Self-signed certificate created (for local tests only)."
Write-Host "  Subject   : $($cert.Subject)"
Write-Host "  Thumbprint: $($cert.Thumbprint)"
Write-Host "  Expires   : $($cert.NotAfter.ToString('yyyy-MM-dd'))"
Write-Host ""
Write-Host "To sign with this certificate:"
Write-Host "  `$env:CERT_THUMBPRINT = '$($cert.Thumbprint)'"
Write-Host "  pwsh installer\sign.ps1 -Files target\release\axcrypt.exe,target\release\axcrypt-gui.exe"
Write-Host ""
Write-Host "To export it as .pfx (e.g. for the CI secrets):"
Write-Host "  `$pw = ConvertTo-SecureString 'strong-password' -AsPlainText -Force"
Write-Host "  Export-PfxCertificate -Cert 'Cert:\CurrentUser\My\$($cert.Thumbprint)' -FilePath test.pfx -Password `$pw"
