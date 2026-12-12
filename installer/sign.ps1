<#
.SYNOPSIS
    Authenticode-signs one or more AXCrypt files (.exe).

.DESCRIPTION
    Picks the backend automatically from the environment variables that are
    set, in this order:

      1) PFX_BASE64 (+ PFX_PASSWORD)  -> .pfx certificate passed as base64.
         This is the path the CI uses through GitHub secrets, and it works
         both for an exportable commercial certificate and a self-signed one.

      2) CERT_THUMBPRINT             -> certificate already in the Windows
         store (CurrentUser\My). Handy for local tests with a self-signed
         certificate created by make-test-cert.ps1.

    If neither is set, it does NOT sign: it prints a warning and exits
    successfully, so the release build still produces unsigned binaries.
    Use -Require to make it fail instead when the certificate is missing.

    Signing uses SHA-256 and an RFC-3161 timestamp, so the signature stays
    valid after the certificate expires.

.PARAMETER Files
    Paths of the files to sign.

.PARAMETER Require
    If set, a missing certificate is an error (exit 1).

.EXAMPLE
    pwsh installer\sign.ps1 -Files target\release\axcrypt.exe,target\release\axcrypt-gui.exe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]] $Files,
    [switch]   $Require
)

$ErrorActionPreference = 'Stop'

# Normalize $Files: with "powershell -File script -Files a,b" the list arrives
# as a single string "a,b". Split it again here, so the script works however
# it is invoked.
$Files = $Files | ForEach-Object { $_ -split ',' } | Where-Object { $_ -ne '' }

# Timestamp server URL (RFC-3161, SHA-256). Can be overridden through env.
$timestampUrl = if ($env:SIGN_TIMESTAMP_URL) { $env:SIGN_TIMESTAMP_URL }
                else { 'http://timestamp.digicert.com' }

function Find-SignTool {
    # signtool.exe ships with the Windows SDK. Picks the newest x64 version.
    $roots = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'),
        (Join-Path $env:ProgramFiles        'Windows Kits\10\bin')
    ) | Where-Object { $_ -and (Test-Path $_) }

    $tool = foreach ($r in $roots) {
        Get-ChildItem -Path $r -Recurse -Filter 'signtool.exe' -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\' }
    }
    $tool = $tool | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $tool) {
        throw "signtool.exe not found. Install the Windows SDK (or the Build Tools with the 'Windows SDK' component)."
    }
    return $tool.FullName
}

function Invoke-SignTool {
    param([string] $SignTool, [string[]] $ToolArgs)
    & $SignTool @ToolArgs
    if ($LASTEXITCODE -ne 0) {
        throw "signtool returned exit code $LASTEXITCODE."
    }
}

# --- Backend selection ---------------------------------------------------
$mode = $null
if ($env:PFX_BASE64)      { $mode = 'pfx' }
elseif ($env:CERT_THUMBPRINT) { $mode = 'thumbprint' }

if (-not $mode) {
    $msg = "No certificate configured (PFX_BASE64 or CERT_THUMBPRINT): signing skipped."
    if ($Require) { Write-Error $msg; exit 1 }
    Write-Warning $msg
    exit 0
}

# Check that the files exist before going on.
foreach ($f in $Files) {
    if (-not (Test-Path -LiteralPath $f)) { throw "File to sign not found: $f" }
}

$signtool = Find-SignTool
Write-Host "signtool: $signtool"
Write-Host "Timestamp: $timestampUrl"

$pfxPath = $null
try {
    $common = @('sign', '/fd', 'sha256', '/tr', $timestampUrl, '/td', 'sha256', '/v')

    if ($mode -eq 'pfx') {
        # Writes the .pfx to a temporary file, uses it, then deletes it.
        $pfxPath = Join-Path ([System.IO.Path]::GetTempPath()) ("axcrypt-sign-{0}.pfx" -f ([guid]::NewGuid()))
        [System.IO.File]::WriteAllBytes($pfxPath, [System.Convert]::FromBase64String($env:PFX_BASE64))
        $signArgs = $common + @('/f', $pfxPath)
        if ($env:PFX_PASSWORD) { $signArgs += @('/p', $env:PFX_PASSWORD) }
        Write-Host "Signing with .pfx certificate ($($Files.Count) files)..."
    }
    else {
        $signArgs = $common + @('/sha1', $env:CERT_THUMBPRINT)
        Write-Host "Signing with certificate from the store (thumbprint)..."
    }

    foreach ($f in $Files) {
        Write-Host " -> $f"
        Invoke-SignTool -SignTool $signtool -ToolArgs ($signArgs + @($f))
    }

    # Verify the signatures. /pa = default Authenticode policy. With a
    # self-signed certificate verification fails by design (the root is not
    # trusted): in that case only warn, the signature is there anyway.
    foreach ($f in $Files) {
        & $signtool verify /pa /v $f
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Verification failed for $f (expected with a self-signed certificate)."
        }
    }
    Write-Host "Signing completed."
}
finally {
    if ($pfxPath -and (Test-Path -LiteralPath $pfxPath)) {
        Remove-Item -LiteralPath $pfxPath -Force -ErrorAction SilentlyContinue
    }
}
