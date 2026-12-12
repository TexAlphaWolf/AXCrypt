<#
.SYNOPSIS
    Compresses the AXCrypt executables with UPX (packer).

.DESCRIPTION
    Reduces the size of the binaries and makes reverse engineering less
    immediate. It is NOT cryptographic protection: the software's security
    lies in the key, not in keeping the code secret.

    Warning: UPX-compressed files are sometimes flagged as suspicious by
    antivirus software (false positives). That is why packing must always go
    together with Authenticode signing (sign.ps1), which reduces false
    positives and removes the SmartScreen unknown-publisher warning.

    Correct pipeline order:  cargo build  ->  pack.ps1  ->  sign.ps1.
    Compress FIRST and sign AFTER: UPX cannot compress an already signed file
    without invalidating its signature.

    Idempotent: a file already compressed with UPX is skipped.

.PARAMETER Files
    Paths of the .exe files to compress.

.PARAMETER Level
    UPX compression level. Default: --best.

.EXAMPLE
    pwsh installer\pack.ps1 -Files target\release\axcrypt.exe,target\release\axcrypt-gui.exe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]] $Files,
    [string]   $Level = '--best'
)

$ErrorActionPreference = 'Stop'

# Normalize $Files: with "powershell -File script -Files a,b" the list arrives
# as a single string "a,b". Split it again here, so the script works however
# it is invoked.
$Files = $Files | ForEach-Object { $_ -split ',' } | Where-Object { $_ -ne '' }

$upx = Get-Command upx -ErrorAction SilentlyContinue
if (-not $upx) {
    throw "upx not found in PATH. Install it with:  choco install upx -y   (or download it from https://upx.github.io)."
}

foreach ($f in $Files) {
    if (-not (Test-Path -LiteralPath $f)) { throw "File not found: $f" }

    # UPX writes normal messages to stderr; with ErrorActionPreference = Stop
    # Windows PowerShell 5.1 mistakes them for errors and stops. Isolate the
    # native calls and decide only from the exit code ($LASTEXITCODE).
    $eap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        # Skip files that are already packed (upx -t succeeds only on UPX files).
        & $upx.Source -t $f *> $null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "Already compressed, skipping: $f"
            continue
        }

        $before = (Get-Item -LiteralPath $f).Length
        & $upx.Source $Level '--lzma' $f *> $null
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $eap
    }
    if ($code -ne 0) { throw "upx failed on $f (exit code $code)." }
    $after = (Get-Item -LiteralPath $f).Length

    $pct = if ($before -gt 0) { [math]::Round(100 * $after / $before, 1) } else { 0 }
    Write-Host ("Compressed {0}: {1:N0} -> {2:N0} bytes ({3}% of the original)" -f $f, $before, $after, $pct)
}
