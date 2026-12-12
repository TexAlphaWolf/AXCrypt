# Packing and signing the binaries

Since version 1.0.1 the release pipeline can **compress** the executables with
UPX and **sign** them with an Authenticode signature. Both steps are optional
and the build works without them.

## Why (and why carefully)

- **UPX** reduces the binary size and makes its code less immediate to read.
  It is not a cryptographic protection: AXCrypt's security lies in the key,
  not in keeping the format secret (it is public).
- **Problem**: UPX-compressed files are often flagged as suspicious by
  antivirus software (false positives). For encryption software that is
  harmful.
- **An Authenticode signature** solves most of the problem: it ties the binary
  to a verified identity, reduces false positives and removes SmartScreen's
  "unknown publisher" warning. That is why packing and signing go
  **together**.

In `release.yml` **packing and signing go together**: UPX compression runs only
when a certificate is configured (`SIGN_PFX_BASE64` secret). Without a
certificate the release ships **clean** binaries (not compressed, not signed),
avoiding a compressed but unsigned binary that antivirus software would often
flag as suspicious.

Pipeline order, when the certificate is present:

```
cargo build --release   →   pack.ps1 (UPX)   →   sign.ps1 (exe)
                        →   ISCC (installer)  →   sign.ps1 (installer)
```

Compress **first** and sign **after**: UPX cannot compress an already signed
file without invalidating its signature. Locally you can still run `pack.ps1`
and `sign.ps1` by hand in this order to try them.

## Scripts

| Script | What it does |
|--------|--------------|
| `installer/pack.ps1` | compresses the `.exe` files with UPX (idempotent) |
| `installer/sign.ps1` | Authenticode signature (SHA-256 + RFC 3161 timestamp) |
| `installer/make-test-cert.ps1` | creates a self-signed certificate for local tests |

`sign.ps1` picks its backend from environment variables:

- `PFX_BASE64` (+ `PFX_PASSWORD`): a `.pfx` certificate passed as base64. This
  is the path used by CI through GitHub secrets.
- `CERT_THUMBPRINT`: a certificate already present in `CurrentUser\My` (handy
  locally with a self-signed certificate).
- Neither: signing is **skipped** with a warning (the build does not fail).
  With `-Require`, a missing certificate becomes an error.

## Trying everything locally (self-signed certificate)

A self-signed certificate verifies that the pipeline works, but it does **not**
remove the SmartScreen warning on other PCs (the certificate is not trusted
there).

```powershell
cd AXCrypt
cargo build --release

# 1) create the test certificate and copy the thumbprint it prints
pwsh installer\make-test-cert.ps1
$env:CERT_THUMBPRINT = "<thumbprint>"

# 2) compress and sign
pwsh installer\pack.ps1 -Files target\release\axcrypt.exe,target\release\axcrypt-gui.exe
pwsh installer\sign.ps1 -Files target\release\axcrypt.exe,target\release\axcrypt-gui.exe
```

To see the signature: right-click the file → Properties → "Digital Signatures"
tab.

## Signing releases (real certificate)

1. Get a **code signing** certificate (see below) and export it as `.pfx`.
2. Encode it in base64 and add it to the repository secrets:
   ```powershell
   [Convert]::ToBase64String([IO.File]::ReadAllBytes("cert.pfx")) | Set-Clipboard
   ```
   On GitHub: **Settings → Secrets and variables → Actions → New repository secret**
   - `SIGN_PFX_BASE64` = the base64 string
   - `SIGN_PFX_PASSWORD` = the `.pfx` password
3. On the next `v*` tag, `release.yml` automatically signs the two `.exe` files
   and the installer. Without the secrets, the release is still published, but
   unsigned.

> Keep the `.pfx` and its password out of the repository. They are already
> covered by `.gitignore` (`*.pfx`), but never commit them.

## Which certificate you need

| Type | Removes the SmartScreen warning | Notes |
|------|---------------------------------|-------|
| **Self-signed** | No | local tests only |
| **OV** (Organization Validation) | Yes, once the file has built up "reputation" | the most common |
| **EV** (Extended Validation) | Yes, immediately | immediate reputation, higher cost |

Since 2023, OV/EV certificates can no longer be exported as a plain `.pfx`: the
private key must live on a hardware token or in a cloud HSM. Two practical
options:

- **Azure Trusted Signing** (Microsoft): cloud signing, pay-as-you-go,
  inexpensive. It is the option best suited to CI. Instead of the `.pfx` it
  uses the `azure/trusted-signing-action`; `release.yml` would need that step
  in place of the `sign.ps1` call for the executables.
- **Commercial CA** (DigiCert, Sectigo, SSL.com, ...): they issue OV/EV
  certificates with a token or a cloud signing service (for example DigiCert
  KeyLocker, SSL.com eSigner), which also expose a `signtool`-compatible
  interface.

Until you have a real certificate, the pipeline stays ready: add the secrets
one day and the next tag produces a signed release.
