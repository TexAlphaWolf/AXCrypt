# AXCrypt installer (Windows, Inno Setup)

## Building `AXCrypt-Setup.exe`

1. Build the release binaries:
   ```powershell
   cd AXCrypt
   cargo build --release
   ```
2. Compile the installer (either way):
   - **IDE**: open `installer\axcrypt.iss` in Inno Setup and press **Compile**.
   - **Terminal**:
     ```powershell
     & "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\axcrypt.iss
     ```
3. The result is `installer\Output\AXCrypt-Setup.exe`. That is the file to
   copy and run on the other machine.

The installer copies `axcrypt.exe` and `axcrypt-gui.exe` to Program Files,
creates the Start menu shortcut (and optionally a desktop one) and, if you pick
the corresponding task, adds `axcrypt` to the PATH.

## Packing (UPX) and signing (Authenticode)

The release builds, compresses with UPX and signs the binaries. See
[`docs/SIGNING.md`](../docs/SIGNING.md) for details. In short, locally:

```powershell
cargo build --release
pwsh installer\pack.ps1 -Files target\release\axcrypt.exe,target\release\axcrypt-gui.exe
# optional signing (requires a certificate; for tests: make-test-cert.ps1)
pwsh installer\sign.ps1 -Files target\release\axcrypt.exe,target\release\axcrypt-gui.exe
```

Order: build -> UPX -> signing. Compress first and sign after, otherwise the
signature would be invalidated. Compile the installer AFTER these two steps, so
it packages the already compressed and signed executables.

## Truly standalone binary (recommended for distribution)

By default MSVC binaries depend on the Visual C++ runtime (usually already
present on Windows 10/11). To remove that dependency entirely, link the CRT
statically by adding a `.cargo\config.toml` file with:

```toml
[target.x86_64-pc-windows-msvc]
rustflags = ["-C", "target-feature=+crt-static"]
```

After adding or changing it, **rebuild** with `cargo build --release`.

## Alternatives

- **Portable**: no installer, just copy the two `.exe` files to the other
  machine (with the static CRT above they are self-contained).
- **cargo-dist**: generates installers for Windows/macOS/Linux automatically
  on every GitHub release.
- **MSI**: `cargo install cargo-wix`, then `cargo wix` if you prefer an `.msi`.
