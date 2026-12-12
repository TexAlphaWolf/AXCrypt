# AXCrypt — compressed and encrypted archiver

[![CI](https://github.com/TexAlphaWolf/AXCrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/TexAlphaWolf/AXCrypt/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/TexAlphaWolf/AXCrypt?color=ff8a18)](https://github.com/TexAlphaWolf/AXCrypt/releases)
![Rust](https://img.shields.io/badge/rust-stable%20MSVC-orange?logo=rust)
![Platform](https://img.shields.io/badge/platform-Windows-lightgrey?logo=windows)
![License](https://img.shields.io/badge/license-proprietary-red)
![Tests](https://img.shields.io/badge/tests-37%20passed-brightgreen)

Personal archiver with **compression** (block deduplication + zstd) and
two-factor **authenticated encryption** (**password + keyfile**), with Ed25519
**signatures** on archives. Custom `.axc` format, open and documented
(`docs/FORMAT_SPEC.md`).

> **Important, plainly stated.** No lossless algorithm can compress 1 TB of
> arbitrary data into a few GB: Shannon entropy forbids it. Very high ratios
> are possible **only** on redundant data (backups with duplicates), thanks to
> deduplication. Encryption uses standard primitives (XChaCha20-Poly1305,
> Argon2id, Ed25519): security lies in the **key**, not in keeping the format
> secret or obfuscating the code.

## Status

v1.2 — working core, CLI and **GUI**, archive format **v4** (v3 archives are
still readable). Features: **multithreading** (rayon), **envelope encryption**
(instant password change, multiple keys), **streaming** (memory-bounded
pack/unpack, ~25 MB peak even on 1 GB+ archives), **recovery record**
(Reed-Solomon parity), preserved **modification times** and an egui/eframe
graphical interface in English and Italian.

### GUI

```powershell
cargo run --release -p axcrypt-gui
```

A window with tabs: Create archive, Extract, Keys (identity/keyfile/change
password/add/remove key), Recovery (create `.rec` / repair) and Settings. The
archive input can be a single file or a whole folder. Long operations run in
the background, so the interface stays responsive.

### Language

The CLI and the GUI are available in English and Italian. By default they
follow the system language: Italian on a system set to Italian, English
otherwise. To choose a language yourself:

- **GUI**: open **Settings** and pick *Automatic*, *English* or *Italiano*.
  The choice applies immediately and is saved for the next start
  (`%APPDATA%\AXCrypt\settings.ini` on Windows,
  `~/.config/axcrypt/settings.ini` on Linux).
- **CLI**: add `--lang en` or `--lang it` to any command, for example
  `axcrypt --lang it info backup.axc` or `axcrypt pack --help --lang en`.

Messages from the argument parser itself (such as an unknown option) are
always in English.

![AXCrypt interface](docs/gui-preview.png)

## Download

GitHub releases include the `AXCrypt-Setup.exe` installer and the two
executables. Since 1.0.1 release binaries are **compressed** (UPX) and
**signed** (Authenticode) when a certificate is configured. Details on packing
and signing: [`docs/SIGNING.md`](docs/SIGNING.md).

## Build requirements (Windows)

You need the MSVC Build Tools with the C++ workload, and **Rust**. Install Rust
with rustup (once):

```powershell
winget install Rustlang.Rustup
rustup default stable-x86_64-pc-windows-msvc
```

Then, from the project folder:

```powershell
cargo build --release
```

The binary is written to `target\release\axcrypt.exe`.

## Quick start

```powershell
# 1) generate your signing identity (once): creates the key pair
axcrypt keygen --out I:\keys\identity.axid

# 2) create a 256-bit keyfile to keep on a USB drive (once)
axcrypt makekeyfile --out E:\usb\keyfile.bin

# 3) compress + encrypt + sign a folder
axcrypt pack --identity I:\keys\identity.axid --keyfile E:\usb\keyfile.bin `
             --input .\data --output .\backup.axc

# 4) list the contents (requires password + keyfile)
axcrypt list --keyfile E:\usb\keyfile.bin backup.axc

# 5) extract (verifies the signature, then decrypts)
axcrypt unpack --keyfile E:\usb\keyfile.bin `
               --trust I:\keys\identity.axid.pub `
               --input .\backup.axc --output .\restore
```

The password is prompted on screen (hidden input) and never passed on the
command line.

### Key management (instant, no recompression)

```powershell
# change the password of an existing archive
axcrypt changepw .\backup.axc --keyfile E:\usb\keyfile.bin

# add a second password/keyfile that opens the same archive
axcrypt addkey .\backup.axc --keyfile E:\usb\keyfile.bin

# remove an access key (a valid key is needed to authorize it)
axcrypt rmkey .\backup.axc --keyfile E:\usb\keyfile.bin
```

Useful options: `--new-keyfile` to also rotate the keyfile in `changepw`/
`addkey`; `--target-keyfile` in `rmkey` to choose the key to remove. Up to 8
access keys per archive; the last one cannot be removed.

### Recovery record (repairing damaged archives)

Create a `.rec` file with Reed-Solomon parity: if part of the archive gets
corrupted (bad sectors, copy errors), you can rebuild it.

```powershell
# create the recovery record (10% redundancy = tolerates ~10% damaged blocks)
axcrypt protect .\backup.axc --redundancy 10

# repair a damaged archive (writes backup.axc.repaired)
axcrypt repair .\backup.axc
```

The `.rec` is a separate file: keep it next to the archive (or on another
medium). The archive stays untouched and its signature valid. The higher the
redundancy, the more damage it tolerates and the larger the `.rec`.

Note: since 0.5.1 the `.rec` format is at version 2. A `.rec` created with
0.5.0 is rejected: regenerate it with `axcrypt protect` (the archive does not
change). v2 `.rec` files remain valid in 1.x.

### Archive format

Since 1.0.1 new archives use format **v4** (`AXCRYPT4`). v3 archives created
with 0.5.x open and extract normally, and password change and key management
work on them too. To get modification times restored on extraction, recreate
the archive with 1.0.1 or later.

## Security — what it guarantees and what it does not

- **Confidentiality + integrity** of data and metadata (file names included):
  AEAD.
- **Two factors**: without *both* password *and* keyfile, the archive does not
  open.
- **Authenticity**: `--trust` accepts only archives signed by your key.
- It does not protect against: a weak password (use a long password + keyfile),
  simultaneous theft of password and USB drive, or malware on the system while
  you work on plaintext files.

## Development

Before committing, format and check the code (the same checks as CI):

```powershell
cargo fmt --all
cargo clippy -p axcrypt-core --release -- -D warnings
cargo test -p axcrypt-core
```

To automate them, enable the included pre-commit hook (once):

```powershell
git config core.hooksPath .githooks
```

From then on every `git commit` runs `cargo fmt --check` and `cargo clippy` and
stops if something is wrong, so CI holds no surprises.

## CI and releases

Continuous integration runs on GitHub Actions (see `.github/workflows/`):

- **CI** (`ci.yml`): on every push/PR it builds and tests the core on Linux and
  the whole workspace on Windows, and checks formatting and lints.
- **Release** (`release.yml`): pushing a `vX.Y.Z` tag builds the binaries,
  creates the installer with Inno Setup and publishes a Release with
  `AXCrypt-Setup.exe`, `axcrypt.exe` and `axcrypt-gui.exe` attached.

To publish a release, tag the release commit on `main` and push the tag:

```powershell
git tag -a v1.2.0 -m "v1.2.0"
git push origin v1.2.0
```

(`.gitignore` already excludes `target/`, `*.axid`/`*.key` keys, keyfiles and
`*.axc` archives, so they do not end up in the repository by mistake.)

## License

**Proprietary software. Copyright (c) 2026 Tessitore Luca ("TexAlphaWolf").
All rights reserved.** See the [`LICENSE`](LICENSE) file. The code is published
for reference and evaluation only: no right to use, copy, modify or distribute
it is granted without the written consent of the owner.
