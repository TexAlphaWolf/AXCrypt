# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Version numbering note:** after 0.5.2 the project jumped straight to
> 1.0.1. There is no 1.0.0 release and no 0.6.x release: the work previously
> drafted as 0.6.0 and 0.6.1 was never tagged and shipped as part of 1.0.1.

## [1.2.0] - 2026-12-12

### Added
- **English and Italian interface** for the CLI and the GUI, with English as
  the default. The language follows the system language (Italian on an
  Italian system, English otherwise) and can be chosen explicitly:
  - CLI: new global `--lang en|it` flag; help texts, prompts, messages and
    errors follow it.
  - GUI: new **Settings** tab with *Automatic*, *English* and *Italiano*;
    the choice applies immediately and is saved between runs.
- New `axcrypt-i18n` crate with the translation table (every key has both
  an English and an Italian text, checked by a test) and the translation of
  core errors.

### Changed
- All source code comments are now in English, and the core's own error
  messages and diagnostic details are English. Test fixtures are unchanged.
- The Windows installer is now in English by default, with Italian available,
  and the installer scripts, Git hook, workflow step names and repository
  config files are commented in English.
- **License changed to MIT** (previously a proprietary all-rights-reserved
  license); `Cargo.toml`, the README and `CONTRIBUTING.md` were updated, and
  pull requests are now welcome.
- The archive format is unchanged; all compatibility tests still pass.
- `SECURITY.md`: 1.2.x is now the supported line, 1.1.x gets critical fixes
  only.
- Dependencies updated: `clap` 4.6.10, `zstd` 0.14.5, `anyhow` 1.0.105,
  `blake3` 1.8.9.

### Removed
- The unused `ripristino/` and `test/` folders with leftover sample files.

### CI
- The security audit workflow runs `cargo audit` directly (cargo-audit
  0.23.0, installed with `--locked` and cached) instead of
  `rustsec/audit-check@v2`, whose latest release still runs on the
  deprecated Node.js 20. It still fails on vulnerabilities, and scheduled
  runs open an issue when advisories are found. The other actions already
  run on Node.js 24.

## [1.1.2] - 2026-12-12

### Security
- Bump `ed25519-dalek` to 3.0.0 and `curve25519-dalek` to 5.1.0
  (RUSTSEC-2026-0620: incorrect scalar multiplication in the AVX-512
  backend); fixes #19. The archive and signature format is unchanged:
  archives signed by earlier versions still verify, and new tests check a
  v1.1.1 archive and a fixed reference signature.

### Changed
- Signing keys are generated from a 32-byte seed drawn from the system RNG
  (same construction as before), so `ed25519-dalek` no longer needs its
  `rand_core` feature.
- Yanked transitive dependencies updated (`serde` 1.0.230,
  `pin-project-lite` 0.2.19, `owned_ttf_parser` 0.25.3).

## [1.1.1] - 2026-12-12

### Changed
- All crates (`axcrypt-core`, `axcrypt-cli`, `axcrypt-gui`) now share a single
  version, inherited from `[workspace.package]`. Previously they carried
  unrelated versions (core 0.3.0, GUI 0.2.0, CLI 0.1.0), so
  `axcrypt --version` did not match the release.
- The installer's default version now matches the release (the release
  workflow still passes the version from the tag).
- Changelog and `Cargo.toml` comments translated to English; the changelog now
  covers 1.0.1 and 1.1.0.
- Documentation translated to English: `README.md`, `CONTRIBUTING.md`,
  `SECURITY.md`, `installer/README.md` and everything in `docs/`. The CLI and
  GUI text is still in Italian.
- Documentation no longer refers to the never-released 0.6.x versions; it now
  cites 1.0.1 where those changes actually shipped. The supported versions in
  `SECURITY.md` are now 1.1.x (and 1.0.x for critical fixes).

### Fixed
- `installer/README.md`: the `pack.ps1`/`sign.ps1` example paths were garbled;
  the static CRT section described a `.cargo\config.toml` that is not in the
  repository and now shows how to add it.
- `docs/ARCHITECTURE.md`: the roadmap said format v4 used bincode/serde (it
  does not), and the GUI was still described as a skeleton.

## [1.1.0] - 2026-11-24

### Added
- **GUI**: the archive input can now be either a single file or a whole
  folder (#18).

### Changed
- **GUI**: updated `eframe` to 0.37.0.

## [1.0.1] - 2026-11-24

### Added
- **Archive format v4** (`AXCRYPT4`): a custom, documented binary encoding
  (see `docs/FORMAT_SPEC.md`) that no longer depends on `serde`/`bincode`.
- More compact index: `u32` lengths and zstd compression before encryption
  (more than 50% smaller on archives with many files).
- File **modification times** are stored in the archive and restored on
  extraction.
- Robustness tests: every altered byte and every truncation must produce a
  clean error; fixture of a real v3 archive for compatibility tests.
- **Packing and signing of release binaries**: the pipeline compresses the
  executables with UPX (`installer/pack.ps1`) and signs them, installer
  included, with an Authenticode SHA-256 signature plus timestamp
  (`installer/sign.ps1`).
- `installer/make-test-cert.ps1`: self-signed certificate to try the signing
  pipeline locally.
- `docs/SIGNING.md`: guide to packing, signing and choosing a certificate.
- `.cargo/audit.toml`: documented exceptions for advisories that have no fixed
  version yet (`ttf-parser`, and `zbus_names`/`zvariant`/`zvariant_derive`,
  which are Linux-only and not built on Windows).

### Changed
- **v3 archives remain readable** (extraction, `list`, `info`, `changepw`,
  `addkey`, `rmkey`, `repair`). New archives are always v4.
- v2 `.rec` files remain valid (same layout, now encoded without bincode).
- Removed the `serde` and `bincode` dependencies from the core: cargo-audit no
  longer reports anything in the core.
- `release.yml`: UPX packing and signing run only when a certificate is
  configured (`SIGN_PFX_BASE64` / `SIGN_PFX_PASSWORD` secrets). Packing and
  signing go together, so without a certificate the release is published
  uncompressed and unsigned, avoiding antivirus false positives. The installer
  version now comes from the tag.
- Installer: version is a parameter (`/DAppVersion=...`), with VersionInfo
  fields.
- Updated dependencies, including `clap`, `rpassword`, `walkdir`, `zeroize`
  and `zstd`.

### Security
- Bumped `url` to 2.5.9 (RUSTSEC-2026-0592).
- Upper bounds on the Argon2id parameters read from key slots (4 GiB,
  32 iterations, 16 lanes). Previously a single flipped bit in a slot could
  trigger an allocation of tens of GiB (crash) or billions of iterations
  (hang).
- Header and footer are validated at a fixed size before any allocation; fixed
  a possible underflow when reading the footer of malformed files.

## [0.5.2] - 2026-11-03

### Changed
- **GUI**: updated to `eframe`/`egui` 0.36.2 (from 0.28) and `rfd` 0.17.2.
  Ported to the new APIs (`App::ui`, `Panel`, `CornerRadius`, `Frame::NONE`)
  with theme and features unchanged. cargo-audit warnings on the GUI dropped
  from 9 to 4: what remains is `ttf-parser` (egui fonts, no upstream
  alternative) and `zbus_names`/`zvariant`/`zvariant_derive` (Linux only, not
  built on Windows).

### Fixed
- GUI: the status dot and the password generator arrow symbols were missing
  from the egui fonts and showed up as empty boxes; the dot is now drawn and
  the arrow uses a supported glyph.

## [0.5.1] - 2026-11-03

### Changed
- **Recovery record**: replaced the `reed-solomon-erasure` library with
  `reed-solomon-simd` (maintained and faster). This removes from the core the
  dependencies flagged by cargo-audit: `lru` (unsound, RUSTSEC-2026-0253) and
  `instant` (unmaintained, RUSTSEC-2024-0384).
- Finer recovery granularity: up to 1024 data blocks (previously 200), so
  scattered damage consumes less parity.
- `.rec` format **v2**: `.rec` files created with 0.5.0 must be regenerated
  with `axcrypt protect`. `.axc` archives are unchanged.
- zstd updated to 0.14.

### Security
- CI with minimal permissions (`contents: read`), Dependabot and dependency
  auditing (cargo-audit) enabled.

## [0.5.0] - 2026-11-03

### Added
- **Core**: `.axc` format with block deduplication (FastCDC) + zstd,
  XChaCha20-Poly1305 authenticated encryption, Argon2id key derivation and
  Ed25519 archive signatures.
- **Envelope encryption (key slots)**: a random master key wrapped by
  password + keyfile; instant password change and up to 8 access keys.
- **Streaming**: memory-bounded pack/unpack (~25 MB peak even on archives over
  1 GB), with a block offset table.
- **Recovery record**: Reed-Solomon parity in a `.rec` sidecar (`protect` /
  `repair`).
- **Password generator** with strength estimation.
- **CLI** `axcrypt`: keygen, makekeyfile, pack, unpack, list, info, changepw,
  addkey, rmkey, protect, repair.
- **GUI** built with egui/eframe (dark theme, built-in generator, background
  operations).
- **Multithreading** (rayon) for block compression and encryption.
- Windows installer (Inno Setup), CI and release pipeline on GitHub Actions.

### Security
- Keys and secrets are zeroed in memory (zeroize).
- Metadata (file names included) is encrypted; signatures are checked against
  a trusted signer (`--trust`).

[1.2.0]: https://github.com/TexAlphaWolf/AXCrypt/compare/v1.1.2...v1.2.0
[1.1.2]: https://github.com/TexAlphaWolf/AXCrypt/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/TexAlphaWolf/AXCrypt/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/TexAlphaWolf/AXCrypt/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/TexAlphaWolf/AXCrypt/compare/v0.5.2...v1.0.1
[0.5.2]: https://github.com/TexAlphaWolf/AXCrypt/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/TexAlphaWolf/AXCrypt/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/TexAlphaWolf/AXCrypt/releases/tag/v0.5.0
