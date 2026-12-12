# AXCrypt architecture

## Workspace

Cargo monorepo with three crates:

```
axcrypt/
├─ Cargo.toml              workspace
├─ rust-toolchain.toml     stable MSVC toolchain
├─ docs/
│  ├─ FORMAT_SPEC.md       .axc format specification
│  ├─ SIGNING.md           packing and signing of release binaries
│  └─ ARCHITECTURE.md      this file
└─ crates/
   ├─ core/                library: all the logic (format, crypto, I/O)
   ├─ i18n/                interface translations (English, Italian)
   ├─ cli/                 command-line binary (axcrypt)
   └─ gui/                 graphical interface (egui/eframe)
```

The **core** knows nothing about the CLI or the GUI: it exposes a clean API that
both front ends reuse. Keeping a secure core separate from the interface is
what makes the design robust, not hand-obfuscated code.

The **i18n** crate holds every message the CLI and the GUI show, in English
(default) and Italian, plus the translation of core errors. The language
follows the system locale unless the user picks one (`--lang` in the CLI,
Settings in the GUI). The core stays language-neutral: its own error texts
are English diagnostics.

## Core modules

| Module         | Responsibility                                                       |
|----------------|----------------------------------------------------------------------|
| `error.rs`     | Single error type (`AxError`) built with `thiserror`.                |
| `format.rs`    | Constants, `CoreHeader`, `Footer`, `ArgonParams`, (de)serialization. |
| `keys.rs`      | Argon2id (KEK), keyfile combination, MFK, data subkeys.              |
| `keyslot.rs`   | Envelope encryption: slots wrapping the MFK, MAC, opening.           |
| `crypto.rs`    | AEAD wrapper (XChaCha20-Poly1305) and Ed25519 sign/verify.           |
| `chunk.rs`     | FastCDC + `hash → index` deduplication map.                          |
| `compress.rs`  | zstd with a "raw" fallback for incompressible blocks.                |
| `archive.rs`   | pack/unpack (rayon multithreading), read_index, changepw/addkey/rmkey.|
| `recovery.rs`  | Recovery record: Reed-Solomon parity in a `.rec` sidecar.            |
| `identity.rs`  | Generation/loading of the signing key pair.                          |
| `lib.rs`       | Re-exports the public API + test suite.                              |

## Data pipeline (PACK)

```
file ─► FastCDC ─► [block] ─► BLAKE3 ─► new? ──no──► reuse index (dedup)
                                  │ yes
                                  ▼
                        zstd (or raw) ─► XChaCha20-Poly1305 ─► ChunkRecord
```

At the end: encrypted index (XChaCha20-Poly1305 with `index_key`) + footer +
Ed25519 signature over the whole file.

## Dependency choices (stable and compatible)

| Crate               | Purpose                          |
|---------------------|----------------------------------|
| `zstd`              | compression                      |
| `chacha20poly1305`  | XChaCha20-Poly1305 AEAD          |
| `argon2`            | Argon2id KDF                     |
| `blake3`            | hash + keyed hash + derive_key   |
| `ed25519-dalek`     | signatures                       |
| `fastcdc`           | content-defined chunking         |
| `reed-solomon-simd` | recovery record parity           |
| `zeroize`           | zeroing keys in memory           |
| `rand`              | salts, nonces, key generation    |
| `clap` (cli)        | argument parsing                 |
| `rpassword` (cli)   | hidden password prompt           |
| `anyhow` (cli)      | command-side error handling      |

Versions are set in the root `Cargo.toml` (`[workspace.dependencies]`) and in
each crate's `Cargo.toml`. Rule: the latest **stable and compatible** release
for the rest of the stack, not necessarily the very latest one.

## Roadmap

Milestones 0.1 to 0.4 were internal development steps; the first tagged
release is 0.5.0. After 0.5.2 the project moved straight to 1.0.1.

1. **v0.1** — core + CLI: pack/unpack/list/info/keygen, dedup, zstd, AEAD,
   signatures, password + keyfile. ✓ done
2. **v0.2** — envelope encryption (key slots), `changepw`/`addkey`/`rmkey`,
   multithreading (rayon) for pack/unpack. ✓ done
3. **v0.3** — streaming pack/unpack (bounded memory, handles archives larger
   than RAM); block offset table for random access. ✓ done
4. **v0.4** — recovery record (Reed-Solomon) in a `.rec` sidecar: `protect`/
   `repair` commands. ✓ done
5. **v0.5** — egui/eframe GUI reusing the core (Create/Extract/Keys/Recovery
   tabs, operations on background threads). ✓ done
6. **v1.0.1** — format v4: custom binary encoding (no bincode/serde), compact
   and compressed index, modification times, strict validation and limits on
   Argon2id parameters; v3 archives still readable. Optional UPX packing and
   Authenticode signing of release binaries. ✓ done
7. **v1.1.0** — GUI: single file or whole folder as archive input; eframe
   0.37. ✓ done

## Recovery record (.rec)

A sidecar separate from the archive (which stays untouched and signed). The
archive is split into `data_count` blocks (up to 1024, of equal size);
`parity_count` Reed-Solomon parity blocks are computed with `reed-solomon-simd`
(GF(2^16), O(n log n) encoding), plus a short hash (BLAKE3, 16 bytes) for each
block. In `repair`, blocks whose hash does not match are treated as "erased"
and rebuilt from parity, as long as the damaged data blocks are no more than
the intact parity blocks. Smaller blocks make scattered damage "cheaper": each
damaged block consumes one parity block.

`.rec` format v2 (magic `AXCREC2`). v1 `.rec` files, created with the old
`reed-solomon-erasure` library, are rejected: regenerate them with `protect`.
`.axc` archives do not change. `protect`/`repair` work in memory (unlike
pack/unpack).

> Note: `cargo run --release --example bench_mem -p axcrypt-core` measures the
> peak RAM of pack, which is useful to verify streaming.

## Note on a "hard to reverse" binary

This is not achieved by mixing languages in the source code: it is done
**after** compilation, on the release binary, with:

- symbol stripping (`[profile.release] strip = "symbols"`),
- `panic = "abort"`, LTO and `opt-level = "z"` for a more compact binary,
- an external packer/obfuscator (for example UPX for packing; control-flow
  obfuscation tools if you want to go further).

A determined reverse engineer will still reach the format: that is why **real
security lies in the key**, not in obfuscation.
