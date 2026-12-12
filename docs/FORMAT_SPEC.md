# `.axc` format specification (AXCrypt Archive)

Format version: **4** (written since 1.0.1). **v3** remains readable.
Magic: `AXCRYPT4` (v4), `AXCRYPT3` (v3, read-only).

> All integers are **little-endian**. All cryptographic primitives are
> standard and well reviewed: no home-made algorithms. Security comes
> **entirely from the key** (Kerckhoffs's principle), not from keeping the
> format secret. This document is public on purpose.

## What is new in v4

- **Custom binary encoding** (no serde/bincode): layout documented below,
  defensive decoder (limits on every length, no trailing bytes).
- **Compact index**: `u32` lengths instead of `u64`, then compressed with zstd
  before encryption.
- File **modification time** stored and restored on extraction.
- **Strict validation** before signature checks: fixed-size header and footer,
  key slot region at a fixed position, Argon2id parameters within upper
  bounds.

v3 archives can be opened, extracted and accept `changepw`/`addkey`/`rmkey`
(staying v3). Recreating them as v4 is only needed to get modification times.

## Envelope encryption

A **random master key** (MFK, 32 bytes) encrypts all the data. The MFK is not
derived from the password: it is **wrapped** by one or more passwords/keyfiles
in a **key slot region**. Benefits:

- **Changing the password is instant**: only the MFK (a few dozen bytes) is
  re-wrapped, with no recompression or re-encryption of the data.
- **Multiple access keys**: up to 8 slots (different passwords/keyfiles) open
  the same archive (useful for a backup password).

---

## 1. Cryptographic primitives

| Role                          | Algorithm                       |
|-------------------------------|---------------------------------|
| KEK derivation from password  | Argon2id                        |
| Combination with keyfile      | BLAKE3 keyed hash               |
| Data subkey derivation        | BLAKE3 derive_key (KDF)         |
| Authenticated encryption      | XChaCha20-Poly1305 (24 B nonce) |
| Deduplication hash            | BLAKE3-256                      |
| Key slot list MAC             | BLAKE3 keyed hash (MFK as key)  |
| Archive signature             | Ed25519                         |
| Compression                   | zstd                            |

---

## 2. Key hierarchy

```
Master data key (MFK)  ──► random, 32 bytes, generated once
        │
        ├─ data_key  = derive_key("axcrypt v3 data key",  MFK)   encrypts the blocks
        └─ index_key = derive_key("axcrypt v3 index key", MFK)   encrypts the index

For each key slot i:
   password ─► Argon2id(salt_i, params_i) ─► pw_key
                                               │  + keyfile (keyed_hash)
                                               ▼
                                     KEK_i (key-encryption key)
   wrapped_i = XChaCha20Poly1305.encrypt(KEK_i, nonce_i, aad = core header, MFK)
```

Opening = trying the slots with (password + keyfile) until one decrypts the
MFK.

The Ed25519 **signing key** is a separate identity (`axcrypt keygen`) kept by
the user. Its public key is stored in the header; the private key signs.

---

## 3. File layout

```
┌──────────────────────────────────────────────────────────────┐
│ MAGIC (8) + u32 len + CoreHeader (immutable, AAD, signed)     │
├──────────────────────────────────────────────────────────────┤
│ Key slot region (fixed size, REWRITABLE, not signed)          │
├──────────────────────────────────────────────────────────────┤
│ Chunk Stream       (ChunkRecords encrypted with data_key)     │
├──────────────────────────────────────────────────────────────┤
│ Encrypted Index    (file catalog, encrypted with index_key)   │
├──────────────────────────────────────────────────────────────┤
│ Footer             (offsets and counts, in clear)             │
├──────────────────────────────────────────────────────────────┤
│ Signature          (Ed25519, 64 B)                            │
└──────────────────────────────────────────────────────────────┘
```

### 3.0 Binary encoding

Little-endian integers; fixed-size arrays written raw; sequences and strings
(UTF-8) prefixed by their length: **`u32` in v4**, `u64` in v3 (the v3 layout
is the one bincode 1.x produced, now decoded by hand). The decoder rejects
lengths larger than the remaining bytes, truncated data and trailing bytes.

### 3.1 CoreHeader (immutable)

`format_version(u16)`, `flags(u32)`, `aead/compress/kdf algo (u8)`,
`cdc_min/avg/max (u32)`, `signer_pubkey[32]`, `archive_id[16]`,
`slot_region_start(u64)`, `slot_region_len(u64)`.

All fields have a fixed size: the body is always **85 bytes** (v3 and v4), so
`slot_region_start = 8 + 4 + 85 = 97` with no circular dependency. The
serialized body is the **AAD** for data, index and slot wrapping.

When reading (even before verifying the signature) the following are
rejected: unknown magic, `u32 len` other than 85, `format_version` not matching
the magic, unknown algorithms, `slot_region_start`/`slot_region_len` other than
the fixed values.

### 3.2 Key slot region (fixed size, rewritable)

`MAX_SLOTS = 8` reserved slots + a trailing MAC (32 B). Each slot (99 B):

| Field          | Type        |
|----------------|-------------|
| `used`         | `u8`        |
| `argon_mem_kib`| `u32`       |
| `argon_iters`  | `u32`       |
| `argon_lanes`  | `u8`        |
| `flags`        | `u8` (bit0 = keyfile required) |
| `salt`         | `[u8;16]`   |
| `nonce`        | `[u8;24]`   |
| `wrapped`      | `[u8;48]`   (MFK 32 + tag 16) |

Argon2id parameters are in clear and cannot be authenticated before the KDF,
so they have upper bounds: `argon_mem_kib ≤ 4 GiB`, `1 ≤ argon_iters ≤ 32`,
`1 ≤ argon_lanes ≤ 16`. An out-of-bounds (damaged) slot is skipped: a flipped
bit cannot request tens of GiB of RAM or hours of computation.

`MAC = BLAKE3::keyed_hash(MFK, bytes_of_all_slots)`: once the MFK is recovered
from a valid slot, the MAC detects tampering with the access list.

Since it has a fixed size and sits right after the header, the region is
**rewritten in place** (change password / add / remove key) without moving the
data.

### 3.3 ChunkRecord

```
[ nonce(24) ][ ct_len(u32) ][ ciphertext (tag included) ]
```
`ciphertext = XChaCha20Poly1305.encrypt(data_key, nonce, aad = core||archive_id||index, [flag||payload])`
with `flag` 0x01 = zstd, 0x00 = raw (incompressible blocks). Blocks are
deduplicated by BLAKE3: an identical block is stored only once.

### 3.4 Encrypted Index

Records like the blocks: `[nonce(24)][ct_len(u32)][ciphertext]`, encrypted with
`index_key` (aad = core||"INDEX"). No file name is readable without the key.

**v4** plaintext = `[flag] || payload` (flag 0x01 zstd, 0x00 raw) where the
payload is:

```
u32 n_entries
  for each entry:
    u32 len + path (UTF-8)
    u64 size
    u32 mode
    u8  has_mtime  (0 | 1)
    [i64 mtime_secs, u32 mtime_nanos]   if has_mtime = 1
    u32 n_chunks + u64 chunk_id × n
    [u8;32] blake3 of the file
u32 n_offsets + u64 chunk_offset × n
```

**v3** plaintext: same structure with `u64` lengths, without `has_mtime`/mtime
and without the compression flag.

### 3.5 Footer

`chunk_count`, `chunk_stream_off`, `index_off`, `index_ct_len`,
`total_orig_size` (5 × `u64` = **40 bytes**, v3 and v4), then `u32 len` (must
be 40) and `FOOTER_MAGIC = "AXCF"`.

### 3.6 Signature

`Ed25519.sign(signer_privkey, BLAKE3(file WITHOUT the key slot region and
WITHOUT the signature))`. Excluding the key slots from the signature means that
changing the password or the access keys **does not invalidate the
signature**: the signature authenticates *the data and the structure*, while
each key slot is authenticated on its own (AEAD) and the list is covered by the
MFK-keyed MAC. During verification an expected `signer_pubkey` can be required
(`--trust`) to reject other people's archives.

---

## 4. Operations

- **PACK**: generate MFK and archive_id → write CoreHeader → create slot 0
  from (password + keyfile) → derive data/index keys → chunking (parallel) →
  dedup → block compression + encryption (parallel) → encrypted index →
  footer → signature.
- **UNPACK**: verify signature (+ trust) → open a slot → MFK → data/index
  keys → read footer → decrypt blocks → rebuild and verify the BLAKE3 of each
  file → write → restore the modification time (v4).
- **CHANGEPW / ADDKEY / RMKEY**: open a slot to recover the MFK, then rewrite
  **only** the key slot region in place. No data re-encryption, signature
  intact. The last slot cannot be removed.

---

## 5. Security notes

- **Compress-then-encrypt order**: correct; encrypted data is incompressible.
- **Realistic attack**: nobody breaks XChaCha20/Argon2id, they guess the
  password. Defense: heavy Argon2id (default ~1 GiB) + a 256-bit keyfile.
- **Signature vs key slots**: the signature does not cover the key slots; an
  attacker without a valid key cannot add a slot (the MFK is required), and
  removing/altering slots is detected by the MAC on opening. A possible
  disruption (DoS) of the access list alone remains: acceptable for personal
  use, and documented.
- **Zeroize**: MFK, KEK, passwords and derived keys are zeroed after use.
- **Compression side channels** (CRIME/BREACH): they do not apply to offline,
  non-adaptive use; worth remembering if a network mode is ever added.

---

## 6. Streaming

Pack and unpack work **with bounded memory**: one block at a time,
incremental chunking (FastCDC StreamCDC) and random access to blocks through
the `chunk_offsets` table in the index. Peak RAM stays constant (tens of MB)
regardless of archive size, so inputs larger than available memory are
handled. Measured: ~25 MB peak with both 200 MB and 1 GB of input.

## 7. Robustness tests

The core test suite verifies that **every** altered byte (start and end of the
file plus random samples) and **every** truncation produce a clean error, with
no panic or excessive allocation, and that the real v3 fixture
(`crates/core/tests/fixtures/`) still opens, extracts, changes password and
repairs with its `.rec`.
