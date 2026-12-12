//! Format constants, "core" header (immutable), footer and index.
//!
//! Envelope encryption: a random master key (MFK) encrypts the data; the MFK
//! is wrapped in a rewritable **keyslot region** (see `keyslot.rs`), so
//! changing the password/keyfile does not require re-encrypting the data.
//!
//! Versions: **v4** is always written; **v3** stays readable (and key
//! operations also work on v3 archives). The encoding lives in
//! `codec.rs`. See `docs/FORMAT_SPEC.md`.

use std::io::{Read, Write};

use crate::codec::{Dec, Enc, LenWidth};
use crate::compress;
use crate::error::{AxError, Result};
use crate::keyslot::SLOT_REGION_LEN;

/// Leading magic of the current format (v4).
pub const MAGIC: [u8; 8] = *b"AXCRYPT4";
/// Magic of format v3 (read only).
pub const MAGIC_V3: [u8; 8] = *b"AXCRYPT3";
/// Format version that is written.
pub const FORMAT_VERSION: u16 = 4;
/// Previous version, still readable.
pub const FORMAT_V3: u16 = 3;
/// Fixed length of the header body (same in v3 and v4).
pub const HEADER_BODY_LEN: usize = 85;
/// Fixed length of the footer body (same in v3 and v4).
pub const FOOTER_BODY_LEN: usize = 40;
/// Footer magic.
pub const FOOTER_MAGIC: [u8; 4] = *b"AXCF";

pub const AEAD_XCHACHA20POLY1305: u8 = 1;
pub const COMPRESS_ZSTD: u8 = 1;
pub const KDF_ARGON2ID: u8 = 1;

pub mod flags {
    /// At least one slot requires a keyfile.
    pub const KEYFILE_REQUIRED: u32 = 1 << 0;
    pub const SIGNED: u32 = 1 << 1;
}

/// Chunking parameters (FastCDC), in bytes.
pub const CDC_MIN: u32 = 16 * 1024;
pub const CDC_AVG: u32 = 64 * 1024;
pub const CDC_MAX: u32 = 256 * 1024;

/// Default Argon2id parameters.
pub const ARGON_MEM_KIB: u32 = 1_048_576; // 1 GiB
pub const ARGON_ITERS: u32 = 3;
pub const ARGON_LANES: u8 = 4;

/// Upper limits accepted for the Argon2id parameters of a slot.
///
/// The parameters are stored in clear in the slot and cannot be
/// authenticated before the KDF has run: without limits, a flipped bit
/// (damage or tampering) could ask for tens of GiB of RAM or billions of
/// iterations. Well above the `strong` profile (1 GiB, 3 iterations, 4 lanes).
pub const MAX_ARGON_MEM_KIB: u32 = 4 * 1024 * 1024; // 4 GiB
pub const MAX_ARGON_ITERS: u32 = 32;
pub const MAX_ARGON_LANES: u8 = 16;

/// `true` if the parameters are within the accepted limits.
pub fn argon_params_ok(mem_kib: u32, iters: u32, lanes: u8) -> bool {
    mem_kib <= MAX_ARGON_MEM_KIB
        && (1..=MAX_ARGON_ITERS).contains(&iters)
        && (1..=MAX_ARGON_LANES).contains(&lanes)
}

/// Argon2id parameters used to wrap the MFK in a slot.
#[derive(Clone, Copy, Debug)]
pub struct ArgonParams {
    pub mem_kib: u32,
    pub iters: u32,
    pub lanes: u8,
}

impl ArgonParams {
    /// Heavy setting recommended for real use (~1 GiB).
    pub fn strong() -> Self {
        ArgonParams {
            mem_kib: ARGON_MEM_KIB,
            iters: ARGON_ITERS,
            lanes: ARGON_LANES,
        }
    }

    /// Light setting for tests/debugging (NOT for real use).
    pub fn fast() -> Self {
        ArgonParams {
            mem_kib: 8 * 1024,
            iters: 1,
            lanes: 1,
        }
    }
}

/// "Core" header: immutable after creation. It is the AAD of the data and is
/// covered by the signature. It does NOT contain the keyslot region (which is rewritable).
///
/// Every field has a fixed size ([`HEADER_BODY_LEN`] bytes), so
/// `slot_region_start` can be fixed without circular dependencies.
#[derive(Debug, Clone)]
pub struct CoreHeader {
    pub format_version: u16,
    pub flags: u32,
    pub aead_algo: u8,
    pub compress_algo: u8,
    pub kdf_algo: u8,
    pub cdc_min: u32,
    pub cdc_avg: u32,
    pub cdc_max: u32,
    pub signer_pubkey: [u8; 32],
    pub archive_id: [u8; 16],
    pub slot_region_start: u64,
    pub slot_region_len: u64,
}

fn magic_for(version: u16) -> Result<[u8; 8]> {
    match version {
        FORMAT_VERSION => Ok(MAGIC),
        FORMAT_V3 => Ok(MAGIC_V3),
        _ => Err(AxError::BadMagic),
    }
}

impl CoreHeader {
    /// Body bytes (without the magic), used as AAD.
    pub fn body_bytes(&self) -> Vec<u8> {
        // Fixed-size fields only: the length width does not matter.
        let mut e = Enc::new(LenWidth::U32);
        e.u16(self.format_version);
        e.u32(self.flags);
        e.u8(self.aead_algo);
        e.u8(self.compress_algo);
        e.u8(self.kdf_algo);
        e.u32(self.cdc_min);
        e.u32(self.cdc_avg);
        e.u32(self.cdc_max);
        e.raw(&self.signer_pubkey);
        e.raw(&self.archive_id);
        e.u64(self.slot_region_start);
        e.u64(self.slot_region_len);
        let b = e.finish();
        debug_assert_eq!(b.len(), HEADER_BODY_LEN);
        b
    }

    fn decode(body: &[u8]) -> Result<CoreHeader> {
        let mut d = Dec::new(body, LenWidth::U32);
        let h = CoreHeader {
            format_version: d.u16()?,
            flags: d.u32()?,
            aead_algo: d.u8()?,
            compress_algo: d.u8()?,
            kdf_algo: d.u8()?,
            cdc_min: d.u32()?,
            cdc_avg: d.u32()?,
            cdc_max: d.u32()?,
            signer_pubkey: d.array()?,
            archive_id: d.array()?,
            slot_region_start: d.u64()?,
            slot_region_len: d.u64()?,
        };
        d.finish()?;
        Ok(h)
    }

    /// Fixed length of the serialized body.
    pub fn body_len() -> usize {
        HEADER_BODY_LEN
    }

    /// Offset where the keyslot region starts: `8 (magic) + 4 (len) + body`.
    pub fn slot_region_start_for_body_len(body_len: usize) -> u64 {
        (8 + 4 + body_len) as u64
    }

    /// Length width used by the index of this version.
    pub fn len_width(&self) -> LenWidth {
        if self.format_version >= FORMAT_VERSION {
            LenWidth::U32
        } else {
            LenWidth::U64
        }
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> Result<Vec<u8>> {
        let body = self.body_bytes();
        w.write_all(&magic_for(self.format_version)?)?;
        w.write_all(&(body.len() as u32).to_le_bytes())?;
        w.write_all(&body)?;
        Ok(body)
    }

    /// Reads and validates the header (v4 or v3). Also returns the body bytes
    /// exactly as they are on disk (they are the AAD).
    pub fn read_from<R: Read>(r: &mut R) -> Result<(CoreHeader, Vec<u8>)> {
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        let version = if magic == MAGIC {
            FORMAT_VERSION
        } else if magic == MAGIC_V3 {
            FORMAT_V3
        } else {
            return Err(AxError::BadMagic);
        };
        let mut len_buf = [0u8; 4];
        r.read_exact(&mut len_buf)?;
        // Fixed size: no allocation is driven by a header that has not been
        // verified yet.
        if u32::from_le_bytes(len_buf) as usize != HEADER_BODY_LEN {
            return Err(AxError::Corrupt("invalid header length"));
        }
        let mut body = vec![0u8; HEADER_BODY_LEN];
        r.read_exact(&mut body)?;
        let header = CoreHeader::decode(&body)?;
        if header.format_version != version {
            return Err(AxError::BadMagic);
        }
        if header.aead_algo != AEAD_XCHACHA20POLY1305 {
            return Err(AxError::UnsupportedAlgo("aead"));
        }
        if header.compress_algo != COMPRESS_ZSTD {
            return Err(AxError::UnsupportedAlgo("compress"));
        }
        if header.kdf_algo != KDF_ARGON2ID {
            return Err(AxError::UnsupportedAlgo("kdf"));
        }
        if header.slot_region_start != Self::slot_region_start_for_body_len(HEADER_BODY_LEN)
            || header.slot_region_len != SLOT_REGION_LEN as u64
        {
            return Err(AxError::Corrupt("invalid keyslot region"));
        }
        Ok((header, body))
    }
}

/// Footer with the offsets needed to find the index and the stream.
#[derive(Debug, Clone)]
pub struct Footer {
    pub chunk_count: u64,
    pub chunk_stream_off: u64,
    pub index_off: u64,
    pub index_ct_len: u64,
    pub total_orig_size: u64,
}

impl Footer {
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut e = Enc::new(LenWidth::U32);
        e.u64(self.chunk_count);
        e.u64(self.chunk_stream_off);
        e.u64(self.index_off);
        e.u64(self.index_ct_len);
        e.u64(self.total_orig_size);
        e.finish()
    }

    pub fn decode(body: &[u8]) -> Result<Footer> {
        if body.len() != FOOTER_BODY_LEN {
            return Err(AxError::Corrupt("invalid footer length"));
        }
        let mut d = Dec::new(body, LenWidth::U32);
        let f = Footer {
            chunk_count: d.u64()?,
            chunk_stream_off: d.u64()?,
            index_off: d.u64()?,
            index_ct_len: d.u64()?,
            total_orig_size: d.u64()?,
        };
        d.finish()?;
        Ok(f)
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> Result<()> {
        let body = self.body_bytes();
        w.write_all(&body)?;
        w.write_all(&(body.len() as u32).to_le_bytes())?;
        w.write_all(&FOOTER_MAGIC)?;
        Ok(())
    }

    /// Reads the footer from the end of the file (signature already removed).
    pub fn read_tail(buf_without_sig: &[u8]) -> Result<Footer> {
        let n = buf_without_sig.len();
        if n < 8 {
            return Err(AxError::Corrupt("file too short for the footer"));
        }
        if buf_without_sig[n - 4..n] != FOOTER_MAGIC {
            return Err(AxError::Corrupt("footer magic missing"));
        }
        let len = u32::from_le_bytes(buf_without_sig[n - 8..n - 4].try_into().unwrap()) as usize;
        if len != FOOTER_BODY_LEN || n < 8 + len {
            return Err(AxError::Corrupt("footer truncated or invalid"));
        }
        Footer::decode(&buf_without_sig[n - 8 - len..n - 8])
    }
}

/// Modification time of a file: seconds (negative too, before 1970) and
/// nanoseconds relative to the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileTime {
    pub secs: i64,
    pub nanos: u32,
}

impl FileTime {
    pub fn from_system(t: std::time::SystemTime) -> Option<FileTime> {
        use std::time::UNIX_EPOCH;
        match t.duration_since(UNIX_EPOCH) {
            Ok(d) => Some(FileTime {
                secs: i64::try_from(d.as_secs()).ok()?,
                nanos: d.subsec_nanos(),
            }),
            Err(e) => {
                // before 1970: normalize to positive nanos
                let d = e.duration();
                let mut secs = -i64::try_from(d.as_secs()).ok()?;
                let mut nanos = d.subsec_nanos();
                if nanos > 0 {
                    secs -= 1;
                    nanos = 1_000_000_000 - nanos;
                }
                Some(FileTime { secs, nanos })
            }
        }
    }

    pub fn to_system(self) -> Option<std::time::SystemTime> {
        use std::time::{Duration, UNIX_EPOCH};
        if self.nanos >= 1_000_000_000 {
            return None;
        }
        if self.secs >= 0 {
            UNIX_EPOCH.checked_add(Duration::new(self.secs as u64, self.nanos))
        } else {
            UNIX_EPOCH
                .checked_sub(Duration::from_secs(self.secs.unsigned_abs()))?
                .checked_add(Duration::from_nanos(self.nanos as u64))
        }
    }
}

/// Index (catalog) of the files, serialized and then encrypted.
///
/// `chunk_offsets[i]` = offset in the file of the record of block `i` (start
/// of the nonce). Used for random access to blocks during streaming
/// extraction (bounded memory).
#[derive(Debug, Clone, Default)]
pub struct IndexPlaintext {
    pub entries: Vec<FileEntry>,
    pub chunk_offsets: Vec<u64>,
}

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    /// Modification time (v4 only; `None` in v3 archives).
    pub mtime: Option<FileTime>,
    pub chunks: Vec<u64>,
    pub blake3: [u8; 32],
}

/// Minimum bytes of an index entry (for the anti-allocation checks).
const MIN_ENTRY_V4: usize = 4 + 8 + 4 + 1 + 4 + 32;
const MIN_ENTRY_V3: usize = 8 + 8 + 4 + 8 + 32;

impl IndexPlaintext {
    /// v4 encoding: structure with `u32` lengths, then compressed (zstd with a
    /// raw fallback, like the blocks) before being encrypted.
    pub fn encode_v4(&self, zstd_level: i32) -> Result<Vec<u8>> {
        let mut e = Enc::new(LenWidth::U32);
        e.len(self.entries.len())?;
        for f in &self.entries {
            e.str(&f.path)?;
            e.u64(f.size);
            e.u32(f.mode);
            match f.mtime {
                Some(t) => {
                    e.u8(1);
                    e.i64(t.secs);
                    e.u32(t.nanos);
                }
                None => e.u8(0),
            }
            e.len(f.chunks.len())?;
            for &c in &f.chunks {
                e.u64(c);
            }
            e.raw(&f.blake3);
        }
        e.len(self.chunk_offsets.len())?;
        for &o in &self.chunk_offsets {
            e.u64(o);
        }
        compress::compress_block(&e.finish(), zstd_level)
    }

    /// Decodes the (already decrypted) index according to the archive version.
    pub fn decode(bytes: &[u8], version: u16) -> Result<IndexPlaintext> {
        if version >= FORMAT_VERSION {
            let plain = compress::decompress_block(bytes)?;
            Self::decode_v4(&plain)
        } else {
            Self::decode_v3(bytes)
        }
    }

    fn decode_v4(b: &[u8]) -> Result<IndexPlaintext> {
        let mut d = Dec::new(b, LenWidth::U32);
        let n = d.len(MIN_ENTRY_V4)?;
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            let path = d.string()?;
            let size = d.u64()?;
            let mode = d.u32()?;
            let mtime = match d.u8()? {
                0 => None,
                1 => Some(FileTime {
                    secs: d.i64()?,
                    nanos: d.u32()?,
                }),
                _ => return Err(AxError::Decode("invalid time field")),
            };
            let chunks = d.u64_vec()?;
            let blake3 = d.array()?;
            entries.push(FileEntry {
                path,
                size,
                mode,
                mtime,
                chunks,
                blake3,
            });
        }
        let chunk_offsets = d.u64_vec()?;
        d.finish()?;
        Ok(IndexPlaintext {
            entries,
            chunk_offsets,
        })
    }

    /// v3 layout (identical to bincode 1.x): `u64` lengths, no mtime,
    /// no compression.
    fn decode_v3(b: &[u8]) -> Result<IndexPlaintext> {
        let mut d = Dec::new(b, LenWidth::U64);
        let n = d.len(MIN_ENTRY_V3)?;
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            let path = d.string()?;
            let size = d.u64()?;
            let mode = d.u32()?;
            let chunks = d.u64_vec()?;
            let blake3 = d.array()?;
            entries.push(FileEntry {
                path,
                size,
                mode,
                mtime: None,
                chunks,
                blake3,
            });
        }
        let chunk_offsets = d.u64_vec()?;
        d.finish()?;
        Ok(IndexPlaintext {
            entries,
            chunk_offsets,
        })
    }
}
