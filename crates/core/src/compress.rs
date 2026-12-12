//! Block compression with zstd and a "raw" fallback for incompressible
//! data (already compressed or encrypted), so a block is never made
//! larger.

use std::io::Cursor;

use crate::error::Result;

/// Flag that precedes the compressed payload of a block.
pub const RAW: u8 = 0x00;
pub const ZSTD: u8 = 0x01;

/// Default zstd compression level (a good trade-off).
pub const DEFAULT_LEVEL: i32 = 9;

/// Compresses a block. Returns `[flag] || payload`, choosing RAW when
/// compression does not reduce the size.
pub fn compress_block(data: &[u8], level: i32) -> Result<Vec<u8>> {
    let compressed = zstd::encode_all(Cursor::new(data), level)?;
    if compressed.len() + 1 < data.len() {
        let mut out = Vec::with_capacity(compressed.len() + 1);
        out.push(ZSTD);
        out.extend_from_slice(&compressed);
        Ok(out)
    } else {
        let mut out = Vec::with_capacity(data.len() + 1);
        out.push(RAW);
        out.extend_from_slice(data);
        Ok(out)
    }
}

/// Reverses `compress_block`: reads the flag and decompresses if needed.
pub fn decompress_block(blob: &[u8]) -> Result<Vec<u8>> {
    if blob.is_empty() {
        return Ok(Vec::new());
    }
    let (flag, payload) = (blob[0], &blob[1..]);
    match flag {
        ZSTD => Ok(zstd::decode_all(Cursor::new(payload))?),
        _ => Ok(payload.to_vec()), // RAW or unknown: treated as raw
    }
}
