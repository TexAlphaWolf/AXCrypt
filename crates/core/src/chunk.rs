//! Content-defined chunking (FastCDC) and deduplication.
//!
//! FastCDC finds block boundaries from the content: inserting or removing
//! bytes at the start of a file moves a few boundaries instead of all of
//! them, so equal blocks stay identical across versions and dedup works.

use std::collections::HashMap;

use fastcdc::v2020::FastCDC;

/// A block found in the file: its range and BLAKE3 hash.
pub struct Chunk {
    pub offset: usize,
    pub length: usize,
    pub hash: [u8; 32],
}

/// Splits `data` into blocks with the FastCDC parameters.
pub fn split(data: &[u8], min: u32, avg: u32, max: u32) -> Vec<Chunk> {
    let mut out = Vec::new();
    for c in FastCDC::new(data, min, avg, max) {
        let slice = &data[c.offset..c.offset + c.length];
        let hash = blake3::hash(slice);
        out.push(Chunk {
            offset: c.offset,
            length: c.length,
            hash: *hash.as_bytes(),
        });
    }
    out
}

/// Deduplication map: block hash → index in the chunk stream.
#[derive(Default)]
pub struct Deduper {
    map: HashMap<[u8; 32], u64>,
    next_index: u64,
}

impl Deduper {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `(index, is_new)`. If the block is already known, `is_new` is
    /// false and the index is the existing one (it must not be written again).
    pub fn get_or_insert(&mut self, hash: &[u8; 32]) -> (u64, bool) {
        if let Some(&idx) = self.map.get(hash) {
            (idx, false)
        } else {
            let idx = self.next_index;
            self.map.insert(*hash, idx);
            self.next_index += 1;
            (idx, true)
        }
    }

    pub fn unique_count(&self) -> u64 {
        self.next_index
    }
}
