//! Recovery record: Reed-Solomon parity in a `.rec` sidecar file.
//!
//! Idea (like RAR / PAR2 recovery records): the archive is split into
//! `data_count` blocks; `parity_count` parity blocks are computed, plus a
//! short hash for each block. If some archive blocks get damaged, `repair`
//! finds them by comparing the hashes (treating them as "erased") and
//! rebuilds them from the parity, as long as the damaged data blocks are no
//! more than the parity blocks that are still intact.
//!
//! The `.rec` file is separate: the archive stays untouched (valid signature).
//! Library: `reed-solomon-simd` (Reed-Solomon coding over GF(2^16), O(n log n)).
//! `.rec` format v2: v1 `.rec` files (old library) must be regenerated with
//! `protect`. The metadata uses `u64` lengths (layout unchanged since 0.5.1,
//! now hand-encoded in `codec.rs`), so existing v2 `.rec` files stay
//! valid.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::codec::{Dec, Enc, LenWidth};
use crate::error::{AxError, Result};

const REC_MAGIC: [u8; 8] = *b"AXCREC2\0";
/// Maximum number of data blocks: more blocks = scattered damage is cheaper
/// to repair (each damaged block uses up one parity block).
const MAX_DATA: usize = 1024;

struct RecMeta {
    block_size: u32,
    data_count: u32,
    parity_count: u32,
    orig_len: u64,
    archive_hash: [u8; 32],
    data_hashes: Vec<[u8; 16]>,
    parity_hashes: Vec<[u8; 16]>,
}

impl RecMeta {
    fn encode(&self) -> Result<Vec<u8>> {
        let mut e = Enc::new(LenWidth::U64);
        e.u32(self.block_size);
        e.u32(self.data_count);
        e.u32(self.parity_count);
        e.u64(self.orig_len);
        e.raw(&self.archive_hash);
        for list in [&self.data_hashes, &self.parity_hashes] {
            e.len(list.len())?;
            for h in list {
                e.raw(h);
            }
        }
        Ok(e.finish())
    }

    fn decode(b: &[u8]) -> Result<RecMeta> {
        let mut d = Dec::new(b, LenWidth::U64);
        let block_size = d.u32()?;
        let data_count = d.u32()?;
        let parity_count = d.u32()?;
        let orig_len = d.u64()?;
        let archive_hash = d.array()?;
        let mut lists = [Vec::new(), Vec::new()];
        for list in &mut lists {
            let n = d.len(16)?;
            *list = (0..n).map(|_| d.array()).collect::<Result<_>>()?;
        }
        d.finish()?;
        let [data_hashes, parity_hashes] = lists;
        Ok(RecMeta {
            block_size,
            data_count,
            parity_count,
            orig_len,
            archive_hash,
            data_hashes,
            parity_hashes,
        })
    }
}

/// Result of creating the recovery record.
pub struct RecoveryStats {
    pub data_count: usize,
    pub parity_count: usize,
    pub block_size: usize,
    pub overhead_bytes: u64,
}

/// Result of a repair.
pub struct RepairReport {
    /// Number of data blocks rebuilt (0 = archive already intact).
    pub repaired: usize,
    pub already_ok: bool,
    pub data_count: usize,
    pub parity_count: usize,
}

fn hash16(b: &[u8]) -> [u8; 16] {
    let h = blake3::hash(b);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.as_bytes()[..16]);
    out
}

fn rs_err(e: impl std::fmt::Display) -> AxError {
    AxError::RecoveryParams(e.to_string())
}

/// Chooses (data_count, parity_count, block_size) for a redundancy percentage.
/// The block size is even (a constraint of the Reed-Solomon library).
fn choose_params(len: usize, redundancy_pct: u32) -> Result<(usize, usize, usize)> {
    if redundancy_pct == 0 || redundancy_pct > 100 {
        return Err(AxError::RecoveryParams(
            "redundancy must be between 1 and 100".into(),
        ));
    }
    let len = len.max(1);
    let data_count = len.clamp(1, MAX_DATA);
    let block_size = len.div_ceil(data_count).next_multiple_of(2).max(2);
    let parity_count = (data_count * redundancy_pct as usize).div_ceil(100).max(1);
    Ok((data_count, parity_count, block_size))
}

/// Creates the `.rec` recovery file for `archive`.
pub fn protect(archive: &Path, rec_out: &Path, redundancy_pct: u32) -> Result<RecoveryStats> {
    let mut data = fs::read(archive)?;
    let orig_len = data.len() as u64;
    let archive_hash = *blake3::hash(&data).as_bytes();

    let (data_count, parity_count, block_size) = choose_params(data.len(), redundancy_pct)?;
    data.resize(data_count * block_size, 0); // pad to a multiple of block_size

    let parity = reed_solomon_simd::encode(data_count, parity_count, data.chunks(block_size))
        .map_err(rs_err)?;

    let data_hashes: Vec<[u8; 16]> = data.chunks(block_size).map(hash16).collect();
    let parity_hashes: Vec<[u8; 16]> = parity.iter().map(|p| hash16(p)).collect();

    let meta = RecMeta {
        block_size: block_size as u32,
        data_count: data_count as u32,
        parity_count: parity_count as u32,
        orig_len,
        archive_hash,
        data_hashes,
        parity_hashes,
    };

    let mut f = BufWriter::new(File::create(rec_out)?);
    f.write_all(&REC_MAGIC)?;
    let mb = meta.encode()?;
    f.write_all(&(mb.len() as u32).to_le_bytes())?;
    f.write_all(&mb)?;
    for p in &parity {
        f.write_all(p)?;
    }
    f.flush()?;

    Ok(RecoveryStats {
        data_count,
        parity_count,
        block_size,
        overhead_bytes: (parity_count * block_size) as u64,
    })
}

fn read_rec(path: &Path) -> Result<(RecMeta, Vec<u8>)> {
    let buf = fs::read(path)?;
    if buf.len() < 12 || buf[..8] != REC_MAGIC {
        return Err(AxError::RecoveryBadMagic);
    }
    let mlen = u32::from_le_bytes(buf[8..12].try_into().unwrap()) as usize;
    if buf.len() < 12 + mlen {
        return Err(AxError::RecoveryBadMagic);
    }
    let meta = RecMeta::decode(&buf[12..12 + mlen]).map_err(|_| AxError::RecoveryBadMagic)?;
    let bs = meta.block_size as usize;
    let consistent = bs >= 2
        && bs.is_multiple_of(2)
        && meta.data_hashes.len() == meta.data_count as usize
        && meta.parity_hashes.len() == meta.parity_count as usize;
    let parity = buf[12 + mlen..].to_vec();
    if !consistent || parity.len() != meta.parity_count as usize * bs {
        return Err(AxError::RecoveryBadMagic);
    }
    Ok((meta, parity))
}

/// Checks/repairs `archive` using the `.rec` file and writes the result to
/// `out`. If the archive is already intact, it writes nothing and says so.
pub fn repair(archive: &Path, rec: &Path, out: &Path) -> Result<RepairReport> {
    let (meta, parity_bytes) = read_rec(rec)?;
    let bs = meta.block_size as usize;
    let dc = meta.data_count as usize;
    let pc = meta.parity_count as usize;

    let mut data = fs::read(archive)?;
    data.resize(dc * bs, 0);

    // quick integrity check: if the hash matches, it is already fine
    let trimmed_len = (meta.orig_len as usize).min(data.len());
    if *blake3::hash(&data[..trimmed_len]).as_bytes() == meta.archive_hash {
        return Ok(RepairReport {
            repaired: 0,
            already_ok: true,
            data_count: dc,
            parity_count: pc,
        });
    }

    // intact / damaged data blocks (hash mismatch = "erased")
    let mut originals: Vec<(usize, &[u8])> = Vec::with_capacity(dc);
    let mut damaged: Vec<usize> = Vec::new();
    for (i, (blk, h)) in data.chunks(bs).zip(&meta.data_hashes).enumerate() {
        if hash16(blk) == *h {
            originals.push((i, blk));
        } else {
            damaged.push(i);
        }
    }
    // intact parity blocks
    let recovery: Vec<(usize, &[u8])> = parity_bytes
        .chunks(bs)
        .zip(&meta.parity_hashes)
        .enumerate()
        .filter(|(_, (blk, h))| hash16(blk) == **h)
        .map(|(j, (blk, _))| (j, blk))
        .collect();

    if damaged.is_empty() {
        // every block matches but the global hash does not: .rec of another archive
        return Err(AxError::RecoveryMismatch);
    }
    if damaged.len() > recovery.len() {
        return Err(AxError::RecoveryTooDamaged {
            corrupt: damaged.len() + (pc - recovery.len()),
            parity: pc,
        });
    }

    let restored = reed_solomon_simd::decode(dc, pc, originals, recovery).map_err(rs_err)?;
    for &i in &damaged {
        let shard = restored.get(&i).ok_or(AxError::RecoveryMismatch)?;
        data[i * bs..(i + 1) * bs].copy_from_slice(shard);
    }
    data.truncate(meta.orig_len as usize);

    if *blake3::hash(&data).as_bytes() != meta.archive_hash {
        return Err(AxError::RecoveryMismatch);
    }
    fs::write(out, &data)?;

    Ok(RepairReport {
        repaired: damaged.len(),
        already_ok: false,
        data_count: dc,
        parity_count: pc,
    })
}
