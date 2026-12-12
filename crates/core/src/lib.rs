//! AXCrypt core (writes format v4, also reads v3): compression + envelope
//! encryption + signing.
//! Streaming pack/unpack (bounded memory).
//!
//! Public API used by the CLI and the GUI. No cryptographic algorithm is
//! implemented here: only vetted libraries are used.

pub mod archive;
pub mod chunk;
pub mod codec;
pub mod compress;
pub mod crypto;
pub mod error;
pub mod format;
pub mod identity;
pub mod keys;
pub mod keyslot;
pub mod pwgen;
pub mod recovery;

#[cfg(test)]
mod compat_tests;

pub use archive::{
    addkey, changepw, pack_to_file, read_index_file, rmkey, unpack_file, verify_signature_file,
    ArchiveInfo, InputFile, PackStats,
};
pub use error::{AxError, Result};
pub use format::ArgonParams;
pub use keys::Secret;
pub use pwgen::{estimate_entropy, generate_password, PwOptions};
pub use recovery::{protect, repair, RecoveryStats, RepairReport};

use rand::RngCore;

/// Generates a random keyfile of `len` bytes (32 = 256 bits recommended).
pub fn make_keyfile(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

// =====================================================================
// TESTS
// =====================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn tmpdir() -> PathBuf {
        let mut p = std::env::temp_dir();
        let mut n = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut n);
        p.push(format!("axtest-{}", u64::from_le_bytes(n)));
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// Mixed set: repetitive text, a duplicate (dedup), incompressible binary,
    /// an empty file, a nested file.
    fn make_sample(dir: &Path) -> Vec<InputFile> {
        let src = dir.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        let text = "repeated line of text ".repeat(40000);
        fs::write(src.join("text.txt"), &text).unwrap();
        fs::write(src.join("dup.txt"), &text).unwrap();
        let mut bin = vec![0u8; 500_000];
        rand::rngs::OsRng.fill_bytes(&mut bin);
        fs::write(src.join("data.bin"), &bin).unwrap();
        fs::write(src.join("empty.dat"), b"").unwrap();
        fs::write(src.join("sub").join("note.txt"), b"short note").unwrap();

        [
            "text.txt",
            "dup.txt",
            "data.bin",
            "empty.dat",
            "sub/note.txt",
        ]
        .iter()
        .map(|rel| {
            let abs = if rel.contains('/') {
                src.join("sub").join("note.txt")
            } else {
                src.join(rel)
            };
            InputFile {
                rel_path: (*rel).into(),
                abs_path: abs,
                mode: 0,
            }
        })
        .collect()
    }

    fn secret(pw: &str, kf: Option<Vec<u8>>) -> Secret {
        Secret::new(pw.as_bytes().to_vec(), kf)
    }

    /// Creates an archive on disk and returns (path, trusted, files, src).
    fn pack_sample(dir: &Path, sec: &Secret) -> (PathBuf, [u8; 32], Vec<InputFile>, PathBuf) {
        let files = make_sample(dir);
        let sk = identity::generate();
        let trusted = sk.verifying_key().to_bytes();
        let axc = dir.join("a.axc");
        pack_to_file(
            &files,
            &axc,
            sec,
            &sk,
            compress::DEFAULT_LEVEL,
            &ArgonParams::fast(),
        )
        .unwrap();
        (axc, trusted, files, dir.join("src"))
    }

    fn compare_extracted(out: &Path, files: &[InputFile]) {
        for f in files {
            let original = fs::read(&f.abs_path).unwrap();
            let restored = fs::read(out.join(&f.rel_path)).unwrap();
            assert_eq!(original, restored, "file differs: {}", f.rel_path);
        }
    }

    #[test]
    fn round_trip_and_integrity() {
        let dir = tmpdir();
        let sec = secret("Strong-Password-123", Some(make_keyfile(32)));
        let (axc, trusted, files, _src) = pack_sample(&dir, &sec);

        let info = read_index_file(&axc, &sec, Some(&trusted)).unwrap();
        assert_eq!(info.index.entries.len(), 5);
        assert_eq!(info.slots_used, 1);

        let out = dir.join("out");
        fs::create_dir_all(&out).unwrap();
        let w = unpack_file(&axc, &sec, Some(&trusted), &out).unwrap();
        assert_eq!(w.len(), 5);
        compare_extracted(&out, &files);
    }

    #[test]
    fn dedup_shares_blocks() {
        let dir = tmpdir();
        let sec = secret("pw-dedup", Some(make_keyfile(32)));
        let (axc, trusted, _f, _s) = pack_sample(&dir, &sec);
        let info = read_index_file(&axc, &sec, Some(&trusted)).unwrap();
        let text = &info
            .index
            .entries
            .iter()
            .find(|e| e.path == "text.txt")
            .unwrap()
            .chunks;
        let dup = &info
            .index
            .entries
            .iter()
            .find(|e| e.path == "dup.txt")
            .unwrap()
            .chunks;
        assert_eq!(text, dup, "identical files must reference the same blocks");
    }

    #[test]
    fn wrong_password_fails() {
        let dir = tmpdir();
        let kf = make_keyfile(32);
        let sec = secret("right", Some(kf.clone()));
        let (axc, _t, _f, _s) = pack_sample(&dir, &sec);
        let wrong = secret("wrong", Some(kf));
        assert!(matches!(
            read_index_file(&axc, &wrong, None),
            Err(AxError::NoMatchingSlot)
        ));
    }

    #[test]
    fn wrong_keyfile_fails() {
        let dir = tmpdir();
        let sec = secret("pw", Some(make_keyfile(32)));
        let (axc, _t, _f, _s) = pack_sample(&dir, &sec);
        let wrong = secret("pw", Some(make_keyfile(32)));
        assert!(read_index_file(&axc, &wrong, None).is_err());
    }

    #[test]
    fn untrusted_signer_rejected() {
        let dir = tmpdir();
        let sec = secret("pw", Some(make_keyfile(32)));
        let (axc, _t, _f, _s) = pack_sample(&dir, &sec);
        let other = identity::generate().verifying_key().to_bytes();
        assert!(matches!(
            read_index_file(&axc, &sec, Some(&other)),
            Err(AxError::UntrustedSigner)
        ));
    }

    #[test]
    fn tampered_data_rejected() {
        let dir = tmpdir();
        let sec = secret("pw", Some(make_keyfile(32)));
        let (axc, trusted, _f, _s) = pack_sample(&dir, &sec);
        // change one byte halfway through the file (in the block stream)
        let mut bytes = fs::read(&axc).unwrap();
        let pos = bytes.len() / 2;
        bytes[pos] ^= 0xFF;
        fs::write(&axc, &bytes).unwrap();
        assert!(read_index_file(&axc, &sec, Some(&trusted)).is_err());
    }

    #[test]
    fn tampered_slot_list_detected() {
        let dir = tmpdir();
        let sec = secret("pw", Some(make_keyfile(32)));
        let (axc, trusted, _f, _s) = pack_sample(&dir, &sec);
        let core = verify_signature_file(&axc, Some(&trusted)).unwrap();
        let mut bytes = fs::read(&axc).unwrap();
        let mac_byte = (core.slot_region_start + core.slot_region_len - 1) as usize;
        bytes[mac_byte] ^= 0xFF;
        fs::write(&axc, &bytes).unwrap();
        // the signature stays valid (it does not cover the keyslots)...
        assert!(verify_signature_file(&axc, Some(&trusted)).is_ok());
        // ...but opening the archive detects the tampering
        assert!(matches!(
            read_index_file(&axc, &sec, None),
            Err(AxError::SlotsTampered)
        ));
    }

    #[test]
    fn changepw_changes_only_the_password() {
        let dir = tmpdir();
        let kf = make_keyfile(32);
        let old = secret("old", Some(kf.clone()));
        let (axc, trusted, files, _s) = pack_sample(&dir, &old);

        let new = secret("new", Some(kf));
        changepw(&axc, &old, &new, &ArgonParams::fast()).unwrap();

        assert!(read_index_file(&axc, &old, None).is_err());
        let info = read_index_file(&axc, &new, Some(&trusted)).unwrap();
        assert_eq!(info.index.entries.len(), 5);
        assert!(verify_signature_file(&axc, Some(&trusted)).is_ok());

        let out = dir.join("out");
        fs::create_dir_all(&out).unwrap();
        unpack_file(&axc, &new, Some(&trusted), &out).unwrap();
        compare_extracted(&out, &files);
    }

    #[test]
    fn addkey_and_rmkey() {
        let dir = tmpdir();
        let kf = make_keyfile(32);
        let a = secret("key-A", Some(kf.clone()));
        let (axc, trusted, _f, _s) = pack_sample(&dir, &a);

        let b = secret("key-B", Some(kf));
        addkey(&axc, &a, &b, &ArgonParams::fast()).unwrap();
        assert!(read_index_file(&axc, &a, Some(&trusted)).is_ok());
        assert!(read_index_file(&axc, &b, Some(&trusted)).is_ok());
        assert_eq!(read_index_file(&axc, &a, None).unwrap().slots_used, 2);

        rmkey(&axc, &b, &a).unwrap();
        assert!(read_index_file(&axc, &a, None).is_err());
        assert!(read_index_file(&axc, &b, Some(&trusted)).is_ok());
        assert!(matches!(rmkey(&axc, &b, &b), Err(AxError::LastSlot)));
    }

    #[test]
    fn many_files() {
        let dir = tmpdir();
        let src = dir.join("many");
        fs::create_dir_all(&src).unwrap();
        let mut files = Vec::new();
        for i in 0..200 {
            let name = format!("f{:03}.txt", i);
            let p = src.join(&name);
            fs::write(&p, format!("file contents {}\n", i).repeat(50)).unwrap();
            files.push(InputFile {
                rel_path: name,
                abs_path: p,
                mode: 0,
            });
        }
        let sec = secret("pw-many", Some(make_keyfile(32)));
        let sk = identity::generate();
        let trusted = sk.verifying_key().to_bytes();
        let axc = dir.join("many.axc");
        pack_to_file(
            &files,
            &axc,
            &sec,
            &sk,
            compress::DEFAULT_LEVEL,
            &ArgonParams::fast(),
        )
        .unwrap();
        let out = dir.join("out");
        fs::create_dir_all(&out).unwrap();
        let w = unpack_file(&axc, &sec, Some(&trusted), &out).unwrap();
        assert_eq!(w.len(), 200);
        compare_extracted(&out, &files);
    }

    #[test]
    fn recovery_repairs_corruption() {
        let dir = tmpdir();
        let sec = secret("pw-rec", Some(make_keyfile(32)));
        let (axc, trusted, files, _s) = pack_sample(&dir, &sec);

        // pristine copy for the final comparison
        let pristine = fs::read(&axc).unwrap();

        // create the recovery record at 20%
        let rec = dir.join("a.axc.rec");
        let stats = protect(&axc, &rec, 20).unwrap();
        assert!(stats.parity_count >= 1);

        // corrupt 5 separate regions of the archive
        let mut bytes = pristine.clone();
        let spacing = bytes.len() / 10;
        for k in 0..5 {
            let pos = (k * spacing + 7).min(bytes.len() - 1);
            bytes[pos] ^= 0xFF;
        }
        fs::write(&axc, &bytes).unwrap();
        // now the corrupted archive must not even open
        assert!(read_index_file(&axc, &sec, Some(&trusted)).is_err());

        // repair
        let repaired = dir.join("a.repaired.axc");
        let report = repair(&axc, &rec, &repaired).unwrap();
        assert!(!report.already_ok);
        assert!(report.repaired >= 1);

        // the repaired file must be identical to the original
        assert_eq!(fs::read(&repaired).unwrap(), pristine);

        // and it must open and extract again
        let out = dir.join("out");
        fs::create_dir_all(&out).unwrap();
        unpack_file(&repaired, &sec, Some(&trusted), &out).unwrap();
        compare_extracted(&out, &files);
    }

    #[test]
    fn recovery_already_intact() {
        let dir = tmpdir();
        let sec = secret("pw", Some(make_keyfile(32)));
        let (axc, _t, _f, _s) = pack_sample(&dir, &sec);
        let rec = dir.join("a.axc.rec");
        protect(&axc, &rec, 10).unwrap();
        let out = dir.join("ok.axc");
        let report = repair(&axc, &rec, &out).unwrap();
        assert!(report.already_ok);
        assert_eq!(report.repaired, 0);
    }

    #[test]
    fn recovery_too_much_damage() {
        let dir = tmpdir();
        let sec = secret("pw", Some(make_keyfile(32)));
        let (axc, _t, _f, _s) = pack_sample(&dir, &sec);
        let pristine = fs::read(&axc).unwrap();
        // minimum redundancy: parity = 2 blocks
        let rec = dir.join("a.axc.rec");
        let stats = protect(&axc, &rec, 1).unwrap();
        // corrupt more blocks than the available parity
        let mut bytes = pristine.clone();
        let spacing = bytes.len() / (stats.parity_count + 5);
        for k in 0..(stats.parity_count + 3) {
            let pos = (k * spacing + 3).min(bytes.len() - 1);
            bytes[pos] ^= 0xAA;
        }
        fs::write(&axc, &bytes).unwrap();
        let out = dir.join("x.axc");
        assert!(matches!(
            repair(&axc, &rec, &out),
            Err(AxError::RecoveryTooDamaged { .. })
        ));
    }

    #[test]
    fn recovery_damage_in_parity_too() {
        let dir = tmpdir();
        let sec = secret("pw", Some(make_keyfile(32)));
        let (axc, trusted, files, _s) = pack_sample(&dir, &sec);
        let pristine = fs::read(&axc).unwrap();
        let rec = dir.join("a.axc.rec");
        protect(&axc, &rec, 20).unwrap();

        // damage 10 spots in the archive...
        let mut bytes = pristine.clone();
        let step = bytes.len() / 12;
        for k in 1..=10 {
            bytes[k * step] ^= 0x5A;
        }
        fs::write(&axc, &bytes).unwrap();
        // ...and 3 spots in the .rec parity (at the end of the file)
        let mut rbytes = fs::read(&rec).unwrap();
        let n = rbytes.len();
        for k in 1..=3 {
            rbytes[n - k * 97] ^= 0xFF;
        }
        fs::write(&rec, &rbytes).unwrap();

        let out = dir.join("repaired.axc");
        let report = repair(&axc, &rec, &out).unwrap();
        assert!(report.repaired >= 1);
        assert_eq!(fs::read(&out).unwrap(), pristine);
        let dest = dir.join("extracted");
        fs::create_dir_all(&dest).unwrap();
        unpack_file(&out, &sec, Some(&trusted), &dest).unwrap();
        compare_extracted(&dest, &files);
    }

    #[test]
    fn recovery_truncated_archive() {
        let dir = tmpdir();
        let sec = secret("pw", Some(make_keyfile(32)));
        let (axc, _t, _f, _s) = pack_sample(&dir, &sec);
        let pristine = fs::read(&axc).unwrap();
        let rec = dir.join("a.axc.rec");
        protect(&axc, &rec, 10).unwrap();

        // interrupted copy: the last 1000 bytes are missing
        fs::write(&axc, &pristine[..pristine.len() - 1000]).unwrap();
        let out = dir.join("repaired.axc");
        repair(&axc, &rec, &out).unwrap();
        assert_eq!(fs::read(&out).unwrap(), pristine);
    }

    #[test]
    fn recovery_rec_v1_rejected() {
        let dir = tmpdir();
        let sec = secret("pw", Some(make_keyfile(32)));
        let (axc, _t, _f, _s) = pack_sample(&dir, &sec);
        let rec = dir.join("old.rec");
        let mut fake = b"AXCREC1\0".to_vec();
        fake.extend_from_slice(&[0u8; 64]);
        fs::write(&rec, &fake).unwrap();
        assert!(matches!(
            repair(&axc, &rec, &dir.join("x.axc")),
            Err(AxError::RecoveryBadMagic)
        ));
    }

    #[test]
    fn single_large_file() {
        // a single ~30 MB file: checks the streaming path and the
        // reconstruction through the offset table.
        let dir = tmpdir();
        let src = dir.join("big");
        fs::create_dir_all(&src).unwrap();
        let mut data = vec![0u8; 30 * 1024 * 1024];
        rand::rngs::OsRng.fill_bytes(&mut data);
        // insert a repeated section to get some internal dedup
        for i in 0..data.len() / 2 {
            data[i] = (i % 251) as u8;
        }
        let p = src.join("large.dat");
        fs::write(&p, &data).unwrap();
        let files = vec![InputFile {
            rel_path: "large.dat".into(),
            abs_path: p,
            mode: 0,
        }];
        let sec = secret("pw-big", Some(make_keyfile(32)));
        let sk = identity::generate();
        let trusted = sk.verifying_key().to_bytes();
        let axc = dir.join("big.axc");
        let stats = pack_to_file(
            &files,
            &axc,
            &sec,
            &sk,
            compress::DEFAULT_LEVEL,
            &ArgonParams::fast(),
        )
        .unwrap();
        assert_eq!(stats.orig_size, data.len() as u64);
        let out = dir.join("out");
        fs::create_dir_all(&out).unwrap();
        unpack_file(&axc, &sec, Some(&trusted), &out).unwrap();
        let restored = fs::read(out.join("large.dat")).unwrap();
        assert_eq!(restored, data, "the large file must come back identical");
    }
}
