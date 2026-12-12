//! Tests for format v4 and for compatibility with v3.
//!
//! The fixture `tests/fixtures/v3_sample_axc.bin` is a **real** archive
//! created by 0.5.2 (the last version with bincode); `v2_sample_rec.bin` is
//! its recovery record. The source contents are regenerated here
//! deterministically to compare them byte for byte.
//!
//! `tests/fixtures/v4_sample_axc.bin` is a real v4 archive created and signed
//! by v1.1.1 (ed25519-dalek 2.2) with a fixed identity seed. It guards the
//! signature format across ed25519-dalek upgrades.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use rand::{Rng, RngCore};

use crate::format::{self, FileTime, FORMAT_V3, FORMAT_VERSION};
use crate::*;

const FIXTURE_PUBKEY: &str = "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn tmpdir() -> PathBuf {
    let mut n = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut n);
    let p = std::env::temp_dir().join(format!("axcompat-{}", u64::from_le_bytes(n)));
    fs::create_dir_all(&p).unwrap();
    p
}

fn v3_secret() -> Secret {
    Secret::new(b"fixture-v3".to_vec(), Some(vec![7u8; 32]))
}

fn fixture_pubkey() -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&FIXTURE_PUBKEY[2 * i..2 * i + 2], 16).unwrap();
    }
    k
}

/// Expected contents of the v3 fixture (same recipe as its generator).
/// The names and texts are part of the fixture and must not change.
fn v3_expected() -> Vec<(&'static str, Vec<u8>)> {
    let text = "riga v3 ripetuta ".repeat(20000).into_bytes();
    let mut bin = vec![0u8; 100_000];
    blake3::Hasher::new()
        .update(b"axcrypt-fixture-v3")
        .finalize_xof()
        .fill(&mut bin);
    vec![
        ("testo.txt", text.clone()),
        ("dup.txt", text),
        ("dati.bin", bin),
        ("vuoto.dat", Vec::new()),
        ("sub/nota.txt", "nota àèìòù €".as_bytes().to_vec()),
    ]
}

fn check_v3_extract(archive: &Path, sec: &Secret) {
    let out = tmpdir();
    let written = unpack_file(archive, sec, Some(&fixture_pubkey()), &out).unwrap();
    assert_eq!(written.len(), 5);
    for (rel, data) in v3_expected() {
        assert_eq!(fs::read(out.join(rel)).unwrap(), data, "{rel}");
    }
}

// ---------------------------------------------------------------------
// v3 compatibility
// ---------------------------------------------------------------------

#[test]
fn v3_fixture_reads_and_extracts() {
    let a = fixture("v3_sample_axc.bin");
    let core = verify_signature_file(&a, Some(&fixture_pubkey())).unwrap();
    assert_eq!(core.format_version, FORMAT_V3);

    let info = read_index_file(&a, &v3_secret(), None).unwrap();
    assert_eq!(info.header.format_version, FORMAT_V3);
    assert_eq!(info.index.entries.len(), 5);
    assert!(info.index.entries.iter().all(|e| e.mtime.is_none()));
    assert_eq!(info.index.entries[4].path, "sub/nota.txt");
    assert_eq!(info.slots_used, 1);
    // text and dup share their blocks (dedup)
    assert_eq!(info.index.entries[0].chunks, info.index.entries[1].chunks);

    check_v3_extract(&a, &v3_secret());
}

#[test]
fn v3_wrong_password_rejected() {
    let a = fixture("v3_sample_axc.bin");
    let bad = Secret::new(b"sbagliata".to_vec(), Some(vec![7u8; 32]));
    assert!(matches!(
        read_index_file(&a, &bad, None),
        Err(AxError::NoMatchingSlot)
    ));
    let no_kf = Secret::new(b"fixture-v3".to_vec(), None);
    assert!(read_index_file(&a, &no_kf, None).is_err());
}

#[test]
fn v3_key_management_keeps_v3_and_signature() {
    let dir = tmpdir();
    let a = dir.join("copia_v3.axc");
    fs::copy(fixture("v3_sample_axc.bin"), &a).unwrap();
    let fast = ArgonParams::fast();

    let new_secret = Secret::new(b"new-password".to_vec(), Some(vec![7u8; 32]));
    changepw(&a, &v3_secret(), &new_secret, &fast).unwrap();
    assert!(read_index_file(&a, &v3_secret(), None).is_err());

    let extra = Secret::new(b"seconda".to_vec(), None);
    addkey(&a, &new_secret, &extra, &fast).unwrap();
    assert_eq!(read_index_file(&a, &extra, None).unwrap().slots_used, 2);
    rmkey(&a, &extra, &new_secret).unwrap();

    // still a v3 archive, signature still valid, data intact
    assert_eq!(&fs::read(&a).unwrap()[..8], &format::MAGIC_V3);
    verify_signature_file(&a, Some(&fixture_pubkey())).unwrap();
    check_v3_extract(&a, &extra);
}

#[test]
fn existing_rec_v2_repairs_v3_archive() {
    let dir = tmpdir();
    let a = dir.join("danneggiato.axc");
    let orig = fs::read(fixture("v3_sample_axc.bin")).unwrap();
    let mut bad = orig.clone();
    for i in (2000..2600).step_by(7) {
        bad[i] ^= 0x5A;
    }
    fs::write(&a, &bad).unwrap();
    let fixed = dir.join("riparato.axc");
    let rep = repair(&a, &fixture("v2_sample_rec.bin"), &fixed).unwrap();
    assert!(rep.repaired > 0);
    assert_eq!(fs::read(&fixed).unwrap(), orig);
}

#[test]
fn protect_produces_the_same_rec_as_before() {
    // The .rec is deterministic: regenerating it without bincode must give
    // the same bytes as the one created with bincode by 0.5.2.
    let dir = tmpdir();
    let rec = dir.join("new.rec");
    protect(&fixture("v3_sample_axc.bin"), &rec, 10).unwrap();
    assert_eq!(
        fs::read(&rec).unwrap(),
        fs::read(fixture("v2_sample_rec.bin")).unwrap()
    );
}

// ---------------------------------------------------------------------
// Format v4
// ---------------------------------------------------------------------

/// (relative path, contents, modification time)
type Item = (String, Vec<u8>, FileTime);

/// Creates a small v4 archive with known modification times.
fn pack_v4(dir: &Path) -> (PathBuf, Secret, [u8; 32], Vec<Item>) {
    let src = dir.join("src");
    fs::create_dir_all(src.join("a/b")).unwrap();
    let mut rnd = vec![0u8; 70_000];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let items: Vec<Item> = vec![
        (
            "one.txt".into(),
            "hello v4 ".repeat(5000).into_bytes(),
            FileTime {
                secs: 981_173_106, // 2001-02-03
                nanos: 0,
            },
        ),
        (
            "a/b/rnd.bin".into(),
            rnd,
            FileTime {
                secs: 1_700_000_000,
                nanos: 123_456_700,
            },
        ),
        (
            "a/empty".into(),
            Vec::new(),
            FileTime {
                secs: 1_234_567_890,
                nanos: 0,
            },
        ),
    ];
    let mut inputs = Vec::new();
    for (rel, data, t) in &items {
        let p = src.join(rel);
        fs::write(&p, data).unwrap();
        let f = OpenOptions::new().write(true).open(&p).unwrap();
        f.set_modified(t.to_system().unwrap()).unwrap();
        inputs.push(InputFile {
            rel_path: rel.clone(),
            abs_path: p,
            mode: 0o644,
        });
    }
    let sec = Secret::new(b"pw-v4".to_vec(), Some(make_keyfile(32)));
    let sk = identity::generate();
    let a = dir.join("new.axc");
    pack_to_file(&inputs, &a, &sec, &sk, 3, &ArgonParams::fast()).unwrap();
    (a, sec, sk.verifying_key().to_bytes(), items)
}

#[test]
fn v4_magic_version_and_modification_times() {
    let dir = tmpdir();
    let (a, sec, pk, items) = pack_v4(&dir);
    assert_eq!(&fs::read(&a).unwrap()[..8], b"AXCRYPT4");

    let info = read_index_file(&a, &sec, Some(&pk)).unwrap();
    assert_eq!(info.header.format_version, FORMAT_VERSION);
    for (e, (rel, _, t)) in info.index.entries.iter().zip(&items) {
        assert_eq!(&e.path, rel);
        assert_eq!(e.mtime, Some(*t));
    }

    let out = dir.join("out");
    unpack_file(&a, &sec, Some(&pk), &out).unwrap();
    for (rel, data, t) in &items {
        let p = out.join(rel);
        assert_eq!(&fs::read(&p).unwrap(), data);
        let got = fs::metadata(&p).unwrap().modified().unwrap();
        let want = t.to_system().unwrap();
        // tolerance for filesystems with coarse resolution
        let diff = got.duration_since(want).unwrap_or_else(|e| e.duration());
        assert!(diff < Duration::from_secs(2), "{rel}: {diff:?}");
    }
}

// Nanoseconds that are multiples of 100: SystemTime on Windows has a 100 ns
// resolution (1 ns on Linux). Multiples of 100 are exact on both.
#[test]
fn filetime_before_and_after_1970() {
    for (secs, nanos) in [
        (0, 0),
        (1, 500),
        (-1, 0),
        (-1, 999_999_900),
        (-86_400 * 365, 200),
    ] {
        let t = FileTime { secs, nanos };
        let sys = t.to_system().unwrap();
        assert_eq!(FileTime::from_system(sys), Some(t));
    }
    assert!(FileTime {
        secs: 0,
        nanos: 1_000_000_000
    }
    .to_system()
    .is_none());
    assert_eq!(
        FileTime::from_system(UNIX_EPOCH + Duration::new(10, 700)),
        Some(FileTime {
            secs: 10,
            nanos: 700
        })
    );
}

#[test]
fn v4_index_smaller_than_v3() {
    // same structure: v4 (u32 + zstd) versus the v3 layout (u64, uncompressed)
    let entries: Vec<format::FileEntry> = (0..500)
        .map(|i| format::FileEntry {
            path: format!("folder/subfolder/document_{i:04}.txt"),
            size: 1000 + i,
            mode: 0o644,
            mtime: None,
            chunks: vec![i, i + 1],
            blake3: [i as u8; 32],
        })
        .collect();
    let idx = format::IndexPlaintext {
        entries,
        chunk_offsets: (0..501).map(|i| 1000 + i * 4096).collect(),
    };
    let v4 = idx.encode_v4(9).unwrap();
    let back = format::IndexPlaintext::decode(&v4, FORMAT_VERSION).unwrap();
    assert_eq!(back.entries.len(), 500);
    assert_eq!(back.entries[123].path, idx.entries[123].path);
    assert_eq!(back.chunk_offsets, idx.chunk_offsets);

    let v3_len: usize = 8
        + idx
            .entries
            .iter()
            .map(|e| 8 + e.path.len() + 8 + 4 + 8 + 8 * e.chunks.len() + 32)
            .sum::<usize>()
        + 8
        + 8 * idx.chunk_offsets.len();
    assert!(v4.len() < v3_len / 2, "v4={} v3={}", v4.len(), v3_len);
}

// ---------------------------------------------------------------------
// Robustness: any change or truncation must give a clean error
// ---------------------------------------------------------------------

fn all_reads_fail(a: &Path, sec: &Secret, pk: &[u8; 32], out: &Path) -> bool {
    read_index_file(a, sec, Some(pk)).is_err() && unpack_file(a, sec, Some(pk), out).is_err()
}

#[test]
fn every_altered_byte_is_detected() {
    let dir = tmpdir();
    let (a, sec, pk, _) = pack_v4(&dir);
    let orig = fs::read(&a).unwrap();
    let probe = dir.join("probe.axc");
    let out = dir.join("out");
    let mut rng = rand::rngs::OsRng;

    // Positions: start/end of every zone + random samples across the whole file.
    let n = orig.len();
    let mut pos: Vec<usize> = (0..140).chain(n - 140..n).collect();
    pos.extend((0..250).map(|_| rng.gen_range(0..n)));
    for p in pos {
        let mut b = orig.clone();
        b[p] ^= 1 << rng.gen_range(0..8);
        fs::write(&probe, &b).unwrap();
        assert!(
            all_reads_fail(&probe, &sec, &pk, &out),
            "change at byte {p} not detected"
        );
    }
}

#[test]
fn every_truncation_is_detected() {
    let dir = tmpdir();
    let (a, sec, pk, _) = pack_v4(&dir);
    let orig = fs::read(&a).unwrap();
    let probe = dir.join("probe.axc");
    let out = dir.join("out");
    let n = orig.len();
    let mut lens: Vec<usize> = (0..200).chain(n - 200..n).collect();
    lens.extend((1..40).map(|k| n * k / 40));
    for l in lens {
        fs::write(&probe, &orig[..l]).unwrap();
        assert!(
            all_reads_fail(&probe, &sec, &pk, &out),
            "truncation to {l} bytes not detected"
        );
    }
}

#[test]
fn malformed_header_and_footer_neither_allocate_nor_panic() {
    let dir = tmpdir();
    let (a, sec, pk, _) = pack_v4(&dir);
    let orig = fs::read(&a).unwrap();
    let probe = dir.join("probe.axc");
    let out = dir.join("out");
    let n = orig.len();

    let cases: Vec<(usize, [u8; 4])> = vec![
        (8, u32::MAX.to_le_bytes()),          // huge header length
        (8, 0u32.to_le_bytes()),              // zero header length
        (n - 64 - 8, u32::MAX.to_le_bytes()), // huge footer length
        (n - 64 - 8, 0u32.to_le_bytes()),
    ];
    for (off, val) in cases {
        let mut b = orig.clone();
        b[off..off + 4].copy_from_slice(&val);
        fs::write(&probe, &b).unwrap();
        assert!(all_reads_fail(&probe, &sec, &pk, &out));
    }

    // magic of a future version
    let mut b = orig.clone();
    b[..8].copy_from_slice(b"AXCRYPT5");
    fs::write(&probe, &b).unwrap();
    assert!(matches!(
        verify_signature_file(&probe, None),
        Err(AxError::BadMagic)
    ));

    // v3 magic on a v4 body (inconsistent version)
    let mut b = orig;
    b[..8].copy_from_slice(&format::MAGIC_V3);
    fs::write(&probe, &b).unwrap();
    assert!(matches!(
        verify_signature_file(&probe, None),
        Err(AxError::BadMagic)
    ));
}

#[test]
fn malformed_index_rejected_by_decoder() {
    // the index decoder on its own (after decryption) on random data
    let mut rng = rand::rngs::OsRng;
    for _ in 0..2000 {
        let len = rng.gen_range(0..200);
        let mut b = vec![0u8; len];
        rng.fill_bytes(&mut b);
        for v in [FORMAT_V3, FORMAT_VERSION] {
            let _ = format::IndexPlaintext::decode(&b, v); // must not panic
        }
    }
    // huge declared length with few bytes
    let mut b = vec![compress::RAW];
    b.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(format::IndexPlaintext::decode(&b, FORMAT_VERSION).is_err());
    assert!(format::IndexPlaintext::decode(&u64::MAX.to_le_bytes(), FORMAT_V3).is_err());
}

#[test]
fn altered_argon_parameters_do_not_exhaust_memory() {
    // Slot 0 starts right after the header: [used u8][mem_kib u32][iters u32][lanes u8]...
    let dir = tmpdir();
    let (a, sec, pk, _) = pack_v4(&dir);
    let orig = fs::read(&a).unwrap();
    let slot0 = 8 + 4 + format::HEADER_BODY_LEN;
    let probe = dir.join("probe.axc");
    let cases: [(usize, &[u8]); 4] = [
        (slot0 + 1, &u32::MAX.to_le_bytes()), // ~4 TiB of RAM
        (slot0 + 5, &u32::MAX.to_le_bytes()), // 4 billion iterations
        (slot0 + 9, &[0]),                    // 0 lanes
        (slot0 + 9, &[255]),                  // 255 lanes
    ];
    for (off, val) in cases {
        let mut b = orig.clone();
        b[off..off + val.len()].copy_from_slice(val);
        fs::write(&probe, &b).unwrap();
        let t = std::time::Instant::now();
        assert!(matches!(
            read_index_file(&probe, &sec, Some(&pk)),
            Err(AxError::NoMatchingSlot)
        ));
        assert!(t.elapsed() < Duration::from_secs(5));
    }
    // and out-of-bounds slots cannot even be created
    let too_heavy = ArgonParams {
        mem_kib: format::MAX_ARGON_MEM_KIB + 1,
        iters: 1,
        lanes: 1,
    };
    let other = Secret::new(b"x".to_vec(), None);
    assert!(matches!(
        addkey(&a, &sec, &other, &too_heavy),
        Err(AxError::Kdf(_))
    ));
}

// ---------------------------------------------------------------------
// Signatures created before the ed25519-dalek 3 upgrade (v1.1.1)
// ---------------------------------------------------------------------

/// Identity seed used to sign the v1.1.1 fixture and the reference vector.
const V111_SEED: [u8; 32] = [0x42; 32];
const V111_PUBKEY: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
const V111_REF_MSG: &[u8] = b"axcrypt reference signature v1.1.1";
/// Signature of `V111_REF_MSG` produced by v1.1.1 (ed25519-dalek 2.2).
const V111_REF_SIG: &str = "2b03066122f6083f217cfa3256040d74f5082dc28289205d0cd926b0e31864d9\
                            4dedf8b0aede4029073909ca6e92e318cd71cb57f4c7d5c9c3b0796d16e7e105";

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let s: String = s.split_whitespace().collect();
    assert_eq!(s.len(), 2 * N);
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// Expected contents of the v1.1.1 fixture (same recipe as its generator).
/// The texts are part of the fixture and must not change.
fn v111_expected() -> Vec<(&'static str, Vec<u8>, FileTime)> {
    let mut blob = vec![0u8; 120_000];
    blake3::Hasher::new()
        .update(b"axcrypt-fixture-v4")
        .finalize_xof()
        .fill(&mut blob);
    let t = |secs| FileTime { secs, nanos: 0 };
    vec![
        (
            "readme.txt",
            "v1.1.1 signed fixture line\n".repeat(4000).into_bytes(),
            t(1_600_000_000),
        ),
        ("data/blob.bin", blob, t(1_700_000_000)),
        ("data/empty.dat", Vec::new(), t(1_234_567_890)),
        (
            "note.txt",
            "nota àèìòù €".as_bytes().to_vec(),
            t(981_173_106),
        ),
    ]
}

#[test]
fn reference_signature_from_v1_1_1_is_unchanged() {
    let sk = ed25519_dalek::SigningKey::from_bytes(&V111_SEED);
    let pk: [u8; 32] = unhex(V111_PUBKEY);
    let sig: [u8; 64] = unhex(V111_REF_SIG);
    assert_eq!(sk.verifying_key().to_bytes(), pk);
    // Ed25519 is deterministic: same key and message, same bytes.
    assert_eq!(crypto::sign(&sk, V111_REF_MSG), sig);
    crypto::verify(&pk, V111_REF_MSG, &sig).unwrap();
    assert!(crypto::verify(&pk, b"another message", &sig).is_err());
}

#[test]
fn archive_signed_by_v1_1_1_still_verifies_and_extracts() {
    let a = fixture("v4_sample_axc.bin");
    let pk: [u8; 32] = unhex(V111_PUBKEY);
    let core = verify_signature_file(&a, Some(&pk)).unwrap();
    assert_eq!(core.format_version, FORMAT_VERSION);
    assert_eq!(core.signer_pubkey, pk);
    assert!(verify_signature_file(&a, Some(&fixture_pubkey())).is_err());

    let sec = Secret::new(b"fixture-v4".to_vec(), Some(vec![9u8; 32]));
    let expected = v111_expected();
    let info = read_index_file(&a, &sec, Some(&pk)).unwrap();
    assert_eq!(info.index.entries.len(), expected.len());
    for (e, (rel, _, t)) in info.index.entries.iter().zip(&expected) {
        assert_eq!(e.path, *rel);
        assert_eq!(e.mtime, Some(*t));
    }

    let out = tmpdir();
    let written = unpack_file(&a, &sec, Some(&pk), &out).unwrap();
    assert_eq!(written.len(), expected.len());
    for (rel, data, _) in &expected {
        assert_eq!(&fs::read(out.join(rel)).unwrap(), data, "{rel}");
    }
}

#[test]
fn generated_identity_signs_and_verifies() {
    let sk = identity::generate();
    let pk = sk.verifying_key().to_bytes();
    let sig = crypto::sign(&sk, b"msg");
    crypto::verify(&pk, b"msg", &sig).unwrap();
    assert_ne!(sk.to_bytes(), identity::generate().to_bytes());
}
