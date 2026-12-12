//! Signing identity: Ed25519 key pair, generation and storage.
//!
//! The identity file (`.axid`) holds the PRIVATE key: treat it as a secret
//! (keep it on the USB drive with the keyfile). The `.axid.pub` file holds
//! only the public key, which can be shared and is used as the "trust
//! anchor" when extracting.

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use std::fs;
use std::path::Path;
use zeroize::Zeroize;

use crate::error::{AxError, Result};

const ID_MAGIC: [u8; 8] = *b"AXID1\0\0\0";

/// Generates a new signing key pair.
/// The 32-byte seed comes from the system RNG and is wiped after use.
pub fn generate() -> SigningKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let sk = SigningKey::from_bytes(&seed);
    seed.zeroize();
    sk
}

/// Saves the identity (private + public key) to a file.
/// Layout: `ID_MAGIC || seed(32) || pub(32)`.
pub fn save_identity(path: impl AsRef<Path>, sk: &SigningKey) -> Result<()> {
    let mut buf = Vec::with_capacity(8 + 64);
    buf.extend_from_slice(&ID_MAGIC);
    buf.extend_from_slice(&sk.to_bytes()); // private seed (32)
    buf.extend_from_slice(sk.verifying_key().as_bytes()); // pub (32)
    fs::write(&path, &buf)?;
    buf.zeroize();
    Ok(())
}

/// Loads an identity from a file.
pub fn load_identity(path: impl AsRef<Path>) -> Result<SigningKey> {
    let data = fs::read(&path)?;
    if data.len() != 8 + 64 || data[..8] != ID_MAGIC {
        return Err(AxError::BadIdentity);
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&data[8..40]);
    let sk = SigningKey::from_bytes(&seed);
    seed.zeroize();
    Ok(sk)
}

/// Saves only the public key, as hexadecimal text (trust anchor).
pub fn save_public(path: impl AsRef<Path>, vk: &VerifyingKey) -> Result<()> {
    let hex = to_hex(vk.as_bytes());
    fs::write(&path, hex.as_bytes())?;
    Ok(())
}

/// Loads a public key from a hexadecimal file.
pub fn load_public(path: impl AsRef<Path>) -> Result<[u8; 32]> {
    let text = fs::read_to_string(&path)?;
    from_hex(text.trim()).ok_or(AxError::BadIdentity)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn from_hex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}
