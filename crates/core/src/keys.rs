//! Key derivation for format v2 (envelope encryption).
//!
//! - The master data key (MFK) is random and is not derived from the password.
//! - Password + keyfile derive a KEK (key-encryption key) that "wraps" the
//!   MFK in a slot (see `keyslot.rs`).
//! - The subkeys that encrypt data and index are derived from the MFK.

use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{AxError, Result};

/// Data subkeys, derived from the MFK. Wiped on drop.
#[derive(ZeroizeOnDrop)]
pub struct DerivedKeys {
    pub data_key: [u8; 32],
    pub index_key: [u8; 32],
}

/// User secret: password + optional keyfile. Wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Secret {
    pub(crate) password: Vec<u8>,
    pub(crate) keyfile: Vec<u8>,
}

impl Secret {
    pub fn new(password: impl Into<Vec<u8>>, keyfile: Option<Vec<u8>>) -> Self {
        Secret {
            password: password.into(),
            keyfile: keyfile.unwrap_or_default(),
        }
    }

    pub fn has_keyfile(&self) -> bool {
        !self.keyfile.is_empty()
    }
}

/// Generates a random 32-byte master key (MFK).
pub fn random_mfk() -> [u8; 32] {
    let mut k = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut k);
    k
}

/// Derives the slot KEK: Argon2id(password) combined with the keyfile.
///
/// `pw_key = Argon2id(password, salt, params)`
/// `kek    = keyfile ? BLAKE3::keyed_hash(pw_key, keyfile) : pw_key`
pub fn derive_kek(
    secret: &Secret,
    mem_kib: u32,
    iters: u32,
    lanes: u8,
    salt: &[u8; 16],
) -> Result<[u8; 32]> {
    if !crate::format::argon_params_ok(mem_kib, iters, lanes) {
        return Err(AxError::Kdf("Argon2id parameters out of bounds".into()));
    }
    let params = Params::new(mem_kib, iters, lanes as u32, Some(32))
        .map_err(|e| AxError::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut pw_key = [0u8; 32];
    argon
        .hash_password_into(&secret.password, salt, &mut pw_key)
        .map_err(|e| AxError::Kdf(e.to_string()))?;

    let kek = if secret.has_keyfile() {
        blake3::keyed_hash(&pw_key, &secret.keyfile).into()
    } else {
        pw_key
    };
    pw_key.zeroize();
    Ok(kek)
}

/// Derives the data subkeys from the MFK.
pub fn derive_data_keys(mfk: &[u8; 32]) -> DerivedKeys {
    DerivedKeys {
        data_key: blake3::derive_key("axcrypt v3 data key", mfk),
        index_key: blake3::derive_key("axcrypt v3 index key", mfk),
    }
}
