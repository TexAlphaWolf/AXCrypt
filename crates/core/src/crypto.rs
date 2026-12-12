//! Thin wrappers over the primitives: AEAD (XChaCha20-Poly1305) and Ed25519
//! signatures. No home-made algorithms: only calls to vetted libraries.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;

use crate::error::{AxError, Result};

/// XChaCha20-Poly1305 nonce length.
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag overhead.
pub const TAG_LEN: usize = 16;

/// Generates `NONCE_LEN` random bytes from the system RNG.
pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut n);
    n
}

/// Encrypts `plaintext` with `key` and `nonce`, binding `aad` (associated data).
/// Returns the ciphertext (tag included).
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AxError::Encrypt)
}

/// Decrypts `ciphertext` (tag included) with `key`, `nonce` and `aad`.
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| AxError::Decrypt)
}

/// Signs `msg` with the Ed25519 private key.
pub fn sign(signing_key: &SigningKey, msg: &[u8]) -> [u8; 64] {
    signing_key.sign(msg).to_bytes()
}

/// Verifies the signature of `msg` with the public key.
pub fn verify(pubkey: &[u8; 32], msg: &[u8], signature: &[u8; 64]) -> Result<()> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| AxError::BadSignature)?;
    let sig = Signature::from_bytes(signature);
    vk.verify(msg, &sig).map_err(|_| AxError::BadSignature)
}
