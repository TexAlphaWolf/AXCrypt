//! Single error type for the core.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AxError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid binary structure: {0}")]
    Decode(&'static str),

    #[error("format limit exceeded: {0}")]
    FormatLimit(&'static str),

    #[error("invalid format magic or version")]
    BadMagic,

    #[error("unsupported algorithm (field {0})")]
    UnsupportedAlgo(&'static str),

    #[error("key derivation (Argon2id) failed: {0}")]
    Kdf(String),

    #[error("decryption failed: wrong password/keyfile or tampered data")]
    Decrypt,

    #[error("encryption failed")]
    Encrypt,

    #[error("wrong password/keyfile: no key slot matches")]
    NoMatchingSlot,

    #[error("the key slot list has been tampered with")]
    SlotsTampered,

    #[error("no free key slots (maximum reached)")]
    SlotFull,

    #[error("cannot remove the last key slot: the archive would become inaccessible")]
    LastSlot,

    #[error("invalid signature: the archive is not authentic or has been tampered with")]
    BadSignature,

    #[error("archive signed by an untrusted key")]
    UntrustedSigner,

    #[error("archive truncated or corrupt: {0}")]
    Corrupt(&'static str),

    #[error("file integrity check failed: {0}")]
    IntegrityFailed(String),

    #[error("invalid identity file")]
    BadIdentity,

    #[error("invalid recovery file or different version")]
    RecoveryBadMagic,

    #[error("the recovery file does not match this archive")]
    RecoveryMismatch,

    #[error("damage too extensive: {corrupt} corrupt blocks, {parity} parity blocks available")]
    RecoveryTooDamaged { corrupt: usize, parity: usize },

    #[error("invalid recovery parameters: {0}")]
    RecoveryParams(String),
}

pub type Result<T> = std::result::Result<T, AxError>;
