//! Password generator and strength (entropy) estimate.
//!
//! Uniform selection from the system RNG; guarantees at least one character
//! from each chosen class, then shuffles. The entropy estimate uses the size
//! of the pool of characters actually present.

use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::Rng;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.?/";

/// Character classes to include.
#[derive(Clone, Copy)]
pub struct PwOptions {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for PwOptions {
    fn default() -> Self {
        PwOptions {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
        }
    }
}

impl PwOptions {
    fn pools(&self) -> Vec<&'static [u8]> {
        let mut v = Vec::new();
        if self.lower {
            v.push(LOWER);
        }
        if self.upper {
            v.push(UPPER);
        }
        if self.digits {
            v.push(DIGITS);
        }
        if self.symbols {
            v.push(SYMBOLS);
        }
        v
    }

    /// Total size of the character pool.
    pub fn pool_size(&self) -> usize {
        self.pools().iter().map(|p| p.len()).sum()
    }
}

/// Generates a password from the options. If no class is selected,
/// lowercase letters are used as a fallback. The length is at least the
/// number of selected classes.
pub fn generate_password(opts: &PwOptions) -> String {
    let mut pools = opts.pools();
    if pools.is_empty() {
        pools.push(LOWER);
    }
    let all: Vec<u8> = pools.iter().flat_map(|p| p.iter().copied()).collect();
    let len = opts.length.max(pools.len()).max(1);

    let mut rng = OsRng;
    let mut chars: Vec<u8> = Vec::with_capacity(len);
    // at least one character from each selected class
    for pool in &pools {
        chars.push(pool[rng.gen_range(0..pool.len())]);
    }
    // fill the rest by drawing from the whole set
    while chars.len() < len {
        chars.push(all[rng.gen_range(0..all.len())]);
    }
    chars.shuffle(&mut rng);
    String::from_utf8(chars).unwrap_or_default()
}

/// Entropy in bits of a password of length `len` over a pool of `pool_size`.
pub fn entropy_bits(len: usize, pool_size: usize) -> f64 {
    if pool_size <= 1 || len == 0 {
        return 0.0;
    }
    len as f64 * (pool_size as f64).log2()
}

/// Estimates the entropy of an existing password from the classes it contains.
pub fn estimate_entropy(pw: &str) -> f64 {
    if pw.is_empty() {
        return 0.0;
    }
    let mut pool = 0usize;
    if pw.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if pw.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if pw.chars().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if pw.chars().any(|c| !c.is_ascii_alphanumeric()) {
        pool += SYMBOLS.len();
    }
    entropy_bits(pw.chars().count(), pool.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_and_classes() {
        let opts = PwOptions {
            length: 24,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
        };
        let pw = generate_password(&opts);
        assert_eq!(pw.chars().count(), 24);
        assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pw.chars().any(|c| c.is_ascii_digit()));
        assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));
    }

    #[test]
    fn digits_only() {
        let opts = PwOptions {
            length: 10,
            lower: false,
            upper: false,
            digits: true,
            symbols: false,
        };
        let pw = generate_password(&opts);
        assert!(pw.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(opts.pool_size(), 10);
    }

    #[test]
    fn entropy_grows_with_length() {
        assert!(entropy_bits(20, 90) > entropy_bits(10, 90));
        assert!(estimate_entropy("aaaaaaaa") < estimate_entropy("aA1!aA1!"));
    }

    #[test]
    fn passwords_differ() {
        let o = PwOptions::default();
        assert_ne!(generate_password(&o), generate_password(&o));
    }
}
