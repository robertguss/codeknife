//! Fast deterministic hashing helpers shared across blades.

use sha2::{Digest, Sha256};
use xxhash_rust::xxh3::xxh3_64;

/// Computes a 64-bit xxh3 fingerprint for fast structural comparisons and LSH.
#[must_use]
pub fn xxh3_u64(bytes: &[u8]) -> u64 {
    xxh3_64(bytes)
}

/// Computes a lowercase 16-char hex xxh3 digest.
#[must_use]
pub fn xxh3_hex(bytes: &[u8]) -> String {
    format!("{:016x}", xxh3_64(bytes))
}

/// Computes a lowercase SHA-256 hex digest for content-addressed caching and receipts.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_deterministic_and_expected_length() {
        assert_eq!(xxh3_u64(b"hello"), xxh3_u64(b"hello"));
        assert_eq!(xxh3_hex(b"hello").len(), 16);
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
