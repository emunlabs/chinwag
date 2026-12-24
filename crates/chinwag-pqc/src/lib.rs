// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Chinwag Post-Quantum Cryptography Core (`CHWG-PQC-01` Wave 1A).
//!
//! Provides `#![forbid(unsafe_code)]`, `wasm32`-compatible wrappers around:
//! - **ML-DSA-65** (NIST FIPS 204, `ml-dsa =0.1.3`) for operational seat/host/bus/claim/CI signing;
//! - **SLH-DSA-SHA2-192s** (NIST FIPS 205, `slh-dsa =0.2.0`) for offline owner/authority/roster root
//!   ceremonies, wrapped with redacted `Debug`, `ZeroizeOnDrop`, `ConstantTimeEq`, heap-boxed
//!   `16,224`-byte signatures, and explicit `>= 1 MiB` stack guards (safe on `musl` 128 KiB threads);
//! - **HPKE** (`hpke =0.15.1`) supporting both **`X-Wing` (`0x647a`, `X25519-MLKEM768`)** and pure
//!   **`ML-KEM-768` (`0x0041`)** + `HKDF-SHA256` + `ChaCha20Poly1305`;
//! - **Offline Root-Signed Trust Bootstrap** (`48 B` root pin, bootstrap-only `32 B` key IDs,
//!   `<= 2 MiB` `OfflineRosterBundleV2`, `HostAuthorityV2`, `HostEnrollmentV4`, `WaitReconciliationV2`).

pub mod kem;
pub mod mldsa;
pub mod slhdsa;
pub mod trust;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use core::convert::Infallible;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const KEY_ID_DOMAIN_V1: &[u8] = b"chinwag-key-id/v1\0";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PqcError {
    #[error("operating-system CSPRNG entropy unavailable")]
    EntropyUnavailable,
    #[error("invalid key material or non-canonical encoding")]
    InvalidKey,
    #[error("invalid signature encoding or verification failed")]
    VerificationFailed,
    #[error("HPKE encapsulation or decryption failed")]
    HpkeFailed,
    #[error("payload or bundle exceeds hard size bound")]
    SizeLimitExceeded,
    #[error("schema, epoch, binding, or policy check rejected")]
    PolicyRejected,
    #[error("cold cache has no verified local trust bundle; fail closed")]
    ColdCacheHold,
    #[error("unsafe key file permissions, ownership, or symlink rejected")]
    UnsafeCustodyPath,
    #[error("guarded execution thread failed")]
    GuardedThreadFailed,
}

/// Computes Chinwag's canonical algorithm-tagged 32-byte key identifier:
/// `SHA-256("chinwag-key-id/v1\0" || alg_id || "\0" || canonical_pubkey)`.
#[must_use]
pub fn key_id_v1(alg_id: &str, canonical_pubkey: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(KEY_ID_DOMAIN_V1);
    h.update(alg_id.as_bytes());
    h.update(b"\0");
    h.update(canonical_pubkey);
    h.finalize().into()
}

/// Encodes raw bytes into canonical unpadded `base64url` (RFC 4648 §5).
#[must_use]
pub fn encode_b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes strictly canonical unpadded `base64url` bytes (rejecting padding, whitespace,
/// or non-canonical trailing bits).
pub fn decode_b64url_exact(encoded: &str, expected_len: usize) -> Result<Vec<u8>, PqcError> {
    if encoded.contains('=') || encoded.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(PqcError::InvalidKey);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| PqcError::InvalidKey)?;
    if decoded.len() != expected_len || URL_SAFE_NO_PAD.encode(&decoded) != encoded {
        return Err(PqcError::InvalidKey);
    }
    Ok(decoded)
}

/// Decodes a strict 64-character lowercase hexadecimal 32-byte digest.
pub fn decode_hex_32(encoded: &str) -> Result<[u8; 32], PqcError> {
    if encoded.len() != 64
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(PqcError::InvalidKey);
    }
    let raw = hex::decode(encoded).map_err(|_| PqcError::InvalidKey)?;
    raw.try_into().map_err(|_| PqcError::InvalidKey)
}

/// Pre-sampled OS CSPRNG buffer (`getrandom =0.4.3`) implementing `rand_core =0.10` `TryCryptoRng`
/// and `CryptoRng` for crates that take a caller RNG without depending on `getrandom` directly.
pub(crate) struct PreSampledEntropy<const N: usize> {
    buf: Zeroizing<[u8; N]>,
    offset: usize,
    overflowed: bool,
}

impl<const N: usize> PreSampledEntropy<N> {
    pub(crate) fn sample_os() -> Result<Self, PqcError> {
        let mut buf = Zeroizing::new([0u8; N]);
        getrandom::fill(&mut buf[..]).map_err(|_| PqcError::EntropyUnavailable)?;
        let zeros = [0u8; N];
        if bool::from(buf[..].ct_eq(&zeros[..])) {
            return Err(PqcError::EntropyUnavailable);
        }
        Ok(Self {
            buf,
            offset: 0,
            overflowed: false,
        })
    }

    pub(crate) fn finish(self) -> Result<(), PqcError> {
        if self.overflowed || self.offset != N {
            return Err(PqcError::EntropyUnavailable);
        }
        Ok(())
    }
}

impl<const N: usize> rand_core::TryRng for PreSampledEntropy<N> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut out = [0u8; 4];
        self.try_fill_bytes(&mut out)?;
        Ok(u32::from_le_bytes(out))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut out = [0u8; 8];
        self.try_fill_bytes(&mut out)?;
        Ok(u64::from_le_bytes(out))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        let Some(end) = self.offset.checked_add(dest.len()) else {
            self.overflowed = true;
            return Ok(());
        };
        if end > N {
            self.overflowed = true;
            return Ok(());
        }
        dest.copy_from_slice(&self.buf[self.offset..end]);
        self.offset = end;
        Ok(())
    }
}

impl<const N: usize> rand_core::TryCryptoRng for PreSampledEntropy<N> {}

/// Helper to build a domain-separated signing message (`domain || payload`).
#[must_use]
pub fn domain_message(domain: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + payload.len());
    out.extend_from_slice(domain);
    out.extend_from_slice(payload);
    out
}

/// Checks that a byte slice is not all zeroes in constant time.
#[must_use]
pub(crate) fn is_nonzero_ct(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    !bool::from(acc.ct_eq(&0u8))
}
