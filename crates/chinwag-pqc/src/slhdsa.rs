// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Hardened NIST FIPS 205 **SLH-DSA-SHA2-192s** offline root wrapper (`slh-dsa =0.2.0`).
//!
//! Enforces ALL FOUR mandatory `CHWG-PQC-01` safeguards against upstream `slh-dsa =0.2.0`:
//! 1. **Stack-Overflow Guard:** Runs `Sha2_192s` keygen, signing, and verification on an explicit
//!    `2 MiB` (`>= 1 MiB`) stack thread on native `std` targets and heap-boxes `16,224`-byte
//!    signatures (`Box<[u8; 16224]>`), eliminating stack-overflow risk on `x86_64-unknown-linux-musl`
//!    (`128 KiB` default pthread stack).
//! 2. **Zeroize on Drop:** Pins `slh-dsa` `features = ["alloc", "zeroize"]` and stores the 96-byte
//!    root secret inside `Zeroizing<[u8; 96]>`.
//! 3. **Redacted `Debug` & Constant-Time Equality:** Defeats upstream `#[derive(Debug)]` secret-key
//!    leakage and non-constant-time `PartialEq`.
//! 4. **OS CSPRNG Only:** Samples all keygen entropy (`72 B`) and hedged signing randomizers (`24 B`)
//!    directly from `getrandom =0.4.3`.

use crate::{
    PqcError, PreSampledEntropy, decode_b64url_exact, domain_message, encode_b64url, is_nonzero_ct,
    key_id_v1,
};
use core::fmt;
use sha2::{Digest, Sha256};
use slh_dsa::{
    Sha2_192s, Signature as RawSignature, SigningKey as RawSigningKey,
    VerifyingKey as RawVerifyingKey, signature::Keypair,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const SLH_DSA_192S_ALG_ID: &str = "slh-dsa-sha2-192s";
pub const SLH_DSA_192S_N_BYTES: usize = 24;
pub const SLH_DSA_192S_PK_BYTES: usize = 48;
pub const SLH_DSA_192S_SK_BYTES: usize = 96;
pub const SLH_DSA_192S_SIG_BYTES: usize = 16_224;
pub const SLH_DSA_192S_PK_B64URL_LEN: usize = 64;
pub const SLH_DSA_192S_SIG_B64URL_LEN: usize = 21_632;

/// Minimum explicit thread stack size (`2 MiB >= 1 MiB`) for `SLH-DSA-SHA2-192s` operations.
pub const SLH_DSA_GUARDED_STACK_BYTES: usize = 2 * 1024 * 1024;

#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
fn run_on_guarded_stack<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, PqcError> + Send + 'static,
) -> Result<T, PqcError> {
    let handle = std::thread::Builder::new()
        .name("chinwag-slh-dsa-guarded".to_owned())
        .stack_size(SLH_DSA_GUARDED_STACK_BYTES)
        .spawn(f)
        .map_err(|_| PqcError::GuardedThreadFailed)?;
    handle.join().map_err(|_| PqcError::GuardedThreadFailed)?
}

#[cfg(any(not(feature = "std"), target_arch = "wasm32"))]
fn run_on_guarded_stack<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, PqcError> + Send + 'static,
) -> Result<T, PqcError> {
    f()
}

/// Hardened 96-byte FIPS 205 `SLH-DSA-SHA2-192s` offline root signing key.
pub struct SlhDsa192sSigningKey {
    sk_bytes: Zeroizing<[u8; SLH_DSA_192S_SK_BYTES]>,
}

impl Drop for SlhDsa192sSigningKey {
    fn drop(&mut self) {
        self.sk_bytes.zeroize();
    }
}

impl ZeroizeOnDrop for SlhDsa192sSigningKey {}

impl fmt::Debug for SlhDsa192sSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SlhDsa192sSigningKey([REDACTED])")
    }
}

impl ConstantTimeEq for SlhDsa192sSigningKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.sk_bytes[..].ct_eq(&other.sk_bytes[..])
    }
}

impl SlhDsa192sSigningKey {
    /// Generates a fresh offline `SLH-DSA-SHA2-192s` root keypair on a `>= 2 MiB` guarded stack
    /// using 72 bytes of OS CSPRNG entropy (`sk_seed || sk_prf || pk_seed`).
    pub fn generate() -> Result<Self, PqcError> {
        run_on_guarded_stack(|| {
            let mut entropy = PreSampledEntropy::<72>::sample_os()?;
            let sk = RawSigningKey::<Sha2_192s>::new(&mut entropy);
            entropy.finish()?;
            let vec = Zeroizing::new(sk.to_vec());
            if vec.len() != SLH_DSA_192S_SK_BYTES {
                return Err(PqcError::InvalidKey);
            }
            let mut arr = Zeroizing::new([0u8; SLH_DSA_192S_SK_BYTES]);
            arr.copy_from_slice(&vec);
            Ok(Self { sk_bytes: arr })
        })
    }

    /// Reconstructs a `SlhDsa192sSigningKey` from its canonical 96-byte FIPS 205 encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() != SLH_DSA_192S_SK_BYTES || !is_nonzero_ct(bytes) {
            return Err(PqcError::InvalidKey);
        }
        let mut owned = Zeroizing::new([0u8; SLH_DSA_192S_SK_BYTES]);
        owned.copy_from_slice(bytes);
        // Validate by checking embedded verifying key matches sk_seed/pk_seed consistency.
        let check_bytes = Zeroizing::new(*owned);
        run_on_guarded_stack(move || {
            let parsed = RawSigningKey::<Sha2_192s>::try_from(check_bytes.as_slice())
                .map_err(|_| PqcError::InvalidKey)?;
            let derived = RawSigningKey::<Sha2_192s>::slh_keygen_internal(
                &check_bytes[0..24],
                &check_bytes[24..48],
                &check_bytes[48..72],
            );
            let parsed_pk = parsed.verifying_key().to_vec();
            let derived_pk = derived.verifying_key().to_vec();
            if !bool::from(parsed_pk.as_slice().ct_eq(derived_pk.as_slice())) {
                return Err(PqcError::InvalidKey);
            }
            Ok(())
        })?;
        Ok(Self { sk_bytes: owned })
    }

    /// Exports the 96-byte secret key inside a `Zeroizing` buffer for encrypted `age1pq1...` backup.
    #[must_use]
    pub fn to_zeroizing_bytes(&self) -> Zeroizing<[u8; SLH_DSA_192S_SK_BYTES]> {
        Zeroizing::new(*self.sk_bytes)
    }

    /// Returns the 48-byte `SLH-DSA-SHA2-192s` verifying (root pin) public key.
    #[must_use]
    pub fn verifying_key(&self) -> SlhDsa192sPublicKey {
        let mut pk = [0u8; SLH_DSA_192S_PK_BYTES];
        pk.copy_from_slice(&self.sk_bytes[48..96]);
        SlhDsa192sPublicKey(pk)
    }

    /// Signs `domain || payload` with FIPS 205 hedged signing (24-byte OS CSPRNG randomizer,
    /// empty `ctx`) on a `>= 2 MiB` guarded stack, returning a heap-boxed `16,224`-byte signature.
    pub fn sign_domain(
        &self,
        domain: &[u8],
        payload: &[u8],
    ) -> Result<SlhDsa192sSignature, PqcError> {
        let msg = domain_message(domain, payload);
        self.sign_raw(&msg)
    }

    /// Signs a raw message with FIPS 205 hedged signing (empty `ctx`) on a `>= 2 MiB` guarded stack.
    pub fn sign_raw(&self, message: &[u8]) -> Result<SlhDsa192sSignature, PqcError> {
        let sk_copy = Zeroizing::new(*self.sk_bytes);
        let msg_owned = message.to_vec();
        let mut opt_rand = Zeroizing::new([0u8; SLH_DSA_192S_N_BYTES]);
        getrandom::fill(&mut opt_rand[..]).map_err(|_| PqcError::EntropyUnavailable)?;
        if !is_nonzero_ct(&opt_rand[..]) {
            return Err(PqcError::EntropyUnavailable);
        }
        run_on_guarded_stack(move || {
            let sk = RawSigningKey::<Sha2_192s>::try_from(sk_copy.as_slice())
                .map_err(|_| PqcError::InvalidKey)?;
            let sig = sk
                .try_sign_with_context(&msg_owned, &[], Some(&opt_rand[..]))
                .map_err(|_| PqcError::VerificationFailed)?;
            let vec = sig.to_vec();
            if vec.len() != SLH_DSA_192S_SIG_BYTES {
                return Err(PqcError::VerificationFailed);
            }
            let mut boxed = Box::new([0u8; SLH_DSA_192S_SIG_BYTES]);
            boxed.copy_from_slice(&vec);
            Ok(SlhDsa192sSignature(boxed))
        })
    }

    /// FIPS 205 `slh_keygen_internal` deterministic key derivation strictly for published NIST ACVP KATs.
    #[doc(hidden)]
    pub fn kat_keygen_internal(
        sk_seed: &[u8; 24],
        sk_prf: &[u8; 24],
        pk_seed: &[u8; 24],
    ) -> Result<Self, PqcError> {
        let s = *sk_seed;
        let p = *sk_prf;
        let k = *pk_seed;
        run_on_guarded_stack(move || {
            let sk = RawSigningKey::<Sha2_192s>::slh_keygen_internal(&s, &p, &k);
            let vec = Zeroizing::new(sk.to_vec());
            let mut arr = Zeroizing::new([0u8; SLH_DSA_192S_SK_BYTES]);
            arr.copy_from_slice(&vec);
            Ok(Self { sk_bytes: arr })
        })
    }
}

/// 48-byte FIPS 205 `SLH-DSA-SHA2-192s` root verifying key.
#[derive(Clone, Copy)]
pub struct SlhDsa192sPublicKey([u8; SLH_DSA_192S_PK_BYTES]);

impl fmt::Debug for SlhDsa192sPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SlhDsa192sPublicKey(fingerprint={})",
            self.fingerprint_sha256_hex()
        )
    }
}

impl ConstantTimeEq for SlhDsa192sPublicKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0[..].ct_eq(&other.0[..])
    }
}

impl PartialEq for SlhDsa192sPublicKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SlhDsa192sPublicKey {}

impl SlhDsa192sPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() != SLH_DSA_192S_PK_BYTES || !is_nonzero_ct(bytes) {
            return Err(PqcError::InvalidKey);
        }
        let mut arr = [0u8; SLH_DSA_192S_PK_BYTES];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    pub fn from_b64url(encoded: &str) -> Result<Self, PqcError> {
        if encoded.len() != SLH_DSA_192S_PK_B64URL_LEN {
            return Err(PqcError::InvalidKey);
        }
        let raw = decode_b64url_exact(encoded, SLH_DSA_192S_PK_BYTES)?;
        Self::from_bytes(&raw)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SLH_DSA_192S_PK_BYTES] {
        &self.0
    }

    #[must_use]
    pub fn to_b64url(&self) -> String {
        encode_b64url(&self.0[..])
    }

    #[must_use]
    pub fn key_id(&self) -> [u8; 32] {
        key_id_v1(SLH_DSA_192S_ALG_ID, &self.0[..])
    }

    /// Human-verifiable SHA-256 fingerprint of the 48-byte root public key for offline out-of-band pinning.
    #[must_use]
    pub fn fingerprint_sha256_hex(&self) -> String {
        hex::encode(Sha256::digest(self.0))
    }

    /// Verifies `domain || payload` on a `>= 2 MiB` guarded stack (empty FIPS 205 `ctx`).
    pub fn verify_domain(
        &self,
        domain: &[u8],
        payload: &[u8],
        signature: &SlhDsa192sSignature,
    ) -> Result<(), PqcError> {
        let msg = domain_message(domain, payload);
        self.verify_raw(&msg, signature)
    }

    /// Verifies a raw message on a `>= 2 MiB` guarded stack (empty FIPS 205 `ctx`).
    pub fn verify_raw(
        &self,
        message: &[u8],
        signature: &SlhDsa192sSignature,
    ) -> Result<(), PqcError> {
        let pk_bytes = self.0;
        let msg_owned = message.to_vec();
        let sig_owned = signature.0.to_vec();
        run_on_guarded_stack(move || {
            let vk = RawVerifyingKey::<Sha2_192s>::try_from(pk_bytes.as_slice())
                .map_err(|_| PqcError::InvalidKey)?;
            let sig = RawSignature::<Sha2_192s>::try_from(sig_owned.as_slice())
                .map_err(|_| PqcError::VerificationFailed)?;
            vk.try_verify_with_context(&msg_owned, &[], &sig)
                .map_err(|_| PqcError::VerificationFailed)
        })
    }
}

/// Heap-boxed 16,224-byte FIPS 205 `SLH-DSA-SHA2-192s` signature.
#[derive(Clone)]
pub struct SlhDsa192sSignature(Box<[u8; SLH_DSA_192S_SIG_BYTES]>);

impl fmt::Debug for SlhDsa192sSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SlhDsa192sSignature({} bytes)", SLH_DSA_192S_SIG_BYTES)
    }
}

impl ConstantTimeEq for SlhDsa192sSignature {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0[..].ct_eq(&other.0[..])
    }
}

impl PartialEq for SlhDsa192sSignature {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SlhDsa192sSignature {}

impl SlhDsa192sSignature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() != SLH_DSA_192S_SIG_BYTES {
            return Err(PqcError::VerificationFailed);
        }
        let mut boxed = Box::new([0u8; SLH_DSA_192S_SIG_BYTES]);
        boxed.copy_from_slice(bytes);
        Ok(Self(boxed))
    }

    pub fn from_b64url(encoded: &str) -> Result<Self, PqcError> {
        if encoded.len() != SLH_DSA_192S_SIG_B64URL_LEN {
            return Err(PqcError::VerificationFailed);
        }
        let raw = decode_b64url_exact(encoded, SLH_DSA_192S_SIG_BYTES)?;
        Self::from_bytes(&raw)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SLH_DSA_192S_SIG_BYTES] {
        &self.0
    }

    #[must_use]
    pub fn to_b64url(&self) -> String {
        encode_b64url(&self.0[..])
    }
}
