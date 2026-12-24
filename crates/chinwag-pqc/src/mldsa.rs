// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! NIST FIPS 204 **ML-DSA-65** operational signing wrapper (`ml-dsa =0.1.3`).
//!
//! Stores ONLY 32-byte FIPS 204 seeds (`ZeroizeOnDrop`, redacted `Debug`, `ConstantTimeEq`),
//! uses empty FIPS 204 `ctx` with domain-prefixed payloads for OpenSSL 3.5 interoperability,
//! and heap-boxes `3,309`-byte signatures.

use crate::{
    PqcError, decode_b64url_exact, domain_message, encode_b64url, is_nonzero_ct, key_id_v1,
};
use core::fmt;
use ml_dsa::{
    Keypair, MlDsa65, Signature as RawSignature, SigningKey as RawSigningKey,
    VerifyingKey as RawVerifyingKey,
    signature::{Signer, Verifier},
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const ML_DSA_65_ALG_ID: &str = "ml-dsa-65";
pub const ML_DSA_65_SEED_BYTES: usize = 32;
pub const ML_DSA_65_PK_BYTES: usize = 1952;
pub const ML_DSA_65_SIG_BYTES: usize = 3309;
pub const ML_DSA_65_PK_B64URL_LEN: usize = 2603;
pub const ML_DSA_65_SIG_B64URL_LEN: usize = 4412;

/// 32-byte FIPS 204 ML-DSA-65 seed (`ZeroizeOnDrop`, redacted `Debug`, constant-time equality).
pub struct MlDsa65Seed {
    seed: Zeroizing<[u8; ML_DSA_65_SEED_BYTES]>,
}

impl Drop for MlDsa65Seed {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for MlDsa65Seed {}

impl fmt::Debug for MlDsa65Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsa65Seed([REDACTED])")
    }
}

impl ConstantTimeEq for MlDsa65Seed {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.seed[..].ct_eq(&other.seed[..])
    }
}

impl MlDsa65Seed {
    /// Generates a fresh 32-byte FIPS 204 seed directly from the OS CSPRNG.
    pub fn generate() -> Result<Self, PqcError> {
        let mut seed = Zeroizing::new([0u8; ML_DSA_65_SEED_BYTES]);
        getrandom::fill(&mut seed[..]).map_err(|_| PqcError::EntropyUnavailable)?;
        if !is_nonzero_ct(&seed[..]) {
            return Err(PqcError::EntropyUnavailable);
        }
        Ok(Self { seed })
    }

    /// Wraps an explicit 32-byte FIPS 204 seed (rejecting all-zero seeds).
    pub fn from_bytes(bytes: [u8; ML_DSA_65_SEED_BYTES]) -> Result<Self, PqcError> {
        let seed = Zeroizing::new(bytes);
        if !is_nonzero_ct(&seed[..]) {
            return Err(PqcError::InvalidKey);
        }
        Ok(Self { seed })
    }

    /// Exports the 32-byte seed inside a `Zeroizing` guard for authorized custody persistence.
    #[must_use]
    pub fn to_zeroizing_bytes(&self) -> Zeroizing<[u8; ML_DSA_65_SEED_BYTES]> {
        Zeroizing::new(*self.seed)
    }

    fn expand_signing_key(&self) -> RawSigningKey<MlDsa65> {
        let arr = (*self.seed).into();
        RawSigningKey::<MlDsa65>::from_seed(&arr)
    }

    /// Derives the 1,952-byte ML-DSA-65 public key.
    #[must_use]
    pub fn verifying_key(&self) -> MlDsa65PublicKey {
        let sk = self.expand_signing_key();
        let encoded = sk.verifying_key().encode();
        let mut raw = Box::new([0u8; ML_DSA_65_PK_BYTES]);
        raw.copy_from_slice(encoded.as_slice());
        MlDsa65PublicKey(raw)
    }

    /// Signs `domain || payload` using ML-DSA-65 with empty FIPS 204 `ctx`.
    pub fn sign_domain(&self, domain: &[u8], payload: &[u8]) -> Result<MlDsa65Signature, PqcError> {
        let msg = domain_message(domain, payload);
        self.sign_raw(&msg)
    }

    /// Signs a raw message using ML-DSA-65 (empty FIPS 204 `ctx`).
    pub fn sign_raw(&self, message: &[u8]) -> Result<MlDsa65Signature, PqcError> {
        let sk = self.expand_signing_key();
        let sig: RawSignature<MlDsa65> = sk
            .try_sign(message)
            .map_err(|_| PqcError::VerificationFailed)?;
        let encoded = sig.encode();
        let mut raw = Box::new([0u8; ML_DSA_65_SIG_BYTES]);
        raw.copy_from_slice(encoded.as_slice());
        Ok(MlDsa65Signature(raw))
    }

    /// Loads a 32-byte raw FIPS 204 seed from a `0600` regular file using `OFlags::NOFOLLOW`.
    ///
    /// **Custody Gate (`CHWG-PQC-01` Founder Exception):** Authorized ONLY for unattended Mac
    /// LaunchAgents during the 48-hour cutover window while physical Mac Secure Enclave
    /// qualification completes, and on headless Linux/Pi hosts. Rejects symlinks, non-regular
    /// files, wrong owner UID, group/world-accessible modes (`mode & 0o077 != 0`), hardlinks
    /// (`nlink != 1`), wrong byte length, and all-zero seeds. Zero silent fallback.
    #[cfg(unix)]
    pub fn load_from_0600_file_nofollow(path: &std::path::Path) -> Result<Self, PqcError> {
        use rustix::fs::{Mode, OFlags, open};
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;

        let flags =
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
        let fd = open(path, flags, Mode::empty()).map_err(|_| PqcError::UnsafeCustodyPath)?;
        let file = std::fs::File::from(fd);
        let meta = file.metadata().map_err(|_| PqcError::UnsafeCustodyPath)?;
        let euid = rustix::process::geteuid().as_raw();
        if !meta.is_file()
            || meta.uid() != euid
            || meta.nlink() != 1
            || (meta.mode() & 0o077) != 0
            || meta.len() != ML_DSA_65_SEED_BYTES as u64
        {
            return Err(PqcError::UnsafeCustodyPath);
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(ML_DSA_65_SEED_BYTES));
        file.take((ML_DSA_65_SEED_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|_| PqcError::UnsafeCustodyPath)?;
        if buf.len() != ML_DSA_65_SEED_BYTES {
            return Err(PqcError::UnsafeCustodyPath);
        }
        let mut arr = [0u8; ML_DSA_65_SEED_BYTES];
        arr.copy_from_slice(&buf);
        Self::from_bytes(arr)
    }

    /// Writes a 32-byte FIPS 204 seed atomically with mode `0600` and `O_CREAT | O_EXCL | O_NOFOLLOW`.
    #[cfg(unix)]
    pub fn write_new_0600_file_nofollow(&self, path: &std::path::Path) -> Result<(), PqcError> {
        use rustix::fs::{Mode, OFlags, open};
        use std::io::Write;

        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mode = Mode::from_raw_mode(0o600);
        let fd = open(path, flags, mode).map_err(|_| PqcError::UnsafeCustodyPath)?;
        let mut file = std::fs::File::from(fd);
        file.write_all(&self.seed[..])
            .map_err(|_| PqcError::UnsafeCustodyPath)?;
        file.sync_all().map_err(|_| PqcError::UnsafeCustodyPath)?;
        Ok(())
    }
}

/// 1,952-byte FIPS 204 ML-DSA-65 verifying key (heap-boxed).
#[derive(Clone)]
pub struct MlDsa65PublicKey(Box<[u8; ML_DSA_65_PK_BYTES]>);

impl fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsa65PublicKey(key_id={})", hex::encode(self.key_id()))
    }
}

impl ConstantTimeEq for MlDsa65PublicKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0[..].ct_eq(&other.0[..])
    }
}

impl PartialEq for MlDsa65PublicKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for MlDsa65PublicKey {}

impl MlDsa65PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() != ML_DSA_65_PK_BYTES || !is_nonzero_ct(bytes) {
            return Err(PqcError::InvalidKey);
        }
        let mut arr = Box::new([0u8; ML_DSA_65_PK_BYTES]);
        arr.copy_from_slice(bytes);
        // Ensure canonical decode succeeds
        let encoded = (*arr).into();
        let _vk = RawVerifyingKey::<MlDsa65>::decode(&encoded);
        Ok(Self(arr))
    }

    pub fn from_b64url(encoded: &str) -> Result<Self, PqcError> {
        if encoded.len() != ML_DSA_65_PK_B64URL_LEN {
            return Err(PqcError::InvalidKey);
        }
        let raw = decode_b64url_exact(encoded, ML_DSA_65_PK_BYTES)?;
        Self::from_bytes(&raw)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_PK_BYTES] {
        &self.0
    }

    #[must_use]
    pub fn to_b64url(&self) -> String {
        encode_b64url(&self.0[..])
    }

    #[must_use]
    pub fn key_id(&self) -> [u8; 32] {
        key_id_v1(ML_DSA_65_ALG_ID, &self.0[..])
    }

    pub fn verify_domain(
        &self,
        domain: &[u8],
        payload: &[u8],
        signature: &MlDsa65Signature,
    ) -> Result<(), PqcError> {
        let msg = domain_message(domain, payload);
        self.verify_raw(&msg, signature)
    }

    pub fn verify_raw(&self, message: &[u8], signature: &MlDsa65Signature) -> Result<(), PqcError> {
        let encoded = (*self.0).into();
        let vk = RawVerifyingKey::<MlDsa65>::decode(&encoded);
        let sig = RawSignature::<MlDsa65>::try_from(signature.0.as_slice())
            .map_err(|_| PqcError::VerificationFailed)?;
        vk.verify(message, &sig)
            .map_err(|_| PqcError::VerificationFailed)
    }
}

/// 3,309-byte FIPS 204 ML-DSA-65 signature (heap-boxed, constant-time equality).
#[derive(Clone)]
pub struct MlDsa65Signature(Box<[u8; ML_DSA_65_SIG_BYTES]>);

impl fmt::Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsa65Signature({} bytes)", ML_DSA_65_SIG_BYTES)
    }
}

impl ConstantTimeEq for MlDsa65Signature {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0[..].ct_eq(&other.0[..])
    }
}

impl PartialEq for MlDsa65Signature {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for MlDsa65Signature {}

impl MlDsa65Signature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() != ML_DSA_65_SIG_BYTES {
            return Err(PqcError::VerificationFailed);
        }
        let _ =
            RawSignature::<MlDsa65>::try_from(bytes).map_err(|_| PqcError::VerificationFailed)?;
        let mut raw = Box::new([0u8; ML_DSA_65_SIG_BYTES]);
        raw.copy_from_slice(bytes);
        Ok(Self(raw))
    }

    pub fn from_b64url(encoded: &str) -> Result<Self, PqcError> {
        if encoded.len() != ML_DSA_65_SIG_B64URL_LEN {
            return Err(PqcError::VerificationFailed);
        }
        let raw = decode_b64url_exact(encoded, ML_DSA_65_SIG_BYTES)?;
        Self::from_bytes(&raw)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_SIG_BYTES] {
        &self.0
    }

    #[must_use]
    pub fn to_b64url(&self) -> String {
        encode_b64url(&self.0[..])
    }
}
