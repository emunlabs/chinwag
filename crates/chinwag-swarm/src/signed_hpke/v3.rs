// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! `CHWGHPKE` v3 (`<= 8 KiB` Fixed Header) End-to-End Post-Quantum Blind Transport
//! Framing with Dual `ML-DSA-65` (`K1` + `K2`) Verify-Before-Decrypt (`CHWG-PQC-01`
//! Wave 2 Check #9 & Wave 3 Check #11 · `INV-VERIFY-BEFORE-DECRYPT-01`).
//!
//! Exact fixed header sizes (matching `CHWG-PQC-01-sizing.csv` to the byte):
//! - **Tier 2 PQ/T Hybrid (`X-Wing` / `X25519-MLKEM768`, `kem_id = 0x647a`, `suite = 1`):**
//!   `132 + 1,120 (enc) + 3,309 (K1 ML-DSA-65) + 3,309 (K2 ML-DSA-65) + 4 (CRC32C) + 8 (len) + 16 (tag) = 7,898 B <= 8,192 B` (`294 B` headroom).
//! - **Tier 3 Strict PQ-Only (pure `ML-KEM-768`, `kem_id = 0x0041`, `suite = 2`):**
//!   `132 + 1,088 (enc) + 3,309 (K1 ML-DSA-65) + 3,309 (K2 ML-DSA-65) + 4 (CRC32C) + 8 (len) + 16 (tag) = 7,866 B <= 8,192 B` (`326 B` headroom).
//!
//! Zero HPKE decapsulations are ever executed before `CRC-32C`, timestamp freshness,
//! `ReplayWindow`, `K1` `ML-DSA-65`, `K2` `ML-DSA-65` (when relayed), and recipient
//! key fingerprint all verify cleanly.

#![forbid(unsafe_code)]

use crate::relay_failover::{FailoverError, ReplayWindow, validate_timestamp_window};
use crate::signed_hpke::{
    AEAD_TAG_BYTES, CHWGHPKE_MAGIC, FLAG_CLOUD_RELAY_K2_SIGNED, FLAG_DIRECT_P2P_K1_ONLY,
    HPKE_AEAD_CHACHA20_POLY1305, HPKE_KDF_HKDF_SHA256, MAX_SIGNED_HPKE_PAYLOAD_BYTES,
    SignedHpkeError, compute_crc32c,
};
use chinwag_pqc::kem::{
    HPKE_KEM_ID_MLKEM768, HPKE_KEM_ID_XWING, HpkeKemSuite, KemPublicKey, KemSeed,
};
use chinwag_pqc::mldsa::{ML_DSA_65_SIG_BYTES, MlDsa65PublicKey, MlDsa65Seed, MlDsa65Signature};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const CHWGHPKE_VERSION_V3: u8 = 3;
pub const CHWGHPKE_SUITE_V3_XWING: u8 = 1;
pub const CHWGHPKE_SUITE_V3_MLKEM768: u8 = 2;

/// Hard fixed header cap (`8 KiB`) for `CHWGHPKE` v3 (`CHWG-PQC-01` Decision 2).
pub const CHWGHPKE_V3_MAX_FIXED_HEADER_BYTES: usize = 8 * 1024;
/// Exact fixed header length for `CHWGHPKE` v3 + `X-Wing` (`0x647a`): `7,898 B`.
pub const CHWGHPKE_V3_XWING_HEADER_BYTES: usize =
    132 + 1120 + ML_DSA_65_SIG_BYTES + ML_DSA_65_SIG_BYTES + 4 + 8 + AEAD_TAG_BYTES;
/// Exact fixed header length for `CHWGHPKE` v3 + pure `ML-KEM-768` (`0x0041`): `7,866 B`.
pub const CHWGHPKE_V3_MLKEM768_HEADER_BYTES: usize =
    132 + 1088 + ML_DSA_65_SIG_BYTES + ML_DSA_65_SIG_BYTES + 4 + 8 + AEAD_TAG_BYTES;

const _: () = {
    assert!(CHWGHPKE_V3_XWING_HEADER_BYTES == 7_898);
    assert!(CHWGHPKE_V3_MLKEM768_HEADER_BYTES == 7_866);
    assert!(CHWGHPKE_V3_XWING_HEADER_BYTES <= CHWGHPKE_V3_MAX_FIXED_HEADER_BYTES);
    assert!(CHWGHPKE_V3_MLKEM768_HEADER_BYTES <= CHWGHPKE_V3_MAX_FIXED_HEADER_BYTES);
};

const HPKE_V3_INFO_XWING: &[u8] = b"chinwag-signed-hpke-blob-v3/0x647a\0";
const HPKE_V3_INFO_MLKEM768: &[u8] = b"chinwag-signed-hpke-blob-v3/0x0041\0";
const ORIGIN_SIG_V3_DOMAIN: &[u8] = b"chinwag-origin-sig-v3/mldsa65/k1\0";
const RELAY_SIG_V3_DOMAIN: &[u8] = b"chinwag-cloud-relay-blob-sig-v3/mldsa65/k2\0";

fn suite_byte(kem: HpkeKemSuite) -> u8 {
    match kem {
        HpkeKemSuite::XWing => CHWGHPKE_SUITE_V3_XWING,
        HpkeKemSuite::MlKem768 => CHWGHPKE_SUITE_V3_MLKEM768,
    }
}

fn hpke_v3_info(kem: HpkeKemSuite) -> &'static [u8] {
    match kem {
        HpkeKemSuite::XWing => HPKE_V3_INFO_XWING,
        HpkeKemSuite::MlKem768 => HPKE_V3_INFO_MLKEM768,
    }
}

pub fn fixed_header_len(kem: HpkeKemSuite) -> usize {
    match kem {
        HpkeKemSuite::XWing => CHWGHPKE_V3_XWING_HEADER_BYTES,
        HpkeKemSuite::MlKem768 => CHWGHPKE_V3_MLKEM768_HEADER_BYTES,
    }
}

/// Pinned `K1` origin `ML-DSA-65` verifying keys indexed by `chinwag_pqc::key_id_v1`.
#[derive(Debug, Clone, Default)]
pub struct OriginKeyRingV3 {
    by_key_id: BTreeMap<[u8; 32], MlDsa65PublicKey>,
}

impl OriginKeyRingV3 {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enroll(&mut self, pk: MlDsa65PublicKey) -> [u8; 32] {
        let key_id = pk.key_id();
        self.by_key_id.insert(key_id, pk);
        key_id
    }

    pub fn lookup(&self, key_id: &[u8; 32]) -> Option<&MlDsa65PublicKey> {
        self.by_key_id.get(key_id)
    }
}

/// Pinned `K2` regional blind-relay `ML-DSA-65` verifying keys (supports active + rollover keys).
#[derive(Debug, Clone, Default)]
pub struct RelayKeyRingV3 {
    verifiers: Vec<MlDsa65PublicKey>,
}

impl RelayKeyRingV3 {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enroll(&mut self, pk: MlDsa65PublicKey) {
        if !self.verifiers.iter().any(|existing| existing == &pk) {
            self.verifiers.push(pk);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.verifiers.is_empty()
    }
}

#[derive(Debug, Clone, Copy)]
pub enum RelaySignaturePolicyV3<'a> {
    RequireCloudK2(&'a RelayKeyRingV3),
    AllowDirectP2pK1Only,
}

#[derive(Clone)]
pub struct SealBlobParamsV3<'a> {
    pub origin_signing_seed_k1: &'a MlDsa65Seed,
    pub recipient_kem_public: &'a KemPublicKey,
    pub t_coalesce: [u8; 32],
    pub sequence: u64,
    pub timestamp_unix_micros: u64,
    pub plaintext: &'a [u8],
}

impl std::fmt::Debug for SealBlobParamsV3<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealBlobParamsV3")
            .field("origin_signing_seed_k1", &"[REDACTED]")
            .field("recipient_kem_suite", &self.recipient_kem_public.suite())
            .field("sequence", &self.sequence)
            .field("timestamp_unix_micros", &self.timestamp_unix_micros)
            .field("plaintext_len", &self.plaintext.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedPlaintextBlobV3 {
    pub kem_suite: HpkeKemSuite,
    pub sender_key_id: [u8; 32],
    pub recipient_key_id: [u8; 32],
    pub t_coalesce: [u8; 32],
    pub sequence: u64,
    pub timestamp_unix_micros: u64,
    pub flags: u16,
    pub fixed_header_bytes: usize,
    pub plaintext: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for VerifiedPlaintextBlobV3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedPlaintextBlobV3")
            .field("kem_suite", &self.kem_suite)
            .field("sequence", &self.sequence)
            .field("timestamp_unix_micros", &self.timestamp_unix_micros)
            .field("flags", &self.flags)
            .field("fixed_header_bytes", &self.fixed_header_bytes)
            .field(
                "plaintext",
                &format!("[REDACTED {} B]", self.plaintext.len()),
            )
            .finish()
    }
}

fn origin_sig_k1_v3_preimage(
    aad_header: &[u8],
    ciphertext_len: u64,
    aead_tag: &[u8; AEAD_TAG_BYTES],
    ciphertext_payload: &[u8],
) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(aead_tag);
    hasher.update(ciphertext_payload);
    let body_digest = hasher.finalize();

    let mut out = Vec::with_capacity(ORIGIN_SIG_V3_DOMAIN.len() + aad_header.len() + 8 + 32);
    out.extend_from_slice(ORIGIN_SIG_V3_DOMAIN);
    out.extend_from_slice(aad_header);
    out.extend_from_slice(&ciphertext_len.to_be_bytes());
    out.extend_from_slice(body_digest.as_bytes());
    out
}

fn relay_sig_k2_v3_preimage(
    header_with_k1: &[u8],
    ciphertext_len: u64,
    aead_tag: &[u8; AEAD_TAG_BYTES],
    ciphertext_payload: &[u8],
) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(aead_tag);
    hasher.update(ciphertext_payload);
    let body_digest = hasher.finalize();

    let mut out = Vec::with_capacity(RELAY_SIG_V3_DOMAIN.len() + header_with_k1.len() + 8 + 32);
    out.extend_from_slice(RELAY_SIG_V3_DOMAIN);
    out.extend_from_slice(header_with_k1);
    out.extend_from_slice(&ciphertext_len.to_be_bytes());
    out.extend_from_slice(body_digest.as_bytes());
    out
}

/// Seals a `CHWGHPKE` v3 frame (`X-Wing 0x647a` or pure `ML-KEM-768 0x0041`) with `ML-DSA-65`
/// `K1` origin signature and optional immediate `K2` relay signature.
pub fn seal_signed_hpke_blob_v3(
    params: SealBlobParamsV3<'_>,
    optional_relay_k2: Option<&MlDsa65Seed>,
) -> Result<Vec<u8>, SignedHpkeError> {
    let flags = if optional_relay_k2.is_some() {
        FLAG_CLOUD_RELAY_K2_SIGNED
    } else {
        FLAG_DIRECT_P2P_K1_ONLY
    };
    seal_v3_inner(params, flags, optional_relay_k2)
}

/// Seals a `CHWGHPKE` v3 frame marked `FLAG_CLOUD_RELAY_K2_SIGNED` with a zeroed `K2` slot
/// so a zero-knowledge regional blind relay can verify `K1` and counter-sign `K2` via
/// [`countersign_relay_blob_k2_v3`] without ever accessing plaintext.
pub fn seal_for_blind_relay_transit_v3(
    params: SealBlobParamsV3<'_>,
) -> Result<Vec<u8>, SignedHpkeError> {
    seal_v3_inner(params, FLAG_CLOUD_RELAY_K2_SIGNED, None)
}

fn seal_v3_inner(
    params: SealBlobParamsV3<'_>,
    flags: u16,
    optional_relay_k2: Option<&MlDsa65Seed>,
) -> Result<Vec<u8>, SignedHpkeError> {
    if params.sequence == 0 {
        return Err(SignedHpkeError::ReplayOrFreshness(
            FailoverError::ZeroSequence,
        ));
    }
    if params.timestamp_unix_micros == 0 {
        return Err(SignedHpkeError::ReplayOrFreshness(
            FailoverError::TimestampSkew {
                packet_micros: 0,
                now_micros: 0,
            },
        ));
    }
    if params.plaintext.len() > MAX_SIGNED_HPKE_PAYLOAD_BYTES {
        return Err(SignedHpkeError::InvalidFrameLength);
    }

    let kem_suite = params.recipient_kem_public.suite();
    let enc_len = kem_suite.encapped_key_bytes();
    let header_len = fixed_header_len(kem_suite);
    if header_len > CHWGHPKE_V3_MAX_FIXED_HEADER_BYTES {
        return Err(SignedHpkeError::UnsupportedHeaderSuite);
    }

    let sender_key_id = params.origin_signing_seed_k1.verifying_key().key_id();
    let recipient_key_id = *blake3::hash(params.recipient_kem_public.as_bytes()).as_bytes();

    let aad_end = 132 + enc_len;
    let k1_end = aad_end + ML_DSA_65_SIG_BYTES;
    let k2_end = k1_end + ML_DSA_65_SIG_BYTES;

    let mut prefix = Vec::with_capacity(aad_end);
    prefix.extend_from_slice(CHWGHPKE_MAGIC);
    prefix.push(CHWGHPKE_VERSION_V3);
    prefix.push(suite_byte(kem_suite));
    prefix.extend_from_slice(&flags.to_be_bytes());
    prefix.extend_from_slice(&kem_suite.kem_id().to_be_bytes());
    prefix.extend_from_slice(&HPKE_KDF_HKDF_SHA256.to_be_bytes());
    prefix.extend_from_slice(&HPKE_AEAD_CHACHA20_POLY1305.to_be_bytes());
    prefix.extend_from_slice(&0u16.to_be_bytes());
    prefix.extend_from_slice(&sender_key_id);
    prefix.extend_from_slice(&recipient_key_id);
    prefix.extend_from_slice(&params.t_coalesce);
    prefix.extend_from_slice(&params.sequence.to_be_bytes());
    prefix.extend_from_slice(&params.timestamp_unix_micros.to_be_bytes());
    debug_assert_eq!(prefix.len(), 132);

    // Note: encapped key must be included in AAD (`wire[0..aad_end]`).
    // Use hpke directly via chinwag-pqc's two-step or seal_base with AAD?
    // Wait: HPKE Base mode derives the shared secret from `enc` independently of AAD,
    // so we bind `prefix || enc` as AAD cleanly!
    let (enc, sealed_ct_and_tag) = seal_hpke_v3_with_enc_bound_aad(
        params.recipient_kem_public,
        hpke_v3_info(kem_suite),
        &prefix,
        params.plaintext,
    )?;
    if enc.len() != enc_len || sealed_ct_and_tag.len() != params.plaintext.len() + AEAD_TAG_BYTES {
        return Err(SignedHpkeError::HpkeCryptoFailed);
    }

    let (ct_payload, tag_slice) = sealed_ct_and_tag.split_at(params.plaintext.len());
    let mut aead_tag = [0u8; AEAD_TAG_BYTES];
    aead_tag.copy_from_slice(tag_slice);
    let ciphertext_len = params.plaintext.len() as u64;

    let mut wire = Vec::with_capacity(header_len + params.plaintext.len());
    wire.extend_from_slice(&prefix);
    wire.extend_from_slice(&enc);
    debug_assert_eq!(wire.len(), aad_end);

    let k1_msg =
        origin_sig_k1_v3_preimage(&wire[0..aad_end], ciphertext_len, &aead_tag, ct_payload);
    let sig_k1 = params
        .origin_signing_seed_k1
        .sign_raw(&k1_msg)
        .map_err(|_| SignedHpkeError::OriginSignatureInvalid)?;
    wire.extend_from_slice(sig_k1.as_bytes());
    debug_assert_eq!(wire.len(), k1_end);

    if let Some(relay_seed) = optional_relay_k2 {
        let k2_msg =
            relay_sig_k2_v3_preimage(&wire[0..k1_end], ciphertext_len, &aead_tag, ct_payload);
        let sig_k2 = relay_seed
            .sign_raw(&k2_msg)
            .map_err(|_| SignedHpkeError::RelaySignatureInvalid)?;
        wire.extend_from_slice(sig_k2.as_bytes());
    } else {
        wire.extend_from_slice(&[0u8; ML_DSA_65_SIG_BYTES]);
    }
    debug_assert_eq!(wire.len(), k2_end);

    let crc = compute_crc32c(&wire[0..k2_end]);
    wire.extend_from_slice(&crc.to_be_bytes());
    wire.extend_from_slice(&ciphertext_len.to_be_bytes());
    wire.extend_from_slice(&aead_tag);
    debug_assert_eq!(wire.len(), header_len);

    wire.extend_from_slice(ct_payload);
    Ok(wire)
}

fn seal_hpke_v3_with_enc_bound_aad(
    pk: &KemPublicKey,
    info: &[u8],
    header_prefix_0_132: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), SignedHpkeError> {
    use core::convert::Infallible;
    use hpke::{
        Deserializable, Kem as KemTrait, OpModeS, Serializable,
        aead::ChaCha20Poly1305 as HpkeChaCha,
        kdf::HkdfSha256,
        kem::{MlKem768, XWing},
        rand_core::{TryCryptoRng, TryRng},
    };

    struct OsBuf<const N: usize> {
        buf: Zeroizing<[u8; N]>,
        pos: usize,
        bad: bool,
    }
    impl<const N: usize> OsBuf<N> {
        fn new() -> Result<Self, SignedHpkeError> {
            let mut buf = Zeroizing::new([0u8; N]);
            getrandom::fill(&mut buf[..]).map_err(|_| SignedHpkeError::EntropyUnavailable)?;
            if bool::from(buf[..].ct_eq(&[0u8; N])) {
                return Err(SignedHpkeError::EntropyUnavailable);
            }
            Ok(Self {
                buf,
                pos: 0,
                bad: false,
            })
        }
        fn finish(self) -> Result<(), SignedHpkeError> {
            if self.bad || self.pos != N {
                Err(SignedHpkeError::EntropyUnavailable)
            } else {
                Ok(())
            }
        }
    }
    impl<const N: usize> TryRng for OsBuf<N> {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            let mut o = [0u8; 4];
            self.try_fill_bytes(&mut o)?;
            Ok(u32::from_le_bytes(o))
        }
        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            let mut o = [0u8; 8];
            self.try_fill_bytes(&mut o)?;
            Ok(u64::from_le_bytes(o))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            let avail = N.saturating_sub(self.pos);
            if self.bad || dst.len() > avail {
                self.bad = true;
                dst.fill(0);
                return Ok(());
            }
            let end = self.pos + dst.len();
            dst.copy_from_slice(&self.buf[self.pos..end]);
            self.buf[self.pos..end].fill(0);
            self.pos = end;
            Ok(())
        }
    }
    impl<const N: usize> TryCryptoRng for OsBuf<N> {}

    match pk.suite() {
        HpkeKemSuite::XWing => {
            let raw_pk = <XWing as KemTrait>::PublicKey::from_bytes(pk.as_bytes())
                .map_err(|_| SignedHpkeError::RecipientKeyMismatch)?;
            let mut rng = OsBuf::<64>::new()?;
            let (enc, mut tx) = hpke::setup_sender_with_rng::<HpkeChaCha, HkdfSha256, XWing>(
                &OpModeS::Base,
                &raw_pk,
                info,
                &mut rng,
            )
            .map_err(|_| SignedHpkeError::HpkeCryptoFailed)?;
            rng.finish()?;
            let enc_bytes = enc.to_bytes().to_vec();
            let mut aad = Vec::with_capacity(header_prefix_0_132.len() + enc_bytes.len());
            aad.extend_from_slice(header_prefix_0_132);
            aad.extend_from_slice(&enc_bytes);
            let ct = tx
                .seal(plaintext, &aad)
                .map_err(|_| SignedHpkeError::HpkeCryptoFailed)?;
            Ok((enc_bytes, ct))
        }
        HpkeKemSuite::MlKem768 => {
            let raw_pk = <MlKem768 as KemTrait>::PublicKey::from_bytes(pk.as_bytes())
                .map_err(|_| SignedHpkeError::RecipientKeyMismatch)?;
            let mut rng = OsBuf::<32>::new()?;
            let (enc, mut tx) = hpke::setup_sender_with_rng::<HpkeChaCha, HkdfSha256, MlKem768>(
                &OpModeS::Base,
                &raw_pk,
                info,
                &mut rng,
            )
            .map_err(|_| SignedHpkeError::HpkeCryptoFailed)?;
            rng.finish()?;
            let enc_bytes = enc.to_bytes().to_vec();
            let mut aad = Vec::with_capacity(header_prefix_0_132.len() + enc_bytes.len());
            aad.extend_from_slice(header_prefix_0_132);
            aad.extend_from_slice(&enc_bytes);
            let ct = tx
                .seal(plaintext, &aad)
                .map_err(|_| SignedHpkeError::HpkeCryptoFailed)?;
            Ok((enc_bytes, ct))
        }
    }
}

struct ParsedV3Header {
    kem_suite: HpkeKemSuite,
    flags: u16,
    aad_end: usize,
    k1_end: usize,
    k2_end: usize,
    header_len: usize,
    sender_key_id: [u8; 32],
    recipient_key_id: [u8; 32],
    t_coalesce: [u8; 32],
    sequence: u64,
    timestamp_unix_micros: u64,
    ciphertext_len: u64,
    aead_tag: [u8; AEAD_TAG_BYTES],
}

/// The sender key id a v3 frame claims, for selecting per-sender receiver state.
/// Unauthenticated until the `K1` signature verifies.
#[must_use]
pub fn claimed_sender_key_id(wire: &[u8]) -> Option<[u8; 32]> {
    if wire.get(0..8)? != CHWGHPKE_MAGIC || *wire.get(8)? != CHWGHPKE_VERSION_V3 {
        return None;
    }
    wire.get(20..52)?.try_into().ok()
}

fn parse_and_check_crc_v3(wire: &[u8]) -> Result<ParsedV3Header, SignedHpkeError> {
    if wire.len() < 132 {
        return Err(SignedHpkeError::InvalidFrameLength);
    }
    if &wire[0..8] != CHWGHPKE_MAGIC {
        return Err(SignedHpkeError::UnsupportedHeaderSuite);
    }
    let version = wire[8];
    let suite = wire[9];
    let flags = u16::from_be_bytes([wire[10], wire[11]]);
    let kem_id = u16::from_be_bytes([wire[12], wire[13]]);
    let kdf_id = u16::from_be_bytes([wire[14], wire[15]]);
    let aead_id = u16::from_be_bytes([wire[16], wire[17]]);
    let reserved = u16::from_be_bytes([wire[18], wire[19]]);

    if version != CHWGHPKE_VERSION_V3
        || kdf_id != HPKE_KDF_HKDF_SHA256
        || aead_id != HPKE_AEAD_CHACHA20_POLY1305
        || reserved != 0
        || !matches!(flags, FLAG_DIRECT_P2P_K1_ONLY | FLAG_CLOUD_RELAY_K2_SIGNED)
    {
        return Err(SignedHpkeError::UnsupportedHeaderSuite);
    }

    let kem_suite = match (suite, kem_id) {
        (CHWGHPKE_SUITE_V3_XWING, HPKE_KEM_ID_XWING) => HpkeKemSuite::XWing,
        (CHWGHPKE_SUITE_V3_MLKEM768, HPKE_KEM_ID_MLKEM768) => HpkeKemSuite::MlKem768,
        _ => return Err(SignedHpkeError::UnsupportedHeaderSuite),
    };

    let aad_end = 132 + kem_suite.encapped_key_bytes();
    let k1_end = aad_end + ML_DSA_65_SIG_BYTES;
    let k2_end = k1_end + ML_DSA_65_SIG_BYTES;
    let header_len = fixed_header_len(kem_suite);
    if header_len > CHWGHPKE_V3_MAX_FIXED_HEADER_BYTES || wire.len() < header_len {
        return Err(SignedHpkeError::InvalidFrameLength);
    }

    let expected_crc = u32::from_be_bytes(wire[k2_end..k2_end + 4].try_into().unwrap());
    let actual_crc = compute_crc32c(&wire[0..k2_end]);
    if expected_crc != actual_crc {
        return Err(SignedHpkeError::HeaderCrcMismatch);
    }

    let ciphertext_len = u64::from_be_bytes(wire[k2_end + 4..k2_end + 12].try_into().unwrap());
    let payload_usize =
        usize::try_from(ciphertext_len).map_err(|_| SignedHpkeError::InvalidFrameLength)?;
    if payload_usize > MAX_SIGNED_HPKE_PAYLOAD_BYTES || wire.len() != header_len + payload_usize {
        return Err(SignedHpkeError::InvalidFrameLength);
    }

    let mut sender_key_id = [0u8; 32];
    sender_key_id.copy_from_slice(&wire[20..52]);
    let mut recipient_key_id = [0u8; 32];
    recipient_key_id.copy_from_slice(&wire[52..84]);
    let mut t_coalesce = [0u8; 32];
    t_coalesce.copy_from_slice(&wire[84..116]);
    let sequence = u64::from_be_bytes(wire[116..124].try_into().unwrap());
    let timestamp_unix_micros = u64::from_be_bytes(wire[124..132].try_into().unwrap());
    let mut aead_tag = [0u8; AEAD_TAG_BYTES];
    aead_tag.copy_from_slice(&wire[k2_end + 12..header_len]);

    Ok(ParsedV3Header {
        kem_suite,
        flags,
        aad_end,
        k1_end,
        k2_end,
        header_len,
        sender_key_id,
        recipient_key_id,
        t_coalesce,
        sequence,
        timestamp_unix_micros,
        ciphertext_len,
        aead_tag,
    })
}

/// Zero-knowledge blind relay `K2` counter-signer (`CHWGHPKE` v3): verifies framing,
/// `CRC-32C`, and `ML-DSA-65` `K1` origin signature without recipient secret keys,
/// then stamps `ML-DSA-65` `K2` and updates `CRC-32C`.
pub fn countersign_relay_blob_k2_v3(
    mut wire: Vec<u8>,
    origin_ring: &OriginKeyRingV3,
    relay_seed_k2: &MlDsa65Seed,
) -> Result<Vec<u8>, SignedHpkeError> {
    let parsed = parse_and_check_crc_v3(&wire)?;
    if parsed.flags != FLAG_CLOUD_RELAY_K2_SIGNED {
        return Err(SignedHpkeError::UnsupportedHeaderSuite);
    }
    let origin_pk = origin_ring
        .lookup(&parsed.sender_key_id)
        .ok_or(SignedHpkeError::UnknownOriginSigner)?;
    let sig_k1 = MlDsa65Signature::from_bytes(&wire[parsed.aad_end..parsed.k1_end])
        .map_err(|_| SignedHpkeError::OriginSignatureInvalid)?;
    let k1_msg = origin_sig_k1_v3_preimage(
        &wire[0..parsed.aad_end],
        parsed.ciphertext_len,
        &parsed.aead_tag,
        &wire[parsed.header_len..],
    );
    origin_pk
        .verify_raw(&k1_msg, &sig_k1)
        .map_err(|_| SignedHpkeError::OriginSignatureInvalid)?;

    let k2_msg = relay_sig_k2_v3_preimage(
        &wire[0..parsed.k1_end],
        parsed.ciphertext_len,
        &parsed.aead_tag,
        &wire[parsed.header_len..],
    );
    let sig_k2 = relay_seed_k2
        .sign_raw(&k2_msg)
        .map_err(|_| SignedHpkeError::RelaySignatureInvalid)?;
    wire[parsed.k1_end..parsed.k2_end].copy_from_slice(sig_k2.as_bytes());
    let updated_crc = compute_crc32c(&wire[0..parsed.k2_end]);
    wire[parsed.k2_end..parsed.k2_end + 4].copy_from_slice(&updated_crc.to_be_bytes());
    Ok(wire)
}

pub fn verify_and_open_signed_hpke_blob_v3(
    wire: &[u8],
    origin_ring: &OriginKeyRingV3,
    relay_policy: RelaySignaturePolicyV3<'_>,
    recipient_kem_seed: &KemSeed,
    replay_window: &mut ReplayWindow,
    now_unix_micros: u64,
    max_clock_skew_micros: u64,
) -> Result<VerifiedPlaintextBlobV3, SignedHpkeError> {
    verify_and_open_v3_with_decap_counter(
        wire,
        origin_ring,
        relay_policy,
        recipient_kem_seed,
        replay_window,
        now_unix_micros,
        max_clock_skew_micros,
        None,
    )
}

/// Strictly enforces `INV-VERIFY-BEFORE-DECRYPT-01` for `CHWGHPKE` v3:
/// `decap_counter` is incremented ONLY after `CRC-32C`, freshness, `ReplayWindow`,
/// `K1` `ML-DSA-65`, `K2` `ML-DSA-65` (if cloud-relayed), suite match, and recipient
/// key fingerprint all verify cleanly!
#[allow(clippy::too_many_arguments)]
pub fn verify_and_open_v3_with_decap_counter(
    wire: &[u8],
    origin_ring: &OriginKeyRingV3,
    relay_policy: RelaySignaturePolicyV3<'_>,
    recipient_kem_seed: &KemSeed,
    replay_window: &mut ReplayWindow,
    now_unix_micros: u64,
    max_clock_skew_micros: u64,
    decap_counter: Option<&AtomicUsize>,
) -> Result<VerifiedPlaintextBlobV3, SignedHpkeError> {
    let parsed = parse_and_check_crc_v3(wire)?;
    validate_timestamp_window(
        parsed.timestamp_unix_micros,
        now_unix_micros,
        max_clock_skew_micros,
    )?;
    replay_window.check_unseen(parsed.sequence)?;

    let ct_payload = &wire[parsed.header_len..];

    // Stage 3: Mandatory Origin K1 ML-DSA-65 verify
    let origin_pk = origin_ring
        .lookup(&parsed.sender_key_id)
        .ok_or(SignedHpkeError::UnknownOriginSigner)?;
    let sig_k1 = MlDsa65Signature::from_bytes(&wire[parsed.aad_end..parsed.k1_end])
        .map_err(|_| SignedHpkeError::OriginSignatureInvalid)?;
    let k1_msg = origin_sig_k1_v3_preimage(
        &wire[0..parsed.aad_end],
        parsed.ciphertext_len,
        &parsed.aead_tag,
        ct_payload,
    );
    origin_pk
        .verify_raw(&k1_msg, &sig_k1)
        .map_err(|_| SignedHpkeError::OriginSignatureInvalid)?;

    // Stage 4: Mandatory Relay K2 ML-DSA-65 verify on cloud relay path
    let k2_slice = &wire[parsed.k1_end..parsed.k2_end];
    match relay_policy {
        RelaySignaturePolicyV3::RequireCloudK2(relay_ring) => {
            if parsed.flags != FLAG_CLOUD_RELAY_K2_SIGNED || relay_ring.is_empty() {
                return Err(SignedHpkeError::RelaySignatureInvalid);
            }
            let sig_k2 = MlDsa65Signature::from_bytes(k2_slice)
                .map_err(|_| SignedHpkeError::RelaySignatureInvalid)?;
            let k2_msg = relay_sig_k2_v3_preimage(
                &wire[0..parsed.k1_end],
                parsed.ciphertext_len,
                &parsed.aead_tag,
                ct_payload,
            );
            let ok_any = relay_ring
                .verifiers
                .iter()
                .any(|vk| vk.verify_raw(&k2_msg, &sig_k2).is_ok());
            if !ok_any {
                return Err(SignedHpkeError::RelaySignatureInvalid);
            }
        }
        RelaySignaturePolicyV3::AllowDirectP2pK1Only => {
            if parsed.flags != FLAG_DIRECT_P2P_K1_ONLY
                || !bool::from(k2_slice.ct_eq(&[0u8; ML_DSA_65_SIG_BYTES]))
            {
                return Err(SignedHpkeError::RelaySignatureInvalid);
            }
        }
    }

    // Stage 5: Suite & recipient fingerprint check before KEM decapsulation
    if recipient_kem_seed.suite() != parsed.kem_suite {
        return Err(SignedHpkeError::RecipientKeyMismatch);
    }
    let expected_recipient_id =
        *blake3::hash(recipient_kem_seed.public_key().as_bytes()).as_bytes();
    if !bool::from(parsed.recipient_key_id.ct_eq(&expected_recipient_id)) {
        return Err(SignedHpkeError::RecipientKeyMismatch);
    }

    // Stage 6: NOW (and only now!) invoke PQ/Hybrid HPKE decapsulation
    if let Some(counter) = decap_counter {
        counter.fetch_add(1, Ordering::SeqCst);
    }

    let mut combined_ct = Vec::with_capacity(ct_payload.len() + AEAD_TAG_BYTES);
    combined_ct.extend_from_slice(ct_payload);
    combined_ct.extend_from_slice(&parsed.aead_tag);

    let plaintext = recipient_kem_seed
        .open_base(
            &wire[132..parsed.aad_end],
            hpke_v3_info(parsed.kem_suite),
            &wire[0..parsed.aad_end],
            &combined_ct,
        )
        .map_err(|_| SignedHpkeError::HpkeCryptoFailed)?;

    replay_window.record_verified(parsed.sequence)?;

    Ok(VerifiedPlaintextBlobV3 {
        kem_suite: parsed.kem_suite,
        sender_key_id: parsed.sender_key_id,
        recipient_key_id: parsed.recipient_key_id,
        t_coalesce: parsed.t_coalesce,
        sequence: parsed.sequence,
        timestamp_unix_micros: parsed.timestamp_unix_micros,
        flags: parsed.flags,
        fixed_header_bytes: parsed.header_len,
        plaintext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signed_hpke::{DEFAULT_MAX_CLOCK_SKEW_MICROS, derive_blinded_coalesce_tag};

    #[test]
    fn check_09_chwghpke_v3_xwing_and_pure_mlkem768_verify_before_decrypt() {
        let origin_k1 = MlDsa65Seed::from_bytes([0x11u8; 32]).unwrap();
        let relay_k2 = MlDsa65Seed::from_bytes([0x22u8; 32]).unwrap();
        let rogue_k2 = MlDsa65Seed::from_bytes([0x33u8; 32]).unwrap();

        let mut origin_ring = OriginKeyRingV3::new();
        origin_ring.enroll(origin_k1.verifying_key());
        let mut relay_ring = RelayKeyRingV3::new();
        relay_ring.enroll(relay_k2.verifying_key());

        let t_coalesce = derive_blinded_coalesce_tag(&[0x77u8; 32], b"room:#eng/CHWG-PQC-01");
        let now = 1_798_000_000_000_000u64;
        let payload = b"CHWG-PQC-01 Check #9 blind relay payload";

        for (suite, expected_hdr) in [
            (HpkeKemSuite::XWing, CHWGHPKE_V3_XWING_HEADER_BYTES),
            (HpkeKemSuite::MlKem768, CHWGHPKE_V3_MLKEM768_HEADER_BYTES),
        ] {
            let recip_seed = KemSeed::from_bytes(suite, [0x44u8; 32]).unwrap();
            let recip_pk = recip_seed.public_key();

            // 1. Direct P2P K1-only path
            let direct_wire = seal_signed_hpke_blob_v3(
                SealBlobParamsV3 {
                    origin_signing_seed_k1: &origin_k1,
                    recipient_kem_public: &recip_pk,
                    t_coalesce,
                    sequence: 1,
                    timestamp_unix_micros: now,
                    plaintext: payload,
                },
                None,
            )
            .unwrap();
            assert_eq!(direct_wire.len(), expected_hdr + payload.len());
            assert!(expected_hdr <= CHWGHPKE_V3_MAX_FIXED_HEADER_BYTES);

            let mut win = ReplayWindow::new();
            let decap = AtomicUsize::new(0);
            // Direct frame MUST be rejected by RequireCloudK2 with ZERO decapsulations!
            assert_eq!(
                verify_and_open_v3_with_decap_counter(
                    &direct_wire,
                    &origin_ring,
                    RelaySignaturePolicyV3::RequireCloudK2(&relay_ring),
                    &recip_seed,
                    &mut win,
                    now,
                    DEFAULT_MAX_CLOCK_SKEW_MICROS,
                    Some(&decap),
                ),
                Err(SignedHpkeError::RelaySignatureInvalid)
            );
            assert_eq!(decap.load(Ordering::SeqCst), 0);

            let opened_direct = verify_and_open_v3_with_decap_counter(
                &direct_wire,
                &origin_ring,
                RelaySignaturePolicyV3::AllowDirectP2pK1Only,
                &recip_seed,
                &mut win,
                now,
                DEFAULT_MAX_CLOCK_SKEW_MICROS,
                Some(&decap),
            )
            .unwrap();
            assert_eq!(decap.load(Ordering::SeqCst), 1);
            assert_eq!(opened_direct.plaintext.as_slice(), payload);
            assert_eq!(opened_direct.fixed_header_bytes, expected_hdr);
            assert_eq!(opened_direct.kem_suite, suite);

            // 2. Relayed K1 + K2 blind-relay transit path
            let transit = seal_for_blind_relay_transit_v3(SealBlobParamsV3 {
                origin_signing_seed_k1: &origin_k1,
                recipient_kem_public: &recip_pk,
                t_coalesce,
                sequence: 2,
                timestamp_unix_micros: now,
                plaintext: payload,
            })
            .unwrap();
            let relayed =
                countersign_relay_blob_k2_v3(transit.clone(), &origin_ring, &relay_k2).unwrap();

            // Rogue K2 rejected with ZERO decapsulations
            let rogue_relayed =
                countersign_relay_blob_k2_v3(transit, &origin_ring, &rogue_k2).unwrap();
            let before = decap.load(Ordering::SeqCst);
            assert_eq!(
                verify_and_open_v3_with_decap_counter(
                    &rogue_relayed,
                    &origin_ring,
                    RelaySignaturePolicyV3::RequireCloudK2(&relay_ring),
                    &recip_seed,
                    &mut win,
                    now,
                    DEFAULT_MAX_CLOCK_SKEW_MICROS,
                    Some(&decap),
                ),
                Err(SignedHpkeError::RelaySignatureInvalid)
            );
            assert_eq!(decap.load(Ordering::SeqCst), before);

            // Forged ciphertext with valid CRC rejected at K1 BEFORE decap (0 decaps)
            let mut forged = relayed.clone();
            let last = forged.len() - 1;
            forged[last] ^= 0x80;
            assert_eq!(
                verify_and_open_v3_with_decap_counter(
                    &forged,
                    &origin_ring,
                    RelaySignaturePolicyV3::RequireCloudK2(&relay_ring),
                    &recip_seed,
                    &mut win,
                    now,
                    DEFAULT_MAX_CLOCK_SKEW_MICROS,
                    Some(&decap),
                ),
                Err(SignedHpkeError::OriginSignatureInvalid)
            );
            assert_eq!(decap.load(Ordering::SeqCst), before);

            // Legitimate relayed frame verifies K1 + K2 then decapsulates cleanly
            let opened_relayed = verify_and_open_v3_with_decap_counter(
                &relayed,
                &origin_ring,
                RelaySignaturePolicyV3::RequireCloudK2(&relay_ring),
                &recip_seed,
                &mut win,
                now,
                DEFAULT_MAX_CLOCK_SKEW_MICROS,
                Some(&decap),
            )
            .unwrap();
            assert_eq!(decap.load(Ordering::SeqCst), before + 1);
            assert_eq!(opened_relayed.plaintext.as_slice(), payload);

            // Replay rejected with ZERO decapsulations
            assert!(matches!(
                verify_and_open_v3_with_decap_counter(
                    &relayed,
                    &origin_ring,
                    RelaySignaturePolicyV3::RequireCloudK2(&relay_ring),
                    &recip_seed,
                    &mut win,
                    now,
                    DEFAULT_MAX_CLOCK_SKEW_MICROS,
                    Some(&decap),
                ),
                Err(SignedHpkeError::ReplayOrFreshness(
                    FailoverError::DuplicateReplay(2)
                ))
            ));
            assert_eq!(decap.load(Ordering::SeqCst), before + 1);
        }

        eprintln!(
            "CHECK_09_CHWGHPKE_V3_OK xwing_hdr={} mlkem768_hdr={} cap={}",
            CHWGHPKE_V3_XWING_HEADER_BYTES,
            CHWGHPKE_V3_MLKEM768_HEADER_BYTES,
            CHWGHPKE_V3_MAX_FIXED_HEADER_BYTES
        );
    }
}
