// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! HPKE (`hpke =0.15.1`) primitives for Chinwag blind transport & envelopes:
//! - **Hybrid Tier 2 (`X-Wing` / `X25519-MLKEM768`, IANA `0x647a`):** 1,216 B pk / 1,120 B enc
//! - **Strict PQ-Only Tier 3 (pure `ML-KEM-768`, IANA `0x0041`):** 1,184 B pk / 1,088 B enc
//!
//! Both paired with `HKDF-SHA256` (`0x0001`) + `ChaCha20Poly1305` (`0x0003`).

use crate::{PqcError, PreSampledEntropy, is_nonzero_ct};
use core::fmt;
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, PskBundle, Serializable,
    aead::ChaCha20Poly1305,
    kdf::HkdfSha256,
    kem::{MlKem768, XWing},
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const HPKE_KEM_ID_XWING: u16 = 0x647a;
pub const HPKE_KEM_ID_MLKEM768: u16 = 0x0041;
pub const HPKE_KDF_ID_HKDF_SHA256: u16 = 0x0001;
pub const HPKE_AEAD_ID_CHACHA20_POLY1305: u16 = 0x0003;

pub const XWING_SEED_BYTES: usize = 32;
pub const XWING_PK_BYTES: usize = 1216;
pub const XWING_ENC_BYTES: usize = 1120;

pub const MLKEM768_SEED_BYTES: usize = 32;
pub const MLKEM768_PK_BYTES: usize = 1184;
pub const MLKEM768_ENC_BYTES: usize = 1088;

/// Supported PQ/Hybrid HPKE KEM suites for `CHWGHPKE` v3 and Chinwag envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpkeKemSuite {
    /// PQ/T hybrid `X25519-MLKEM768` (`X-Wing`, `0x647a`) — Tier 2 default.
    XWing,
    /// Pure post-quantum `ML-KEM-768` (`0x0041`) — Tier 3 Strict PQ-Only (NIST Category 3 parity).
    MlKem768,
}

impl HpkeKemSuite {
    #[must_use]
    pub const fn kem_id(self) -> u16 {
        match self {
            Self::XWing => HPKE_KEM_ID_XWING,
            Self::MlKem768 => HPKE_KEM_ID_MLKEM768,
        }
    }

    pub const fn from_kem_id(id: u16) -> Result<Self, PqcError> {
        match id {
            HPKE_KEM_ID_XWING => Ok(Self::XWing),
            HPKE_KEM_ID_MLKEM768 => Ok(Self::MlKem768),
            _ => Err(PqcError::PolicyRejected),
        }
    }

    #[must_use]
    pub const fn public_key_bytes(self) -> usize {
        match self {
            Self::XWing => XWING_PK_BYTES,
            Self::MlKem768 => MLKEM768_PK_BYTES,
        }
    }

    #[must_use]
    pub const fn encapped_key_bytes(self) -> usize {
        match self {
            Self::XWing => XWING_ENC_BYTES,
            Self::MlKem768 => MLKEM768_ENC_BYTES,
        }
    }
}

/// 32-byte KEM seed (`ZeroizeOnDrop`, redacted `Debug`, `ConstantTimeEq`).
pub struct KemSeed {
    suite: HpkeKemSuite,
    seed: Zeroizing<[u8; 32]>,
}

impl Drop for KemSeed {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl ZeroizeOnDrop for KemSeed {}

impl fmt::Debug for KemSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KemSeed({:?}, [REDACTED])", self.suite)
    }
}

impl ConstantTimeEq for KemSeed {
    fn ct_eq(&self, other: &Self) -> Choice {
        let same_suite = Choice::from(u8::from(self.suite == other.suite));
        same_suite & self.seed[..].ct_eq(&other.seed[..])
    }
}

impl KemSeed {
    pub fn generate(suite: HpkeKemSuite) -> Result<Self, PqcError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..]).map_err(|_| PqcError::EntropyUnavailable)?;
        if !is_nonzero_ct(&seed[..]) {
            return Err(PqcError::EntropyUnavailable);
        }
        Ok(Self { suite, seed })
    }

    pub fn from_bytes(suite: HpkeKemSuite, bytes: [u8; 32]) -> Result<Self, PqcError> {
        let seed = Zeroizing::new(bytes);
        if !is_nonzero_ct(&seed[..]) {
            return Err(PqcError::InvalidKey);
        }
        Ok(Self { suite, seed })
    }

    #[must_use]
    pub const fn suite(&self) -> HpkeKemSuite {
        self.suite
    }

    #[must_use]
    pub fn to_zeroizing_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.seed)
    }

    #[must_use]
    pub fn public_key(&self) -> KemPublicKey {
        match self.suite {
            HpkeKemSuite::XWing => {
                let (_sk, pk) = XWing::derive_keypair(&self.seed[..]);
                KemPublicKey {
                    suite: HpkeKemSuite::XWing,
                    bytes: pk.to_bytes().to_vec(),
                }
            }
            HpkeKemSuite::MlKem768 => {
                let (_sk, pk) = MlKem768::derive_keypair(&self.seed[..]);
                KemPublicKey {
                    suite: HpkeKemSuite::MlKem768,
                    bytes: pk.to_bytes().to_vec(),
                }
            }
        }
    }

    pub fn open_base(
        &self,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PqcError> {
        self.open_internal(enc, info, aad, ciphertext, None)
    }

    pub fn open_psk(
        &self,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        psk: &[u8],
        psk_id: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PqcError> {
        if !is_nonzero_ct(psk) || psk_id.len() != 32 {
            return Err(PqcError::HpkeFailed);
        }
        self.open_internal(enc, info, aad, ciphertext, Some((psk, psk_id)))
    }

    fn open_internal(
        &self,
        enc: &[u8],
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        psk: Option<(&[u8], &[u8])>,
    ) -> Result<Zeroizing<Vec<u8>>, PqcError> {
        if enc.len() != self.suite.encapped_key_bytes() {
            return Err(PqcError::HpkeFailed);
        }
        match self.suite {
            HpkeKemSuite::XWing => {
                check_x25519_canonical_component(&enc[MLKEM768_ENC_BYTES..])?;
                let op_mode = match psk {
                    None => OpModeR::<XWing>::Base,
                    Some((k, id)) => OpModeR::<XWing>::Psk(
                        PskBundle::new(k, id).map_err(|_| PqcError::HpkeFailed)?,
                    ),
                };
                let (sk, _pk) = XWing::derive_keypair(&self.seed[..]);
                let encapped = <XWing as KemTrait>::EncappedKey::from_bytes(enc)
                    .map_err(|_| PqcError::HpkeFailed)?;
                let mut rx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
                    &op_mode, &sk, &encapped, info,
                )
                .map_err(|_| PqcError::HpkeFailed)?;
                rx.open(ciphertext, aad)
                    .map(Zeroizing::new)
                    .map_err(|_| PqcError::HpkeFailed)
            }
            HpkeKemSuite::MlKem768 => {
                let op_mode = match psk {
                    None => OpModeR::<MlKem768>::Base,
                    Some((k, id)) => OpModeR::<MlKem768>::Psk(
                        PskBundle::new(k, id).map_err(|_| PqcError::HpkeFailed)?,
                    ),
                };
                let (sk, _pk) = MlKem768::derive_keypair(&self.seed[..]);
                let encapped = <MlKem768 as KemTrait>::EncappedKey::from_bytes(enc)
                    .map_err(|_| PqcError::HpkeFailed)?;
                let mut rx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, MlKem768>(
                    &op_mode, &sk, &encapped, info,
                )
                .map_err(|_| PqcError::HpkeFailed)?;
                rx.open(ciphertext, aad)
                    .map(Zeroizing::new)
                    .map_err(|_| PqcError::HpkeFailed)
            }
        }
    }
}

/// Validated PQ/Hybrid HPKE public key.
#[derive(Clone, PartialEq, Eq)]
pub struct KemPublicKey {
    suite: HpkeKemSuite,
    bytes: Vec<u8>,
}

impl fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "KemPublicKey({:?}, {} bytes)",
            self.suite,
            self.bytes.len()
        )
    }
}

impl KemPublicKey {
    pub fn from_bytes(suite: HpkeKemSuite, bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() != suite.public_key_bytes() || !is_nonzero_ct(bytes) {
            return Err(PqcError::InvalidKey);
        }
        match suite {
            HpkeKemSuite::XWing => {
                check_x25519_canonical_component(&bytes[MLKEM768_PK_BYTES..])?;
                let _pk = <XWing as KemTrait>::PublicKey::from_bytes(bytes)
                    .map_err(|_| PqcError::InvalidKey)?;
            }
            HpkeKemSuite::MlKem768 => {
                let _pk = <MlKem768 as KemTrait>::PublicKey::from_bytes(bytes)
                    .map_err(|_| PqcError::InvalidKey)?;
            }
        }
        Ok(Self {
            suite,
            bytes: bytes.to_vec(),
        })
    }

    #[must_use]
    pub const fn suite(&self) -> HpkeKemSuite {
        self.suite
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Seals plaintext in HPKE Base mode using OS CSPRNG entropy.
    /// Returns `(encapped_key_bytes, ciphertext_with_16b_tag)`.
    pub fn seal_base(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), PqcError> {
        self.seal_internal(info, aad, plaintext, None)
    }

    /// Seals plaintext in HPKE PSK mode using OS CSPRNG entropy.
    pub fn seal_psk(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        psk: &[u8],
        psk_id: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), PqcError> {
        if !is_nonzero_ct(psk) || psk_id.len() != 32 {
            return Err(PqcError::HpkeFailed);
        }
        self.seal_internal(info, aad, plaintext, Some((psk, psk_id)))
    }

    fn seal_internal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        psk: Option<(&[u8], &[u8])>,
    ) -> Result<(Vec<u8>, Vec<u8>), PqcError> {
        match self.suite {
            HpkeKemSuite::XWing => {
                let op_mode = match psk {
                    None => OpModeS::<XWing>::Base,
                    Some((k, id)) => OpModeS::<XWing>::Psk(
                        PskBundle::new(k, id).map_err(|_| PqcError::HpkeFailed)?,
                    ),
                };
                let pk = <XWing as KemTrait>::PublicKey::from_bytes(&self.bytes)
                    .map_err(|_| PqcError::InvalidKey)?;
                let mut rng = PreSampledEntropy::<64>::sample_os()?;
                let (enc, mut tx) =
                    hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, XWing>(
                        &op_mode, &pk, info, &mut rng,
                    )
                    .map_err(|_| PqcError::HpkeFailed)?;
                rng.finish()?;
                let ct = tx.seal(plaintext, aad).map_err(|_| PqcError::HpkeFailed)?;
                Ok((enc.to_bytes().to_vec(), ct))
            }
            HpkeKemSuite::MlKem768 => {
                let op_mode = match psk {
                    None => OpModeS::<MlKem768>::Base,
                    Some((k, id)) => OpModeS::<MlKem768>::Psk(
                        PskBundle::new(k, id).map_err(|_| PqcError::HpkeFailed)?,
                    ),
                };
                let pk = <MlKem768 as KemTrait>::PublicKey::from_bytes(&self.bytes)
                    .map_err(|_| PqcError::InvalidKey)?;
                let mut rng = PreSampledEntropy::<32>::sample_os()?;
                let (enc, mut tx) =
                    hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, MlKem768>(
                        &op_mode, &pk, info, &mut rng,
                    )
                    .map_err(|_| PqcError::HpkeFailed)?;
                rng.finish()?;
                let ct = tx.seal(plaintext, aad).map_err(|_| PqcError::HpkeFailed)?;
                Ok((enc.to_bytes().to_vec(), ct))
            }
        }
    }
}

/// Rejects known low-order X25519 points, high-bit aliases (`b[31] & 0x80 != 0`), and
/// non-canonical encodings `>= 2^255 - 19` in constant time.
pub fn check_x25519_canonical_component(bytes: &[u8]) -> Result<(), PqcError> {
    if bytes.len() != 32 {
        return Err(PqcError::InvalidKey);
    }
    if (bytes[31] & 0x80) != 0 {
        return Err(PqcError::InvalidKey);
    }
    // Check bytes < 2^255 - 19 (little-endian: 0xed, 0xff * 30, 0x7f)
    let p_minus_1_le: [u8; 32] = {
        let mut a = [0xffu8; 32];
        a[0] = 0xed;
        a[31] = 0x7f;
        a
    };
    let mut ge_p = true;
    for i in (0..32).rev() {
        if bytes[i] < p_minus_1_le[i] {
            ge_p = false;
            break;
        }
        if bytes[i] > p_minus_1_le[i] {
            break;
        }
    }
    if ge_p {
        return Err(PqcError::InvalidKey);
    }
    // Reject the 8 small-order Curve25519 points (RFC 7748 / SafeCurves)
    const LOW_ORDER: [[u8; 32]; 7] = [
        [0u8; 32],
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ];
    let mut is_low = Choice::from(0u8);
    for bad in &LOW_ORDER {
        is_low |= bytes.ct_eq(&bad[..]);
    }
    if bool::from(is_low) {
        return Err(PqcError::InvalidKey);
    }
    Ok(())
}
