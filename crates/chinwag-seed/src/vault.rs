//! A bounded, two-recipient capsule bound to a repository and Git object.
//!
//! `CHWG-PQC-01` Check C3:
//! - New capsules seal ONLY under **`EMUNVLT2`** (`hpke =0.15.1` hybrid PQ **`X-Wing` /
//!   `X25519-MLKEM768`**, IANA `0x647a`, `2,432`-byte fixed header with two `1,184`-byte
//!   recipient slots).
//! - Historical **`EMUNVLT1`** (`X25519HkdfSha256`, `0x0020`, `256`-byte header) capsules
//!   remain strictly **read-only openable** for BOTH `Slot::Demo` and `Slot::Organization`
//!   using `hpke =0.15.1` (eliminating `hpke =0.13.0` and `x25519-dalek =2.0.1`).
//!
//! Encryption does not authenticate authorship or redact input. The signing,
//! peer-review and publication gates must check the flight before attaching it
//! to a commit. This module never writes Git notes or publishes a demo key.

use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use core::convert::Infallible;
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable,
    aead::ChaCha20Poly1305 as WrapAead,
    kdf::HkdfSha256,
    kem::{X25519HkdfSha256, XWing},
    rand_core::{TryCryptoRng, TryRng},
};
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const XWING_PUBLIC_KEY_BYTES: usize = 1216;
pub const XWING_ENCAPPED_KEY_BYTES: usize = 1120;

pub const HEADER_V1_BYTES: usize = 256;
pub const HEADER_V2_BYTES: usize = 2432;
/// Back-compat alias pointing to the active v2 header size.
pub const HEADER_BYTES: usize = HEADER_V2_BYTES;

pub const MAX_PLAINTEXT_BYTES: usize = 4 * 1024 * 1024;
const MAX_COMPRESSED_BYTES: usize = MAX_PLAINTEXT_BYTES + 64 * 1024;
pub const MAX_CAPSULE_V1_BYTES: usize = HEADER_V1_BYTES + MAX_COMPRESSED_BYTES + 16;
pub const MAX_CAPSULE_BYTES: usize = HEADER_V2_BYTES + MAX_COMPRESSED_BYTES + 16;

const MAGIC_V1: &[u8; 8] = b"EMUNVLT1";
const MAGIC_V2: &[u8; 8] = b"EMUNVLT2";
const KEM_ID_X25519_LEGACY: u16 = 0x0020;
const KEM_ID_XWING: u16 = 0x647a;
const WRAP_BYTES: usize = 48;
const SLOT_V2_STRIDE: usize = 16 + XWING_ENCAPPED_KEY_BYTES + WRAP_BYTES; // 1,184 B

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("source OID must be a lowercase 40- or 64-digit hex Git object ID")]
    InvalidBinding,
    #[error("repository must be a namespace/repository slug")]
    InvalidRepository,
    #[error("capsule is malformed or uses an unsupported format")]
    InvalidFormat,
    #[error("capsule exceeds a size limit")]
    SizeLimit,
    #[error("recipient key is invalid")]
    InvalidKey,
    #[error("capsule authentication failed")]
    Authentication,
    #[error("operating-system entropy is unavailable")]
    Entropy,
    #[error("compression failed")]
    Compression,
}

/// Both recipient wraps authenticate the operator's exact repository slug,
/// Git-note target and slot. A capsule cannot select its own repository.
#[derive(Clone, Debug)]
pub struct Binding {
    repository: String,
    source_oid: String,
}

impl Binding {
    /// Compatibility entry point for callers inspecting the package's own
    /// repository. Preserve the original owner/repo context for old capsules.
    pub fn public_chinwag(source_oid: &str) -> Result<Self, Error> {
        let (_, location) = env!("CARGO_PKG_REPOSITORY")
            .split_once("://")
            .ok_or(Error::InvalidRepository)?;
        let (_, repository) = location.split_once('/').ok_or(Error::InvalidRepository)?;
        Self::new(repository, source_oid)
    }

    /// Case-sensitive namespace/repository, with optional nested namespaces.
    pub fn new(repository: &str, source_oid: &str) -> Result<Self, Error> {
        if repository.len() > 512
            || !repository.contains('/')
            || repository.split('/').any(|part| {
                matches!(part, "" | "." | "..")
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
        {
            return Err(Error::InvalidRepository);
        }
        if !matches!(source_oid.len(), 40 | 64)
            || !source_oid
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::InvalidBinding);
        }
        Ok(Self {
            repository: repository.to_owned(),
            source_oid: source_oid.to_owned(),
        })
    }

    fn context(&self, version: u8, slot: Slot) -> Vec<u8> {
        format!(
            "chinwag-vault/v{version}\0{}\0{}\0{}",
            self.repository,
            self.source_oid,
            slot.label()
        )
        .into_bytes()
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Slot {
    Demo,
    Organization,
}

impl Slot {
    fn offset_v1(self) -> usize {
        match self {
            Self::Demo => 0x30,
            Self::Organization => 0x90,
        }
    }

    fn offset_v2(self) -> usize {
        match self {
            Self::Demo => 0x30,
            Self::Organization => 0x30 + SLOT_V2_STRIDE, // 0x4d0
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Demo => "demo-public-repo",
            Self::Organization => "org",
        }
    }
}

/// Post-quantum hybrid `X-Wing` (`0x647a`) vault recipient.
/// Secret is a 32-byte seed with zero Debug/Serialize exposure, zeroized on drop.
pub struct Recipient {
    secret: Zeroizing<[u8; 32]>,
    pub public: [u8; XWING_PUBLIC_KEY_BYTES],
}

impl Recipient {
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..]).map_err(|_| Error::Entropy)?;
        if bool::from(seed[..].ct_eq(&[0u8; 32])) {
            return Err(Error::Entropy);
        }
        Ok(Self::from_seed(*seed))
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let (_sk, pk) = XWing::derive_keypair(&seed[..]);
        let mut public = [0u8; XWING_PUBLIC_KEY_BYTES];
        public.copy_from_slice(pk.to_bytes().as_slice());
        Self {
            secret: Zeroizing::new(seed),
            public,
        }
    }

    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }
}

struct PreSampled64 {
    buf: Zeroizing<[u8; 64]>,
    offset: usize,
    overflowed: bool,
}

impl PreSampled64 {
    fn sample_os() -> Result<Self, Error> {
        let mut buf = Zeroizing::new([0u8; 64]);
        getrandom::fill(&mut buf[..]).map_err(|_| Error::Entropy)?;
        if bool::from(buf[..].ct_eq(&[0u8; 64])) {
            return Err(Error::Entropy);
        }
        Ok(Self {
            buf,
            offset: 0,
            overflowed: false,
        })
    }

    fn finish(self) -> Result<(), Error> {
        if self.overflowed || self.offset != 64 {
            return Err(Error::Entropy);
        }
        Ok(())
    }
}

impl TryRng for PreSampled64 {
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
        if end > 64 {
            self.overflowed = true;
            return Ok(());
        }
        dest.copy_from_slice(&self.buf[self.offset..end]);
        self.offset = end;
        Ok(())
    }
}

impl TryCryptoRng for PreSampled64 {}

fn key_id(public: &[u8]) -> [u8; 16] {
    let hash = Sha256::digest(public);
    let mut id = [0; 16];
    id.copy_from_slice(&hash[..16]);
    id
}

fn put_u16(header: &mut [u8], at: usize, value: u16) {
    header[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(header: &mut [u8], at: usize, value: usize) -> Result<(), Error> {
    let value = u32::try_from(value).map_err(|_| Error::SizeLimit)?;
    header[at..at + 4].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn get_u32(header: &[u8], at: usize) -> Result<usize, Error> {
    let bytes = header[at..at + 4]
        .try_into()
        .map_err(|_| Error::InvalidFormat)?;
    usize::try_from(u32::from_le_bytes(bytes)).map_err(|_| Error::SizeLimit)
}

fn check_xwing_public(
    public: &[u8; XWING_PUBLIC_KEY_BYTES],
) -> Result<<XWing as KemTrait>::PublicKey, Error> {
    // Reject all-zero X25519 share or high-bit alias in bytes[1184..1216]
    let x_part = &public[1184..1216];
    if bool::from(x_part.ct_eq(&[0u8; 32])) || (x_part[31] & 0x80) != 0 {
        return Err(Error::InvalidKey);
    }
    <XWing as KemTrait>::PublicKey::from_bytes(public).map_err(|_| Error::InvalidKey)
}

fn wrap_v2(
    binding: &Binding,
    slot: Slot,
    public: &[u8; XWING_PUBLIC_KEY_BYTES],
    key: &[u8; 32],
    header: &mut [u8; HEADER_V2_BYTES],
) -> Result<(), Error> {
    let public_key = check_xwing_public(public)?;
    let context = binding.context(2, slot);
    let mut entropy = PreSampled64::sample_os()?;
    let (enc, mut sender) = hpke::setup_sender_with_rng::<WrapAead, HkdfSha256, XWing>(
        &OpModeS::Base,
        &public_key,
        &context,
        &mut entropy,
    )
    .map_err(|_| Error::InvalidKey)?;
    entropy.finish()?;
    let wrapped = sender
        .seal(key, &context)
        .map_err(|_| Error::Authentication)?;
    if wrapped.len() != WRAP_BYTES {
        return Err(Error::InvalidFormat);
    }
    let at = slot.offset_v2();
    header[at..at + 16].copy_from_slice(&key_id(public));
    header[at + 16..at + 16 + XWING_ENCAPPED_KEY_BYTES].copy_from_slice(&enc.to_bytes());
    header[at + 16 + XWING_ENCAPPED_KEY_BYTES..at + SLOT_V2_STRIDE].copy_from_slice(&wrapped);
    Ok(())
}

/// Seals a new two-recipient **`EMUNVLT2`** (`X-Wing 0x647a`) capsule.
/// Classical `EMUNVLT1` sealing is permanently disabled.
pub fn seal(
    binding: &Binding,
    plaintext: &[u8],
    demo_public: &[u8; XWING_PUBLIC_KEY_BYTES],
    org_public: &[u8; XWING_PUBLIC_KEY_BYTES],
) -> Result<Vec<u8>, Error> {
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(Error::SizeLimit);
    }
    if bool::from(demo_public[..].ct_eq(&org_public[..])) {
        return Err(Error::InvalidKey);
    }
    let compressed = Zeroizing::new(
        zstd::stream::encode_all(Cursor::new(plaintext), 3).map_err(|_| Error::Compression)?,
    );
    if compressed.len() > MAX_COMPRESSED_BYTES {
        return Err(Error::SizeLimit);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut key[..]).map_err(|_| Error::Entropy)?;
    if bool::from(key[..].ct_eq(&[0u8; 32])) {
        return Err(Error::Entropy);
    }
    let mut header = Box::new([0u8; HEADER_V2_BYTES]);
    header[..8].copy_from_slice(MAGIC_V2);
    put_u16(&mut *header, 0x08, 2);
    put_u16(&mut *header, 0x0a, HEADER_V2_BYTES as u16);
    put_u16(&mut *header, 0x0c, KEM_ID_XWING);
    put_u16(&mut *header, 0x0e, 0x0001);
    put_u16(&mut *header, 0x10, 0x0003);
    put_u16(&mut *header, 0x12, 3);
    put_u32(&mut *header, 0x14, plaintext.len())?;
    put_u32(&mut *header, 0x18, compressed.len())?;
    put_u32(&mut *header, 0x1c, compressed.len() + 16)?;
    getrandom::fill(&mut header[0x20..0x2c]).map_err(|_| Error::Entropy)?;
    header[0x2c] = 1;
    header[0x2d] = 2;
    wrap_v2(binding, Slot::Demo, demo_public, &key, &mut header)?;
    wrap_v2(binding, Slot::Organization, org_public, &key, &mut header)?;

    let cipher = ChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| Error::InvalidKey)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&header[0x20..0x2c]),
            Payload {
                msg: &compressed,
                aad: &header[..],
            },
        )
        .map_err(|_| Error::Authentication)?;
    let mut capsule = Vec::with_capacity(HEADER_V2_BYTES + ciphertext.len());
    capsule.extend_from_slice(&header[..]);
    capsule.extend_from_slice(&ciphertext);
    Ok(capsule)
}

fn validate_header_v1(capsule: &[u8]) -> Result<&[u8; HEADER_V1_BYTES], Error> {
    if capsule.len() < HEADER_V1_BYTES + 16 {
        return Err(Error::InvalidFormat);
    }
    if capsule.len() > MAX_CAPSULE_V1_BYTES {
        return Err(Error::SizeLimit);
    }
    let header: &[u8; HEADER_V1_BYTES] = capsule[..HEADER_V1_BYTES]
        .try_into()
        .map_err(|_| Error::InvalidFormat)?;
    let mut expected = [0u8; 0x14];
    expected[..8].copy_from_slice(MAGIC_V1);
    for (at, value) in [
        (8, 1_u16),
        (10, HEADER_V1_BYTES as u16),
        (12, KEM_ID_X25519_LEGACY),
        (14, 1),
        (16, 3),
        (18, 3),
    ] {
        expected[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    if header[..0x14] != expected || header[0x2c..0x30] != [1, 2, 0, 0] || header[0xf0..] != [0; 16]
    {
        return Err(Error::InvalidFormat);
    }
    let plain = get_u32(header, 0x14)?;
    let compressed = get_u32(header, 0x18)?;
    let ciphertext = get_u32(header, 0x1c)?;
    if plain > MAX_PLAINTEXT_BYTES || compressed > MAX_COMPRESSED_BYTES {
        return Err(Error::SizeLimit);
    }
    if ciphertext != compressed + 16 || capsule.len() != HEADER_V1_BYTES + ciphertext {
        return Err(Error::InvalidFormat);
    }
    Ok(header)
}

fn validate_header_v2(capsule: &[u8]) -> Result<&[u8; HEADER_V2_BYTES], Error> {
    if capsule.len() < HEADER_V2_BYTES + 16 {
        return Err(Error::InvalidFormat);
    }
    if capsule.len() > MAX_CAPSULE_BYTES {
        return Err(Error::SizeLimit);
    }
    let header: &[u8; HEADER_V2_BYTES] = capsule[..HEADER_V2_BYTES]
        .try_into()
        .map_err(|_| Error::InvalidFormat)?;
    let mut expected = [0u8; 0x14];
    expected[..8].copy_from_slice(MAGIC_V2);
    for (at, value) in [
        (8, 2_u16),
        (10, HEADER_V2_BYTES as u16),
        (12, KEM_ID_XWING),
        (14, 1),
        (16, 3),
        (18, 3),
    ] {
        expected[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    if header[..0x14] != expected
        || header[0x2c..0x30] != [1, 2, 0, 0]
        || header[0x970..] != [0; 16]
    {
        return Err(Error::InvalidFormat);
    }
    let plain = get_u32(header, 0x14)?;
    let compressed = get_u32(header, 0x18)?;
    let ciphertext = get_u32(header, 0x1c)?;
    if plain > MAX_PLAINTEXT_BYTES || compressed > MAX_COMPRESSED_BYTES {
        return Err(Error::SizeLimit);
    }
    if ciphertext != compressed + 16 || capsule.len() != HEADER_V2_BYTES + ciphertext {
        return Err(Error::InvalidFormat);
    }
    Ok(header)
}

fn decrypt_and_decompress(header: &[u8], ciphertext: &[u8], key: &[u8]) -> Result<Vec<u8>, Error> {
    if key.len() != 32 {
        return Err(Error::InvalidFormat);
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
    let compressed = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&header[0x20..0x2c]),
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| Error::Authentication)?,
    );
    if compressed.len() != get_u32(header, 0x18)? {
        return Err(Error::InvalidFormat);
    }
    let expected = get_u32(header, 0x14)?;
    let mut decoder = zstd::stream::read::Decoder::with_buffer(Cursor::new(compressed.as_slice()))
        .map_err(|_| Error::Compression)?
        .single_frame();
    let mut plaintext = Zeroizing::new(Vec::new());
    decoder
        .by_ref()
        .take((expected + 1) as u64)
        .read_to_end(&mut plaintext)
        .map_err(|_| Error::Compression)?;
    if plaintext.len() != expected || decoder.finish().position() != compressed.len() as u64 {
        return Err(Error::InvalidFormat);
    }
    Ok(std::mem::take(&mut *plaintext))
}

/// Opens either an active **`EMUNVLT2`** (`X-Wing 0x647a`) capsule OR a historical
/// **`EMUNVLT1`** (`X25519` `0x0020`, read-only) capsule.
pub fn open(
    binding: &Binding,
    slot: Slot,
    secret: &[u8; 32],
    capsule: &[u8],
) -> Result<Vec<u8>, Error> {
    if capsule.len() < 8 {
        return Err(Error::InvalidFormat);
    }
    match &capsule[..8] {
        b"EMUNVLT2" => open_v2(binding, slot, secret, capsule),
        b"EMUNVLT1" => open_v1_historical(binding, slot, secret, capsule),
        _ => Err(Error::InvalidFormat),
    }
}

fn open_v2(
    binding: &Binding,
    slot: Slot,
    secret_seed: &[u8; 32],
    capsule: &[u8],
) -> Result<Vec<u8>, Error> {
    let header = validate_header_v2(capsule)?;
    let (sk, pk) = XWing::derive_keypair(&secret_seed[..]);
    let pk_bytes = pk.to_bytes();
    let at = slot.offset_v2();
    if !bool::from(header[at..at + 16].ct_eq(&key_id(pk_bytes.as_slice()))) {
        return Err(Error::Authentication);
    }
    let enc_slice = &header[at + 16..at + 16 + XWING_ENCAPPED_KEY_BYTES];
    let enc =
        <XWing as KemTrait>::EncappedKey::from_bytes(enc_slice).map_err(|_| Error::InvalidKey)?;
    let context = binding.context(2, slot);
    let mut receiver =
        hpke::setup_receiver::<WrapAead, HkdfSha256, XWing>(&OpModeR::Base, &sk, &enc, &context)
            .map_err(|_| Error::Authentication)?;
    let key = Zeroizing::new(
        receiver
            .open(
                &header[at + 16 + XWING_ENCAPPED_KEY_BYTES..at + SLOT_V2_STRIDE],
                &context,
            )
            .map_err(|_| Error::Authentication)?,
    );
    decrypt_and_decompress(&header[..], &capsule[HEADER_V2_BYTES..], &key)
}

fn open_v1_historical(
    binding: &Binding,
    slot: Slot,
    secret: &[u8; 32],
    capsule: &[u8],
) -> Result<Vec<u8>, Error> {
    let header = validate_header_v1(capsule)?;
    let sk = <X25519HkdfSha256 as KemTrait>::PrivateKey::from_bytes(secret)
        .map_err(|_| Error::InvalidKey)?;
    let pk_bytes = X25519HkdfSha256::sk_to_pk(&sk).to_bytes();
    let at = slot.offset_v1();
    if !bool::from(header[at..at + 16].ct_eq(&key_id(pk_bytes.as_slice()))) {
        return Err(Error::Authentication);
    }
    let enc = <X25519HkdfSha256 as KemTrait>::EncappedKey::from_bytes(&header[at + 16..at + 48])
        .map_err(|_| Error::InvalidKey)?;
    let context = binding.context(1, slot);
    let mut receiver = hpke::setup_receiver::<WrapAead, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &sk,
        &enc,
        &context,
    )
    .map_err(|_| Error::Authentication)?;
    let key = Zeroizing::new(
        receiver
            .open(&header[at + 48..at + 96], &context)
            .map_err(|_| Error::Authentication)?,
    );
    decrypt_and_decompress(&header[..], &capsule[HEADER_V1_BYTES..], &key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> Binding {
        Binding::public_chinwag("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap()
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn c3_historical_hpke_0_13_emunvlt1_both_recipients_restore_under_hpke_0_15_1() {
        // Real EMUNVLT1 dual-recipient capsule sealed by baseline 3020a812 chinwag-seed (hpke 0.13.0)
        // before C3 upgrade (wave-0c/emunvlt1-hpke013-golden.json, SHA-256: 1b725b68...).
        let demo_sk: [u8; 32] =
            decode_hex("6a2fa22422d426decc56b7d2f716988f03594e0561aaac56ca3155d0caba1c84")
                .try_into()
                .unwrap();
        let org_sk: [u8; 32] =
            decode_hex("d63a8d0582690d85434c47d8110fc68d75cf596908076ec048e6044cba477e76")
                .try_into()
                .unwrap();
        let capsule = decode_hex(
            "454d554e564c5431010000012000010003000300460000004f0000005f000000\
             98c0bf3e2bdda61a905a1a870102000080fe7528478a61c5f0c0b195e37633c4\
             a9e1f5aed0570d9cb1d6906dfd07115da86a1cb24b0ae920b01fe0e59c0b1a58\
             6eb753e332b97867f7627f8daea9d3266a1d640f3097cde2243610aa45cd0e80\
             1f6d9403f0ae05ea0d12a3b822257bc643d46bd1b05619181e541405f61dde64\
             96226678fc50183522b962c70a295f4475daa8b63a6b8429d63e0c398d28246c\
             096685ae14370f0b7aa6ae7846d519ceb98d0d075ab904c1a4c57276fca03576\
             7ac02f1b7b415810993e653053305dec00000000000000000000000000000000\
             54e6bbfd7e5634568c77dca1383f9a28d14807e4932324c3a38efff814d0ef80\
             70b7e20f402b4ddfec8d1e05dd6163f92d6eb1c8dd9b041f9511b4e021f19219\
             a0ec0053afa3a89fcacd18e0344e8409cab20ace946ad5e3336e9ed19a947b",
        );
        let expected = b"CHWG-PQC-01 C3 real hpke 0.13.0 EMUNVLT1 dual-recipient golden fixture";
        assert_eq!(
            open(&binding(), Slot::Demo, &demo_sk, &capsule).unwrap(),
            expected
        );
        assert_eq!(
            open(&binding(), Slot::Organization, &org_sk, &capsule).unwrap(),
            expected
        );
        // Cross-slot and wrong-OID must fail closed
        assert!(open(&binding(), Slot::Organization, &demo_sk, &capsule).is_err());
        assert!(open(&binding(), Slot::Demo, &org_sk, &capsule).is_err());
        let other = Binding::public_chinwag("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
        assert!(open(&other, Slot::Demo, &demo_sk, &capsule).is_err());
    }

    #[test]
    fn customer_repository_is_authenticated_for_both_slots() {
        let oid = "a".repeat(40);
        let selected = Binding::new("acme-corp/ledger", &oid).unwrap();
        let other = Binding::new("acme-corp/payroll", &oid).unwrap();
        let demo = Recipient::generate().unwrap();
        let org = Recipient::generate().unwrap();
        let capsule = seal(&selected, b"customer record", &demo.public, &org.public).unwrap();
        for (slot, recipient) in [(Slot::Demo, demo), (Slot::Organization, org)] {
            let key = recipient.secret_bytes();
            assert_eq!(
                open(&selected, slot, key, &capsule).unwrap(),
                b"customer record"
            );
            assert!(open(&other, slot, key, &capsule).is_err());
            assert!(open(&binding(), slot, key, &capsule).is_err());
        }
        for invalid in [
            "",
            "ledger",
            "/ledger",
            "acme-corp/",
            "acme-corp/../ledger",
            "acme-corp//ledger",
            "acme-corp/ledger\0org",
        ] {
            assert!(Binding::new(invalid, &oid).is_err());
        }
    }

    #[test]
    fn both_independent_recipients_recover_the_exact_flight() {
        let demo = Recipient::generate().unwrap();
        let org = Recipient::generate().unwrap();
        let flight = b"synthetic EMUNVLT2 X-Wing capsule fixture; no live transport claim";
        let capsule = seal(&binding(), flight, &demo.public, &org.public).unwrap();
        assert_eq!(&capsule[..8], MAGIC_V2);
        assert_eq!(
            u16::from_le_bytes(capsule[10..12].try_into().unwrap()),
            HEADER_V2_BYTES as u16
        );
        assert_eq!(
            u16::from_le_bytes(capsule[12..14].try_into().unwrap()),
            KEM_ID_XWING
        );
        for (slot, key) in [(Slot::Demo, &demo), (Slot::Organization, &org)] {
            assert_eq!(
                open(&binding(), slot, key.secret_bytes(), &capsule).unwrap(),
                flight
            );
        }
    }

    #[test]
    fn every_header_and_ciphertext_byte_is_checked() {
        let demo = Recipient::generate().unwrap();
        let org = Recipient::generate().unwrap();
        let capsule = seal(&binding(), b"tamper fixture", &demo.public, &org.public).unwrap();
        // Sample across header metadata, both X-Wing slots, trailer, and AEAD ciphertext/tag.
        let mut indices: Vec<usize> = (0..0x50).collect();
        indices.extend([0x100, 0x4b0, 0x4d0, 0x500, 0x950, 0x970, 0x97f]);
        indices.extend(HEADER_V2_BYTES..capsule.len());
        for index in indices {
            let mut damaged = capsule.clone();
            damaged[index] ^= 1;
            assert!(
                open(&binding(), Slot::Demo, demo.secret_bytes(), &damaged).is_err(),
                "byte {index}"
            );
        }
    }

    #[test]
    fn cannot_swap_note_targets_slots_or_keys() {
        let demo = Recipient::generate().unwrap();
        let org = Recipient::generate().unwrap();
        let wrong = Recipient::generate().unwrap();
        let capsule = seal(&binding(), b"binding fixture", &demo.public, &org.public).unwrap();
        let other_commit =
            Binding::public_chinwag("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
        assert!(open(&other_commit, Slot::Demo, demo.secret_bytes(), &capsule).is_err());
        assert!(
            open(
                &binding(),
                Slot::Organization,
                demo.secret_bytes(),
                &capsule
            )
            .is_err()
        );
        assert!(open(&binding(), Slot::Demo, wrong.secret_bytes(), &capsule).is_err());
    }

    #[test]
    fn malformed_lengths_truncation_and_append_are_rejected() {
        let demo = Recipient::generate().unwrap();
        let org = Recipient::generate().unwrap();
        let capsule = seal(&binding(), b"length fixture", &demo.public, &org.public).unwrap();
        for end in [
            0,
            7,
            8,
            255,
            256,
            HEADER_V2_BYTES - 1,
            HEADER_V2_BYTES,
            capsule.len() - 1,
        ] {
            assert!(open(&binding(), Slot::Demo, demo.secret_bytes(), &capsule[..end]).is_err());
        }
        let mut appended = capsule.clone();
        appended.push(0);
        assert!(open(&binding(), Slot::Demo, demo.secret_bytes(), &appended).is_err());
        let mut huge = capsule;
        huge[0x14..0x18].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            open(&binding(), Slot::Demo, demo.secret_bytes(), &huge),
            Err(Error::SizeLimit)
        ));
    }

    #[test]
    fn repeated_sealing_uses_fresh_random_material() {
        let demo = Recipient::generate().unwrap();
        let org = Recipient::generate().unwrap();
        let one = seal(&binding(), b"same flight", &demo.public, &org.public).unwrap();
        let two = seal(&binding(), b"same flight", &demo.public, &org.public).unwrap();
        assert_ne!(one, two);
        assert_ne!(&one[0x20..0x2c], &two[0x20..0x2c]);
        assert_ne!(&one[0x40..0x60], &two[0x40..0x60]);
        assert_ne!(&one[0x4e0..0x500], &two[0x4e0..0x500]);
    }

    #[test]
    fn recipient_and_binding_rules_fail_closed() {
        let demo = Recipient::generate().unwrap();
        assert!(seal(&binding(), b"x", &demo.public, &demo.public).is_err());
        assert!(seal(&binding(), b"x", &[0; XWING_PUBLIC_KEY_BYTES], &demo.public).is_err());
        for oid in [
            "",
            "HEAD",
            "../key",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(Binding::public_chinwag(oid).is_err());
        }
        assert!(Binding::public_chinwag(&"a".repeat(64)).is_ok());
    }

    #[test]
    fn empty_flight_and_maximum_flight_round_trip() {
        let demo = Recipient::generate().unwrap();
        let org = Recipient::generate().unwrap();
        for flight in [vec![], vec![b'x'; MAX_PLAINTEXT_BYTES]] {
            let capsule = seal(&binding(), &flight, &demo.public, &org.public).unwrap();
            assert_eq!(
                open(&binding(), Slot::Demo, demo.secret_bytes(), &capsule).unwrap(),
                flight
            );
        }
        assert!(matches!(
            seal(
                &binding(),
                &vec![0; MAX_PLAINTEXT_BYTES + 1],
                &demo.public,
                &org.public
            ),
            Err(Error::SizeLimit)
        ));
    }
}
