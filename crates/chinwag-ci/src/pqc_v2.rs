// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Post-Quantum (`ML-DSA-65` + `X-Wing 0x647a` / pure `ML-KEM-768 0x0041`) CI
//! containers and delegated storage receipts (`CHWG-PQC-01` Wave 2 Check #9):
//! - **`CHWGCE02`**: 2-of-3 `ACU AND (Recipient OR Archive)` PQ envelope with
//!   mandatory `ML-DSA-65` runner Verify-Before-Decrypt (`0` decapsulations on forged frames).
//! - **`CWCARD02`**: Offline Base-mode binary `.cwcard` (`X-Wing` or pure `ML-KEM-768`)
//!   with mandatory `ML-DSA-65` runner Verify-Before-Decrypt.
//! - **`StorageReceiptV2`**: Delegated `ML-DSA-65` CI storage receipt binding
//!   `root_bundle_sha256` and enforcing the hard **`<= 16 KiB` (`16,384 B`)** cap.

#![forbid(unsafe_code)]

use crate::envelope::{ClaimedProvenance, Destination, EnvelopeError, MAX_PLAINTEXT_BYTES};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use chinwag_pqc::kem::{HpkeKemSuite, KemPublicKey, KemSeed};
use chinwag_pqc::mldsa::{MlDsa65PublicKey, MlDsa65Seed, MlDsa65Signature};
use chinwag_pqc::{decode_b64url_exact, encode_b64url};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const CHWGCE02_MAGIC: &[u8; 8] = b"CHWGCE02";
pub const CWCARD02_MAGIC: &[u8; 8] = b"CWCARD02";
pub const MAX_MANIFEST_BYTES_V2: usize = 64 * 1024;
/// Hard ceiling (`16 KiB`) for operational CI storage receipts (`CHWG-PQC-01` Decision 2).
pub const MAX_CI_RECEIPT_BYTES_V2: usize = 16 * 1024;

const CHWGCE02_SIG_DOMAIN: &[u8] = b"chinwag-ci-chwgce02-mldsa65-v2\0";
const CWCARD02_SIG_DOMAIN: &[u8] = b"chinwag-ci-cwcard02-mldsa65-v2\0";
const RECEIPT_V2_DOMAIN: &[u8] = b"chinwag-ci-durable-storage-receipt-v2/mldsa65\0";
const RELEASE_PQ_WRAP_DOMAIN: &[u8] = b"chinwag-ci-chwgce02-acu-release-v2\0";

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn os_secret_32() -> Result<Zeroizing<[u8; 32]>, EnvelopeError> {
    let mut out = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut out[..]).map_err(|_| EnvelopeError::Entropy)?;
    if bool::from(out[..].ct_eq(&[0u8; 32])) {
        return Err(EnvelopeError::Entropy);
    }
    Ok(out)
}

fn os_nonce_12() -> Result<[u8; 12], EnvelopeError> {
    let mut out = [0u8; 12];
    getrandom::fill(&mut out[..]).map_err(|_| EnvelopeError::Entropy)?;
    if bool::from(out[..].ct_eq(&[0u8; 12])) {
        return Err(EnvelopeError::Entropy);
    }
    Ok(out)
}

fn psk_id_from_h0(h0: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"chinwag-ci-chwgce02-psk-id-v2\0");
    h.update(h0);
    h.finalize().into()
}

fn wrap_info(h0: &[u8], label: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + label.len() + 32);
    out.extend_from_slice(b"chinwag-ci-chwgce02-wrap-v2\0");
    out.extend_from_slice(label);
    out.push(0);
    out.extend_from_slice(&sha256(h0));
    out
}

fn framed_blob(
    magic: &[u8; 8],
    manifest: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    if manifest.is_empty()
        || manifest.len() > MAX_MANIFEST_BYTES_V2
        || ciphertext.len() < 16
        || ciphertext.len() > MAX_PLAINTEXT_BYTES + 16
    {
        return Err(EnvelopeError::Rejected);
    }
    let mut out = Vec::with_capacity(8 + 4 + 8 + manifest.len() + ciphertext.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&(manifest.len() as u32).to_be_bytes());
    out.extend_from_slice(&(ciphertext.len() as u64).to_be_bytes());
    out.extend_from_slice(manifest);
    out.extend_from_slice(ciphertext);
    Ok(out)
}

fn parse_framed_blob(bytes: &[u8], magic: &[u8; 8]) -> Result<(Vec<u8>, Vec<u8>), EnvelopeError> {
    if bytes.len() < 20 || &bytes[..8] != magic {
        return Err(EnvelopeError::Rejected);
    }
    let mlen = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let clen = u64::from_be_bytes(bytes[12..20].try_into().unwrap()) as usize;
    if mlen == 0
        || mlen > MAX_MANIFEST_BYTES_V2
        || !(16..=MAX_PLAINTEXT_BYTES + 16).contains(&clen)
        || bytes.len() != 20 + mlen + clen
    {
        return Err(EnvelopeError::Rejected);
    }
    Ok((bytes[20..20 + mlen].to_vec(), bytes[20 + mlen..].to_vec()))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedSlotV2 {
    pub enc_b64url: String,
    pub ct_b64url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPinsV2 {
    pub kem_id: u16,
    pub acu_gate_pk_sha256: [u8; 32],
    pub recipient_psk_pk_sha256: [u8; 32],
    pub archive_psk_pk_sha256: [u8; 32],
    /// Pinned response key hash for Recipient ACU gate release (closes ALISTAIR H-5).
    pub recipient_response_pk_sha256: [u8; 32],
    /// Pinned response key hash for Archive ACU gate release (closes ALISTAIR H-5).
    pub archive_response_pk_sha256: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreHeaderV2 {
    schema: String,
    version: u16,
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    policy: String,
    claims: ClaimedProvenance,
    pins: KeyPinsV2,
    runner_key_id: [u8; 32],
    nonce: [u8; 12],
    plaintext_bytes: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HeaderV2 {
    pre: PreHeaderV2,
    acu_gate_base: WrappedSlotV2,
    recipient_psk: WrappedSlotV2,
    archive_psk: WrappedSlotV2,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestV2 {
    header: HeaderV2,
    ciphertext_sha256: [u8; 32],
    ciphertext_bytes: u64,
    runner_sig_mldsa65_b64url: String,
}

/// Complete `CHWGCE02` 2-of-3 PQ CI envelope (`ML-DSA-65` runner signed, `X-Wing` or pure `ML-KEM-768`).
#[derive(Clone, Debug)]
pub struct SealedEnvelopeV2 {
    pub manifest: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl SealedEnvelopeV2 {
    pub fn to_blob(&self) -> Result<Vec<u8>, EnvelopeError> {
        framed_blob(CHWGCE02_MAGIC, &self.manifest, &self.ciphertext)
    }

    pub fn from_blob(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        let (manifest, ciphertext) = parse_framed_blob(bytes, CHWGCE02_MAGIC)?;
        Ok(Self {
            manifest,
            ciphertext,
        })
    }
}

pub struct AuthenticatedEnvelopeV2 {
    manifest: ManifestV2,
    ciphertext: Vec<u8>,
    h0_bytes: Vec<u8>,
    aad_bytes: Vec<u8>,
    digest: [u8; 32],
}

impl AuthenticatedEnvelopeV2 {
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn kem_suite(&self) -> Result<HpkeKemSuite, EnvelopeError> {
        HpkeKemSuite::from_kem_id(self.manifest.header.pre.kem_id)
            .map_err(|_| EnvelopeError::Rejected)
    }
}

fn statement_v2(header_bytes: &[u8], ct_hash: &[u8; 32], ct_len: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHWGCE02_SIG_DOMAIN.len() + header_bytes.len() + 40);
    out.extend_from_slice(CHWGCE02_SIG_DOMAIN);
    out.extend_from_slice(&(header_bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(ct_hash);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out
}

/// Seals a `CHWGCE02` 2-of-3 `ACU AND (Recipient OR Archive)` envelope using either
/// `X-Wing` (`0x647a`) or pure `ML-KEM-768` (`0x0041`) and signs with runner `ML-DSA-65`,
/// pinning both Recipient and Archive ACU release response keys in `KeyPinsV2` (ALISTAIR H-5).
#[allow(clippy::too_many_arguments)]
pub fn seal_chwgce02(
    runner_seed: &MlDsa65Seed,
    claims: ClaimedProvenance,
    acu_pk: &KemPublicKey,
    recipient_pk: &KemPublicKey,
    archive_pk: &KemPublicKey,
    recipient_response_pk: &KemPublicKey,
    archive_response_pk: &KemPublicKey,
    plaintext: &[u8],
) -> Result<SealedEnvelopeV2, EnvelopeError> {
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(EnvelopeError::Rejected);
    }
    let suite = acu_pk.suite();
    if recipient_pk.suite() != suite
        || archive_pk.suite() != suite
        || recipient_response_pk.suite() != suite
        || archive_response_pk.suite() != suite
    {
        return Err(EnvelopeError::Rejected);
    }
    let pins = KeyPinsV2 {
        kem_id: suite.kem_id(),
        acu_gate_pk_sha256: sha256(acu_pk.as_bytes()),
        recipient_psk_pk_sha256: sha256(recipient_pk.as_bytes()),
        archive_psk_pk_sha256: sha256(archive_pk.as_bytes()),
        recipient_response_pk_sha256: sha256(recipient_response_pk.as_bytes()),
        archive_response_pk_sha256: sha256(archive_response_pk.as_bytes()),
    };
    if pins.acu_gate_pk_sha256 == pins.recipient_psk_pk_sha256
        || pins.acu_gate_pk_sha256 == pins.archive_psk_pk_sha256
        || pins.recipient_psk_pk_sha256 == pins.archive_psk_pk_sha256
        || pins.recipient_response_pk_sha256 == pins.archive_response_pk_sha256
    {
        return Err(EnvelopeError::Rejected);
    }

    let nonce = os_nonce_12()?;
    let dek = os_secret_32()?;
    let gate = os_secret_32()?;
    if bool::from(dek[..].ct_eq(&gate[..])) {
        return Err(EnvelopeError::Entropy);
    }

    let pre = PreHeaderV2 {
        schema: "chinwag.ci-envelope.v2".into(),
        version: 2,
        kem_id: suite.kem_id(),
        kdf_id: 0x0001,
        aead_id: 0x0003,
        policy: "ACU AND (Recipient OR Archive)".into(),
        claims,
        pins,
        runner_key_id: runner_seed.verifying_key().key_id(),
        nonce,
        plaintext_bytes: plaintext.len() as u64,
    };
    let h0 = serde_json::to_vec(&pre).map_err(|_| EnvelopeError::Rejected)?;
    let psk_id = psk_id_from_h0(&h0);

    let (acu_enc, acu_ct) = acu_pk
        .seal_base(&wrap_info(&h0, b"acu:gate-base"), &h0, &gate[..])
        .map_err(|_| EnvelopeError::Rejected)?;
    let (rec_enc, rec_ct) = recipient_pk
        .seal_psk(
            &wrap_info(&h0, b"recipient:psk"),
            &h0,
            &dek[..],
            &gate[..],
            &psk_id,
        )
        .map_err(|_| EnvelopeError::Rejected)?;
    let (arc_enc, arc_ct) = archive_pk
        .seal_psk(
            &wrap_info(&h0, b"archive:psk"),
            &h0,
            &dek[..],
            &gate[..],
            &psk_id,
        )
        .map_err(|_| EnvelopeError::Rejected)?;

    let header = HeaderV2 {
        pre,
        acu_gate_base: WrappedSlotV2 {
            enc_b64url: encode_b64url(&acu_enc),
            ct_b64url: encode_b64url(&acu_ct),
        },
        recipient_psk: WrappedSlotV2 {
            enc_b64url: encode_b64url(&rec_enc),
            ct_b64url: encode_b64url(&rec_ct),
        },
        archive_psk: WrappedSlotV2 {
            enc_b64url: encode_b64url(&arc_enc),
            ct_b64url: encode_b64url(&arc_ct),
        },
    };
    let aad = serde_json::to_vec(&header).map_err(|_| EnvelopeError::Rejected)?;
    let ciphertext = ChaCha20Poly1305::new_from_slice(&dek[..])
        .map_err(|_| EnvelopeError::Rejected)?
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| EnvelopeError::Rejected)?;
    let ct_hash = sha256(&ciphertext);
    let ct_len = ciphertext.len() as u64;
    let sig = runner_seed
        .sign_raw(&statement_v2(&aad, &ct_hash, ct_len))
        .map_err(|_| EnvelopeError::Rejected)?;
    let manifest = serde_json::to_vec(&ManifestV2 {
        header,
        ciphertext_sha256: ct_hash,
        ciphertext_bytes: ct_len,
        runner_sig_mldsa65_b64url: sig.to_b64url(),
    })
    .map_err(|_| EnvelopeError::Rejected)?;
    if manifest.len() > MAX_MANIFEST_BYTES_V2 {
        return Err(EnvelopeError::Rejected);
    }
    Ok(SealedEnvelopeV2 {
        manifest,
        ciphertext,
    })
}

/// Verifies `CHWGCE02` runner `ML-DSA-65` signature, provenance claims, key pins, and
/// ciphertext digest strictly BEFORE any HPKE decapsulation.
pub fn authenticate_chwgce02(
    sealed: &SealedEnvelopeV2,
    expected_claims: &ClaimedProvenance,
    expected_pins: &KeyPinsV2,
    runner_pk: &MlDsa65PublicKey,
) -> Result<AuthenticatedEnvelopeV2, EnvelopeError> {
    if sealed.manifest.len() > MAX_MANIFEST_BYTES_V2
        || sealed.ciphertext.len() > MAX_PLAINTEXT_BYTES + 16
    {
        return Err(EnvelopeError::Rejected);
    }
    let parsed: ManifestV2 =
        serde_json::from_slice(&sealed.manifest).map_err(|_| EnvelopeError::Rejected)?;
    let pre = &parsed.header.pre;
    if pre.schema != "chinwag.ci-envelope.v2"
        || pre.version != 2
        || pre.kem_id != expected_pins.kem_id
        || pre.kdf_id != 0x0001
        || pre.aead_id != 0x0003
        || pre.policy != "ACU AND (Recipient OR Archive)"
        || &pre.claims != expected_claims
        || &pre.pins != expected_pins
        || !bool::from(pre.runner_key_id.ct_eq(&runner_pk.key_id()))
        || parsed.ciphertext_bytes != sealed.ciphertext.len() as u64
        || pre.plaintext_bytes.checked_add(16) != Some(parsed.ciphertext_bytes)
        || !bool::from(parsed.ciphertext_sha256.ct_eq(&sha256(&sealed.ciphertext)))
    {
        return Err(EnvelopeError::Rejected);
    }
    let _ = HpkeKemSuite::from_kem_id(pre.kem_id).map_err(|_| EnvelopeError::Rejected)?;
    let aad = serde_json::to_vec(&parsed.header).map_err(|_| EnvelopeError::Rejected)?;
    let h0 = serde_json::to_vec(&parsed.header.pre).map_err(|_| EnvelopeError::Rejected)?;
    let sig = MlDsa65Signature::from_b64url(&parsed.runner_sig_mldsa65_b64url)
        .map_err(|_| EnvelopeError::Rejected)?;
    let signed_stmt = statement_v2(&aad, &parsed.ciphertext_sha256, parsed.ciphertext_bytes);
    runner_pk
        .verify_raw(&signed_stmt, &sig)
        .map_err(|_| EnvelopeError::Rejected)?;

    // M-10: compute envelope digest over canonical signed bytes + canonical signature (immune to raw JSON formatting malleability).
    let mut d = Sha256::new();
    d.update(b"chinwag-ci-complete-chwgce02\0");
    d.update(&signed_stmt);
    d.update(sig.as_bytes());
    Ok(AuthenticatedEnvelopeV2 {
        manifest: parsed,
        ciphertext: sealed.ciphertext.clone(),
        h0_bytes: h0,
        aad_bytes: aad,
        digest: d.finalize().into(),
    })
}

/// ACU unwraps the 32-byte gate secret and re-wraps it strictly for the PINNED role response
/// key in `KeyPinsV2`, binding a non-zero `request_digest` into the release HPKE `info` (ALISTAIR H-5).
pub fn acu_release_gate_chwgce02(
    env: &AuthenticatedEnvelopeV2,
    acu_seed: &KemSeed,
    response_pk: &KemPublicKey,
    role: Destination,
    request_digest: &[u8; 32],
    decap_counter: Option<&AtomicUsize>,
) -> Result<WrappedSlotV2, EnvelopeError> {
    if bool::from(request_digest[..].ct_eq(&[0u8; 32])) {
        return Err(EnvelopeError::Rejected);
    }
    let suite = env.kem_suite()?;
    if acu_seed.suite() != suite || response_pk.suite() != suite {
        return Err(EnvelopeError::Rejected);
    }
    let acu_pk_hash = sha256(acu_seed.public_key().as_bytes());
    if !bool::from(acu_pk_hash.ct_eq(&env.manifest.header.pre.pins.acu_gate_pk_sha256)) {
        return Err(EnvelopeError::Rejected);
    }
    let expected_resp_pin = match role {
        Destination::Recipient => &env.manifest.header.pre.pins.recipient_response_pk_sha256,
        Destination::Archive => &env.manifest.header.pre.pins.archive_response_pk_sha256,
    };
    let resp_pk_hash = sha256(response_pk.as_bytes());
    if !bool::from(resp_pk_hash.ct_eq(expected_resp_pin)) {
        return Err(EnvelopeError::Rejected);
    }
    if let Some(c) = decap_counter {
        c.fetch_add(1, Ordering::SeqCst);
    }
    let enc = decode_b64url_exact(
        &env.manifest.header.acu_gate_base.enc_b64url,
        suite.encapped_key_bytes(),
    )
    .map_err(|_| EnvelopeError::Rejected)?;
    let ct = decode_b64url_exact(&env.manifest.header.acu_gate_base.ct_b64url, 48)
        .map_err(|_| EnvelopeError::Rejected)?;
    let gate = acu_seed
        .open_base(
            &enc,
            &wrap_info(&env.h0_bytes, b"acu:gate-base"),
            &env.h0_bytes,
            &ct,
        )
        .map_err(|_| EnvelopeError::Rejected)?;
    if gate.len() != 32 {
        return Err(EnvelopeError::Rejected);
    }
    let mut info = RELEASE_PQ_WRAP_DOMAIN.to_vec();
    info.extend_from_slice(&env.digest);
    info.extend_from_slice(request_digest);
    info.extend_from_slice(&resp_pk_hash);
    info.push(match role {
        Destination::Recipient => 1,
        Destination::Archive => 2,
    });
    let (resp_enc, resp_ct) = response_pk
        .seal_base(&info, &env.digest, &gate)
        .map_err(|_| EnvelopeError::Rejected)?;
    Ok(WrappedSlotV2 {
        enc_b64url: encode_b64url(&resp_enc),
        ct_b64url: encode_b64url(&resp_ct),
    })
}

/// Recipient or Archive unwraps the ACU-released gate secret (bound to pinned response key &
/// `request_digest`) and opens the `CHWGCE02` payload.
pub fn open_chwgce02(
    env: &AuthenticatedEnvelopeV2,
    role: Destination,
    party_seed: &KemSeed,
    response_seed: &KemSeed,
    request_digest: &[u8; 32],
    released_gate: &WrappedSlotV2,
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    if bool::from(request_digest[..].ct_eq(&[0u8; 32])) {
        return Err(EnvelopeError::Rejected);
    }
    let suite = env.kem_suite()?;
    if party_seed.suite() != suite || response_seed.suite() != suite {
        return Err(EnvelopeError::Rejected);
    }
    let (expected_pin, expected_resp_pin, slot, label) = match role {
        Destination::Recipient => (
            env.manifest.header.pre.pins.recipient_psk_pk_sha256,
            env.manifest.header.pre.pins.recipient_response_pk_sha256,
            &env.manifest.header.recipient_psk,
            b"recipient:psk".as_slice(),
        ),
        Destination::Archive => (
            env.manifest.header.pre.pins.archive_psk_pk_sha256,
            env.manifest.header.pre.pins.archive_response_pk_sha256,
            &env.manifest.header.archive_psk,
            b"archive:psk".as_slice(),
        ),
    };
    if !bool::from(sha256(party_seed.public_key().as_bytes()).ct_eq(&expected_pin)) {
        return Err(EnvelopeError::Rejected);
    }
    let resp_pk_hash = sha256(response_seed.public_key().as_bytes());
    if !bool::from(resp_pk_hash.ct_eq(&expected_resp_pin)) {
        return Err(EnvelopeError::Rejected);
    }
    let mut info = RELEASE_PQ_WRAP_DOMAIN.to_vec();
    info.extend_from_slice(&env.digest);
    info.extend_from_slice(request_digest);
    info.extend_from_slice(&resp_pk_hash);
    info.push(match role {
        Destination::Recipient => 1,
        Destination::Archive => 2,
    });
    let r_enc = decode_b64url_exact(&released_gate.enc_b64url, suite.encapped_key_bytes())
        .map_err(|_| EnvelopeError::Rejected)?;
    let r_ct =
        decode_b64url_exact(&released_gate.ct_b64url, 48).map_err(|_| EnvelopeError::Rejected)?;
    let gate = response_seed
        .open_base(&r_enc, &info, &env.digest, &r_ct)
        .map_err(|_| EnvelopeError::Rejected)?;

    let slot_enc = decode_b64url_exact(&slot.enc_b64url, suite.encapped_key_bytes())
        .map_err(|_| EnvelopeError::Rejected)?;
    let slot_ct = decode_b64url_exact(&slot.ct_b64url, 48).map_err(|_| EnvelopeError::Rejected)?;
    let psk_id = psk_id_from_h0(&env.h0_bytes);
    let dek = party_seed
        .open_psk(
            &slot_enc,
            &wrap_info(&env.h0_bytes, label),
            &env.h0_bytes,
            &slot_ct,
            &gate,
            &psk_id,
        )
        .map_err(|_| EnvelopeError::Rejected)?;

    let pt = ChaCha20Poly1305::new_from_slice(&dek)
        .map_err(|_| EnvelopeError::Rejected)?
        .decrypt(
            Nonce::from_slice(&env.manifest.header.pre.nonce),
            Payload {
                msg: &env.ciphertext,
                aad: &env.aad_bytes,
            },
        )
        .map_err(|_| EnvelopeError::Rejected)?;
    Ok(Zeroizing::new(pt))
}

// ============================================================================
// Offline Binary `.cwcard` v2 (`CWCARD02`, `X-Wing 0x647a` OR pure `ML-KEM-768 0x0041`)
// ============================================================================

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CwcardHeaderV2 {
    schema: String,
    version: u16,
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    recipient_seat: String,
    recipient_pk_sha256: [u8; 32],
    claims: ClaimedProvenance,
    runner_key_id: [u8; 32],
    sealed_unix: u64,
    plaintext_bytes: u64,
    enc_b64url: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CwcardManifestV2 {
    header: CwcardHeaderV2,
    ciphertext_sha256: [u8; 32],
    ciphertext_bytes: u64,
    runner_sig_mldsa65_b64url: String,
}

#[derive(Clone, Debug)]
pub struct SealedCwcardV2 {
    pub manifest: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl SealedCwcardV2 {
    pub fn to_blob(&self) -> Result<Vec<u8>, EnvelopeError> {
        framed_blob(CWCARD02_MAGIC, &self.manifest, &self.ciphertext)
    }

    pub fn from_blob(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        let (manifest, ciphertext) = parse_framed_blob(bytes, CWCARD02_MAGIC)?;
        Ok(Self {
            manifest,
            ciphertext,
        })
    }
}

pub fn seal_cwcard02(
    runner_seed: &MlDsa65Seed,
    recipient_seat: &str,
    recipient_pk: &KemPublicKey,
    claims: ClaimedProvenance,
    sealed_unix: u64,
    plaintext: &[u8],
) -> Result<SealedCwcardV2, EnvelopeError> {
    if recipient_seat.is_empty() || plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(EnvelopeError::Rejected);
    }
    let suite = recipient_pk.suite();
    let info = format!(
        "chinwag-ci-cwcard02-hpke-info/{}/0x{:04x}\0",
        recipient_seat,
        suite.kem_id()
    );
    let pre_aad = format!(
        "CWCARD02|{}|{}|{}|{}",
        recipient_seat,
        suite.kem_id(),
        sealed_unix,
        plaintext.len()
    );
    let (enc, ciphertext) = recipient_pk
        .seal_base(info.as_bytes(), pre_aad.as_bytes(), plaintext)
        .map_err(|_| EnvelopeError::Rejected)?;

    let header = CwcardHeaderV2 {
        schema: "chinwag.ci-cwcard.v2".into(),
        version: 2,
        kem_id: suite.kem_id(),
        kdf_id: 0x0001,
        aead_id: 0x0003,
        recipient_seat: recipient_seat.to_owned(),
        recipient_pk_sha256: sha256(recipient_pk.as_bytes()),
        claims,
        runner_key_id: runner_seed.verifying_key().key_id(),
        sealed_unix,
        plaintext_bytes: plaintext.len() as u64,
        enc_b64url: encode_b64url(&enc),
    };
    let header_bytes = serde_json::to_vec(&header).map_err(|_| EnvelopeError::Rejected)?;
    let ct_hash = sha256(&ciphertext);
    let ct_len = ciphertext.len() as u64;
    let mut sig_msg = Vec::with_capacity(CWCARD02_SIG_DOMAIN.len() + header_bytes.len() + 40);
    sig_msg.extend_from_slice(CWCARD02_SIG_DOMAIN);
    sig_msg.extend_from_slice(&header_bytes);
    sig_msg.extend_from_slice(&ct_hash);
    sig_msg.extend_from_slice(&ct_len.to_be_bytes());
    let sig = runner_seed
        .sign_raw(&sig_msg)
        .map_err(|_| EnvelopeError::Rejected)?;

    let manifest = serde_json::to_vec(&CwcardManifestV2 {
        header,
        ciphertext_sha256: ct_hash,
        ciphertext_bytes: ct_len,
        runner_sig_mldsa65_b64url: sig.to_b64url(),
    })
    .map_err(|_| EnvelopeError::Rejected)?;
    Ok(SealedCwcardV2 {
        manifest,
        ciphertext,
    })
}

/// Verifies `CWCARD02` `ML-DSA-65` runner signature strictly BEFORE HPKE decapsulation.
pub fn verify_and_open_cwcard02(
    sealed: &SealedCwcardV2,
    expected_seat: &str,
    expected_claims: &ClaimedProvenance,
    runner_pk: &MlDsa65PublicKey,
    recipient_seed: &KemSeed,
    decap_counter: Option<&AtomicUsize>,
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    if sealed.manifest.len() > MAX_MANIFEST_BYTES_V2
        || sealed.ciphertext.len() > MAX_PLAINTEXT_BYTES + 16
    {
        return Err(EnvelopeError::Rejected);
    }
    let parsed: CwcardManifestV2 =
        serde_json::from_slice(&sealed.manifest).map_err(|_| EnvelopeError::Rejected)?;
    let h = &parsed.header;
    let suite = HpkeKemSuite::from_kem_id(h.kem_id).map_err(|_| EnvelopeError::Rejected)?;
    if h.schema != "chinwag.ci-cwcard.v2"
        || h.version != 2
        || h.recipient_seat != expected_seat
        || &h.claims != expected_claims
        || !bool::from(h.runner_key_id.ct_eq(&runner_pk.key_id()))
        || parsed.ciphertext_bytes != sealed.ciphertext.len() as u64
        || h.plaintext_bytes.checked_add(16) != Some(parsed.ciphertext_bytes)
        || !bool::from(parsed.ciphertext_sha256.ct_eq(&sha256(&sealed.ciphertext)))
    {
        return Err(EnvelopeError::Rejected);
    }
    let header_bytes = serde_json::to_vec(h).map_err(|_| EnvelopeError::Rejected)?;
    let mut sig_msg = Vec::with_capacity(CWCARD02_SIG_DOMAIN.len() + header_bytes.len() + 40);
    sig_msg.extend_from_slice(CWCARD02_SIG_DOMAIN);
    sig_msg.extend_from_slice(&header_bytes);
    sig_msg.extend_from_slice(&parsed.ciphertext_sha256);
    sig_msg.extend_from_slice(&parsed.ciphertext_bytes.to_be_bytes());
    let sig = MlDsa65Signature::from_b64url(&parsed.runner_sig_mldsa65_b64url)
        .map_err(|_| EnvelopeError::Rejected)?;
    runner_pk
        .verify_raw(&sig_msg, &sig)
        .map_err(|_| EnvelopeError::Rejected)?;

    if recipient_seed.suite() != suite
        || sha256(recipient_seed.public_key().as_bytes()) != h.recipient_pk_sha256
    {
        return Err(EnvelopeError::Rejected);
    }

    if let Some(c) = decap_counter {
        c.fetch_add(1, Ordering::SeqCst);
    }
    let enc = decode_b64url_exact(&h.enc_b64url, suite.encapped_key_bytes())
        .map_err(|_| EnvelopeError::Rejected)?;
    let info = format!(
        "chinwag-ci-cwcard02-hpke-info/{}/0x{:04x}\0",
        h.recipient_seat,
        suite.kem_id()
    );
    let pre_aad = format!(
        "CWCARD02|{}|{}|{}|{}",
        h.recipient_seat,
        suite.kem_id(),
        h.sealed_unix,
        h.plaintext_bytes
    );
    recipient_seed
        .open_base(
            &enc,
            info.as_bytes(),
            pre_aad.as_bytes(),
            &sealed.ciphertext,
        )
        .map_err(|_| EnvelopeError::Rejected)
}

// ============================================================================
// Delegated `ML-DSA-65` CI Storage Receipt v2 (`<= 16 KiB` Hard Cap)
// ============================================================================

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageReceiptStatementV2 {
    pub schema: String,
    pub version: u16,
    pub classification: String,
    pub role: Destination,
    pub signer_key_id: [u8; 32],
    pub root_bundle_sha256: [u8; 32],
    pub store_id: [u8; 32],
    pub envelope_digest: [u8; 32],
    pub admission_sha256: [u8; 32],
    pub run_id: u64,
    pub run_attempt: u32,
    pub policy_sha256: [u8; 32],
    pub policy_epoch: u64,
    pub complete_object_sha256: [u8; 32],
    pub complete_object_bytes: u64,
    pub object: String,
    pub created_inode_confirmed: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedStorageReceiptV2 {
    pub statement: StorageReceiptStatementV2,
    pub signature_mldsa65_b64url: String,
}

impl StorageReceiptStatementV2 {
    fn preimage(&self) -> Result<Vec<u8>, EnvelopeError> {
        let bytes = serde_json::to_vec(self).map_err(|_| EnvelopeError::Rejected)?;
        let mut out = Vec::with_capacity(RECEIPT_V2_DOMAIN.len() + 8 + bytes.len());
        out.extend_from_slice(RECEIPT_V2_DOMAIN);
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(&bytes);
        Ok(out)
    }

    pub fn sign(self, signer: &MlDsa65Seed) -> Result<Vec<u8>, EnvelopeError> {
        if self.schema != "chinwag.ci.durable-storage-receipt.v2"
            || self.version != 2
            || !bool::from(self.signer_key_id.ct_eq(&signer.verifying_key().key_id()))
        {
            return Err(EnvelopeError::Rejected);
        }
        let sig = signer
            .sign_raw(&self.preimage()?)
            .map_err(|_| EnvelopeError::Rejected)?;
        let wire = serde_json::to_vec(&SignedStorageReceiptV2 {
            statement: self,
            signature_mldsa65_b64url: sig.to_b64url(),
        })
        .map_err(|_| EnvelopeError::Rejected)?;
        if wire.len() > MAX_CI_RECEIPT_BYTES_V2 {
            return Err(EnvelopeError::Rejected);
        }
        Ok(wire)
    }
}

pub fn verify_storage_receipt_v2(
    wire: &[u8],
    expected_signer: &MlDsa65PublicKey,
    expected_root_bundle_sha256: &[u8; 32],
) -> Result<SignedStorageReceiptV2, EnvelopeError> {
    if wire.len() > MAX_CI_RECEIPT_BYTES_V2 {
        return Err(EnvelopeError::Rejected);
    }
    let parsed: SignedStorageReceiptV2 =
        serde_json::from_slice(wire).map_err(|_| EnvelopeError::Rejected)?;
    if parsed.statement.schema != "chinwag.ci.durable-storage-receipt.v2"
        || parsed.statement.version != 2
        || !bool::from(
            parsed
                .statement
                .signer_key_id
                .ct_eq(&expected_signer.key_id()),
        )
        || !bool::from(
            parsed
                .statement
                .root_bundle_sha256
                .ct_eq(expected_root_bundle_sha256),
        )
    {
        return Err(EnvelopeError::Rejected);
    }
    let sig = MlDsa65Signature::from_b64url(&parsed.signature_mldsa65_b64url)
        .map_err(|_| EnvelopeError::Rejected)?;
    expected_signer
        .verify_raw(&parsed.statement.preimage()?, &sig)
        .map_err(|_| EnvelopeError::Rejected)?;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_claims() -> ClaimedProvenance {
        ClaimedProvenance {
            admission_sha256: [0x11; 32],
            repository: "emunlabs/chinwag".into(),
            repository_id: 42,
            source_commit: [0x30; 20],
            workflow_ref: "refs/heads/review/pqc-2-hpke-ci".into(),
            workflow_commit: [0x31; 20],
            run_id: 9001,
            run_attempt: 1,
            initiating_instance: "GEMINI-PM#5b7a79c5635207d8287ece79686f4ec2".into(),
            intent_digest: [0x33; 32],
            command_profile_sha256: [0x34; 32],
            delivery_profile_sha256: [0x35; 32],
            policy_sha256: [0x22; 32],
            policy_epoch: 2,
        }
    }

    #[test]
    fn check_09_chwgce02_cwcard02_and_16kib_storage_receipt_v2() {
        let runner_seed = MlDsa65Seed::from_bytes([0x61; 32]).unwrap();
        let receipt_seed = MlDsa65Seed::from_bytes([0x62; 32]).unwrap();
        let rogue_seed = MlDsa65Seed::from_bytes([0x63; 32]).unwrap();
        let runner_pk = runner_seed.verifying_key();
        let claims = sample_claims();
        let pt = b"confidential compiler stderr + failing diff under CHWGCE02/CWCARD02";

        for suite in [HpkeKemSuite::XWing, HpkeKemSuite::MlKem768] {
            let acu = KemSeed::from_bytes(suite, [0x71; 32]).unwrap();
            let rec = KemSeed::from_bytes(suite, [0x72; 32]).unwrap();
            let arc = KemSeed::from_bytes(suite, [0x73; 32]).unwrap();
            let rec_resp = KemSeed::from_bytes(suite, [0x74; 32]).unwrap();
            let arc_resp = KemSeed::from_bytes(suite, [0x75; 32]).unwrap();
            let rogue_resp = KemSeed::from_bytes(suite, [0x76; 32]).unwrap();
            let req_digest = sha256(b"signed-release-request-01");

            // 1. CHWGCE02 round-trip for Recipient & Archive + 0-decap on forged runner sig + H-5 response pin enforcement!
            let sealed = seal_chwgce02(
                &runner_seed,
                claims.clone(),
                &acu.public_key(),
                &rec.public_key(),
                &arc.public_key(),
                &rec_resp.public_key(),
                &arc_resp.public_key(),
                pt,
            )
            .unwrap();
            let blob = sealed.to_blob().unwrap();
            assert_eq!(&blob[..8], CHWGCE02_MAGIC);
            let parsed_blob = SealedEnvelopeV2::from_blob(&blob).unwrap();
            let pins = KeyPinsV2 {
                kem_id: suite.kem_id(),
                acu_gate_pk_sha256: sha256(acu.public_key().as_bytes()),
                recipient_psk_pk_sha256: sha256(rec.public_key().as_bytes()),
                archive_psk_pk_sha256: sha256(arc.public_key().as_bytes()),
                recipient_response_pk_sha256: sha256(rec_resp.public_key().as_bytes()),
                archive_response_pk_sha256: sha256(arc_resp.public_key().as_bytes()),
            };
            assert!(
                authenticate_chwgce02(&parsed_blob, &claims, &pins, &rogue_seed.verifying_key())
                    .is_err()
            );
            let auth = authenticate_chwgce02(&parsed_blob, &claims, &pins, &runner_pk).unwrap();
            let decap = AtomicUsize::new(0);
            // H-5: rogue/unpinned caller response key MUST be refused BEFORE ACU decapsulation!
            assert!(
                acu_release_gate_chwgce02(
                    &auth,
                    &acu,
                    &rogue_resp.public_key(),
                    Destination::Recipient,
                    &req_digest,
                    Some(&decap),
                )
                .is_err()
            );
            assert_eq!(decap.load(Ordering::SeqCst), 0);
            // H-5: zero request_digest MUST fail closed!
            assert!(
                acu_release_gate_chwgce02(
                    &auth,
                    &acu,
                    &rec_resp.public_key(),
                    Destination::Recipient,
                    &[0u8; 32],
                    Some(&decap),
                )
                .is_err()
            );
            let rel_rec = acu_release_gate_chwgce02(
                &auth,
                &acu,
                &rec_resp.public_key(),
                Destination::Recipient,
                &req_digest,
                Some(&decap),
            )
            .unwrap();
            assert_eq!(decap.load(Ordering::SeqCst), 1);
            // Wrong request_digest MUST fail to open!
            assert!(
                open_chwgce02(
                    &auth,
                    Destination::Recipient,
                    &rec,
                    &rec_resp,
                    &sha256(b"other-request"),
                    &rel_rec
                )
                .is_err()
            );
            let out_rec = open_chwgce02(
                &auth,
                Destination::Recipient,
                &rec,
                &rec_resp,
                &req_digest,
                &rel_rec,
            )
            .unwrap();
            assert_eq!(out_rec.as_slice(), pt);

            let rel_arc = acu_release_gate_chwgce02(
                &auth,
                &acu,
                &arc_resp.public_key(),
                Destination::Archive,
                &req_digest,
                Some(&decap),
            )
            .unwrap();
            let out_arc = open_chwgce02(
                &auth,
                Destination::Archive,
                &arc,
                &arc_resp,
                &req_digest,
                &rel_arc,
            )
            .unwrap();
            assert_eq!(out_arc.as_slice(), pt);

            // 2. CWCARD02 offline binary .cwcard + 0-decap on forged runner sig
            let card = seal_cwcard02(
                &runner_seed,
                "ALISTAIR",
                &rec.public_key(),
                claims.clone(),
                1_798_000_000,
                pt,
            )
            .unwrap();
            let card_blob = card.to_blob().unwrap();
            assert_eq!(&card_blob[..8], CWCARD02_MAGIC);
            let card_parsed = SealedCwcardV2::from_blob(&card_blob).unwrap();

            let card_decap = AtomicUsize::new(0);
            assert!(
                verify_and_open_cwcard02(
                    &card_parsed,
                    "ALISTAIR",
                    &claims,
                    &rogue_seed.verifying_key(),
                    &rec,
                    Some(&card_decap),
                )
                .is_err()
            );
            assert_eq!(card_decap.load(Ordering::SeqCst), 0);

            let opened_card = verify_and_open_cwcard02(
                &card_parsed,
                "ALISTAIR",
                &claims,
                &runner_pk,
                &rec,
                Some(&card_decap),
            )
            .unwrap();
            assert_eq!(card_decap.load(Ordering::SeqCst), 1);
            assert_eq!(opened_card.as_slice(), pt);
        }

        // 3. Delegated ML-DSA-65 StorageReceiptV2 strictly <= 16 KiB + EXACT 16,384 B accept
        // & EXACT 16,385 B refuse on BOTH encode and decode (closes ALISTAIR M-12)!
        let root_digest = [0x88; 32];
        let base_stmt = StorageReceiptStatementV2 {
            schema: "chinwag.ci.durable-storage-receipt.v2".into(),
            version: 2,
            classification: "DURABLE_COMPLETE_ENVELOPE_READBACK_OBSERVATION_ONLY".into(),
            role: Destination::Recipient,
            signer_key_id: receipt_seed.verifying_key().key_id(),
            root_bundle_sha256: root_digest,
            store_id: [0x91; 32],
            envelope_digest: [0x92; 32],
            admission_sha256: [0x11; 32],
            run_id: 9001,
            run_attempt: 1,
            policy_sha256: [0x22; 32],
            policy_epoch: 2,
            complete_object_sha256: [0x93; 32],
            complete_object_bytes: 12_345,
            object: String::new(),
            created_inode_confirmed: true,
        };
        let base_len = base_stmt.clone().sign(&receipt_seed).unwrap().len();
        let pad_len = MAX_CI_RECEIPT_BYTES_V2 - base_len;
        let mut exact_stmt = base_stmt.clone();
        exact_stmt.object = "a".repeat(pad_len);
        let receipt_wire = exact_stmt.sign(&receipt_seed).unwrap();
        assert_eq!(receipt_wire.len(), MAX_CI_RECEIPT_BYTES_V2);
        verify_storage_receipt_v2(&receipt_wire, &receipt_seed.verifying_key(), &root_digest)
            .unwrap();
        assert!(
            verify_storage_receipt_v2(&receipt_wire, &rogue_seed.verifying_key(), &root_digest)
                .is_err()
        );
        // Exact +1 B (16,385 B) fails on encode!
        let mut over_stmt = base_stmt;
        over_stmt.object = "a".repeat(pad_len + 1);
        assert!(over_stmt.sign(&receipt_seed).is_err());
        // Exact +1 B valid JSON (16,385 B) fails on decode!
        let mut over_wire = receipt_wire.clone();
        over_wire.push(b' ');
        assert_eq!(over_wire.len(), MAX_CI_RECEIPT_BYTES_V2 + 1);
        assert!(
            verify_storage_receipt_v2(&over_wire, &receipt_seed.verifying_key(), &root_digest)
                .is_err()
        );

        eprintln!(
            "CHECK_09_CI_V2_OK exact_receipt_v2_bytes={} max_receipt_bytes={}",
            receipt_wire.len(),
            MAX_CI_RECEIPT_BYTES_V2
        );
    }
}
