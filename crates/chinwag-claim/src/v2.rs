// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Post-Quantum (`ML-DSA-65`, NIST FIPS 204) signed task-claim request,
//! coordinator receipt, and outer reply contracts (`CHWG-PQC-01` Wave 2 Check #8).
//!
//! Exact reconciled byte budgets (`CHWG-PQC-01-sizing.csv`):
//! - Canonical signed request or receipt JSON: `<= 16 KiB` (`16,384 B`) ->
//!   `<= 21,846 B` canonical unpadded `base64url`.
//! - Outer reply JSON (`ReplyEnvelopeV2` carrying `receipt_b64url`):
//!   `<= 24 KiB` (`24,576 B`, `2,730 B` metadata headroom) ->
//!   `<= 32,768 B` canonical unpadded `base64url`.
//! - Durable `AttemptJournalV2` record storing `request_b64url` (`<= 21,846 B`) +
//!   `reply_body_b64url` (`<= 32,768 B`) + metadata (`<= 10,922 B`) stays
//!   strictly within the unchanged `64 KiB` (`65,536 B`) attempt record ceiling.

#![forbid(unsafe_code)]

use crate::{
    ClaimError, ClaimPolicy, MAX_SAFE_UNIX, ObservedTime, Pr, ROOM_GENESIS, decode_hex_exact,
    encode_hex, field, line, receipt_revision_for, revisions_match, sha256, validate_files,
    validate_lifetime,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chinwag_pqc::mldsa::{
    ML_DSA_65_SIG_B64URL_LEN, MlDsa65PublicKey, MlDsa65Seed, MlDsa65Signature,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

pub const REQUEST_DOMAIN_V2: &str = "chinwag-task-claim/v2";
pub const RECEIPT_DOMAIN_V2: &str = "chinwag-claim-stored/v2";
pub const REPLY_SCHEMA_V2: &str = "chinwag-claim-reply/v2";

/// Hard ceiling (`16 KiB`) for any single canonical signed v2 claim request or receipt JSON.
pub const MAX_JSON_BYTES_V2: usize = 16 * 1024;
/// Unpadded `base64url` length of `MAX_JSON_BYTES_V2` (`16,384` -> `21,846` bytes).
pub const MAX_ENCODED_CLAIM_B64URL_BYTES: usize = 21_846;
/// Hard ceiling (`24 KiB`) for outer reply JSON (`2,730 B` metadata headroom over `21,846 B`).
pub const MAX_REPLY_BODY_BYTES_V2: usize = 24 * 1024;
/// Unpadded `base64url` length of `MAX_REPLY_BODY_BYTES_V2` (`24,576` -> `32,768` bytes).
pub const MAX_ENCODED_REPLY_B64URL_BYTES: usize = 32_768;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequestUnsignedV2 {
    pub claim_id: String,
    /// Lowercase 64-char hex `chinwag_pqc::key_id_v1("ml-dsa-65", actor_pubkey)`.
    pub actor_key_id: String,
    pub session: String,
    pub nonce: String,
    pub pr: Pr,
    pub files: Vec<String>,
    pub expected_revision: u64,
    pub issued: u64,
    pub expiry: u64,
}

impl ClaimRequestUnsignedV2 {
    pub fn validate(&self) -> Result<(), ClaimError> {
        decode_hex_exact::<32>(&self.claim_id)?;
        decode_hex_exact::<32>(&self.actor_key_id)?;
        decode_hex_exact::<32>(&self.session)?;
        decode_hex_exact::<32>(&self.nonce)?;
        if self.expected_revision > MAX_SAFE_UNIX {
            return Err(ClaimError::Overflow);
        }
        validate_lifetime(self.issued, self.expiry)?;
        validate_files(&self.files)
    }

    /// Canonical domain-separated byte string covered by the actor `ML-DSA-65` signature.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ClaimError> {
        self.validate()?;
        let mut out = Vec::new();
        line(&mut out, REQUEST_DOMAIN_V2);
        field(&mut out, "room", ROOM_GENESIS);
        field(&mut out, "claim_id", &self.claim_id);
        field(&mut out, "actor_key_id", &self.actor_key_id);
        field(&mut out, "session", &self.session);
        field(&mut out, "nonce", &self.nonce);
        field(&mut out, "pr", self.pr.label());
        field(&mut out, "files", &self.files.len().to_string());
        for file in &self.files {
            line(&mut out, file);
        }
        field(
            &mut out,
            "expected_revision",
            &self.expected_revision.to_string(),
        );
        field(&mut out, "issued", &self.issued.to_string());
        field(&mut out, "expiry", &self.expiry.to_string());
        Ok(out)
    }

    pub fn sign(self, actor_seed: &MlDsa65Seed) -> Result<SignedClaimRequestV2, ClaimError> {
        self.validate()?;
        let actor_pk = actor_seed.verifying_key();
        require_key_id(&self.actor_key_id, &actor_pk, ClaimError::Identity)?;
        let preimage = self.canonical_bytes()?;
        let sig = actor_seed
            .sign_raw(&preimage)
            .map_err(|_| ClaimError::Signature)?;
        let signed = SignedClaimRequestV2 {
            request: self,
            signature_mldsa65_b64url: sig.to_b64url(),
        };
        let encoded = serde_json::to_vec(&signed).map_err(|_| ClaimError::Malformed)?;
        if encoded.len() > MAX_JSON_BYTES_V2 {
            return Err(ClaimError::InputTooLarge);
        }
        Ok(signed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedClaimRequestV2 {
    pub request: ClaimRequestUnsignedV2,
    pub signature_mldsa65_b64url: String,
}

impl SignedClaimRequestV2 {
    /// Canonical signed body hashed into `ClaimReceiptUnsignedV2::request_sha256`.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ClaimError> {
        let mut out = self.request.canonical_bytes()?;
        validate_mldsa65_sig_b64url(&self.signature_mldsa65_b64url)?;
        field(
            &mut out,
            "signature_mldsa65_b64url",
            &self.signature_mldsa65_b64url,
        );
        Ok(out)
    }

    pub fn request_sha256(&self) -> Result<[u8; 32], ClaimError> {
        Ok(sha256(&self.canonical_bytes()?))
    }

    pub fn request_sha256_hex(&self) -> Result<String, ClaimError> {
        Ok(encode_hex(&self.request_sha256()?))
    }

    pub fn same_canonical_body(&self, other: &Self) -> Result<bool, ClaimError> {
        Ok(bool::from(
            self.canonical_bytes()?
                .as_slice()
                .ct_eq(other.canonical_bytes()?.as_slice()),
        ))
    }

    pub fn verify_actor(&self, actor: &MlDsa65PublicKey) -> Result<(), ClaimError> {
        self.request.validate()?;
        require_key_id(&self.request.actor_key_id, actor, ClaimError::Identity)?;
        let sig = MlDsa65Signature::from_b64url(&self.signature_mldsa65_b64url)
            .map_err(|_| ClaimError::Signature)?;
        let preimage = self.request.canonical_bytes()?;
        actor
            .verify_raw(&preimage, &sig)
            .map_err(|_| ClaimError::Signature)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimReceiptUnsignedV2 {
    pub claim_id: String,
    pub actor_key_id: String,
    pub session: String,
    pub pr: Pr,
    pub files: Vec<String>,
    pub revision: u64,
    pub issued: u64,
    pub expiry: u64,
    pub request_sha256: String,
    /// Lowercase 64-char hex `chinwag_pqc::key_id_v1("ml-dsa-65", coordinator_pubkey)`.
    pub coordinator_key_id: String,
    /// Authenticated disposition bound under the coordinator's ML-DSA-65 signature (closes security finding M-7).
    pub disposition: ReportedDispositionV2,
}

impl ClaimReceiptUnsignedV2 {
    pub fn validate(&self) -> Result<(), ClaimError> {
        decode_hex_exact::<32>(&self.claim_id)?;
        decode_hex_exact::<32>(&self.actor_key_id)?;
        decode_hex_exact::<32>(&self.session)?;
        decode_hex_exact::<32>(&self.request_sha256)?;
        decode_hex_exact::<32>(&self.coordinator_key_id)?;
        if self.revision == 0 {
            return Err(ClaimError::Revision);
        }
        if self.revision > MAX_SAFE_UNIX {
            return Err(ClaimError::Overflow);
        }
        validate_lifetime(self.issued, self.expiry)?;
        validate_files(&self.files)
    }

    /// Canonical domain-separated byte string covered by the coordinator `ML-DSA-65` signature.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ClaimError> {
        self.validate()?;
        let mut out = Vec::new();
        line(&mut out, RECEIPT_DOMAIN_V2);
        field(&mut out, "room", ROOM_GENESIS);
        field(&mut out, "claim_id", &self.claim_id);
        field(&mut out, "actor_key_id", &self.actor_key_id);
        field(&mut out, "session", &self.session);
        field(&mut out, "pr", self.pr.label());
        field(&mut out, "files", &self.files.len().to_string());
        for file in &self.files {
            line(&mut out, file);
        }
        field(&mut out, "revision", &self.revision.to_string());
        field(&mut out, "issued", &self.issued.to_string());
        field(&mut out, "expiry", &self.expiry.to_string());
        field(&mut out, "request_sha256", &self.request_sha256);
        field(&mut out, "coordinator_key_id", &self.coordinator_key_id);
        field(&mut out, "disposition", self.disposition.label());
        Ok(out)
    }

    pub fn sign(self, coordinator_seed: &MlDsa65Seed) -> Result<SignedClaimReceiptV2, ClaimError> {
        self.validate()?;
        let coord_pk = coordinator_seed.verifying_key();
        require_key_id(&self.coordinator_key_id, &coord_pk, ClaimError::Pin)?;
        let preimage = self.canonical_bytes()?;
        let sig = coordinator_seed
            .sign_raw(&preimage)
            .map_err(|_| ClaimError::Signature)?;
        let signed = SignedClaimReceiptV2 {
            receipt: self,
            signature_mldsa65_b64url: sig.to_b64url(),
        };
        let encoded = serde_json::to_vec(&signed).map_err(|_| ClaimError::Malformed)?;
        if encoded.len() > MAX_JSON_BYTES_V2 {
            return Err(ClaimError::InputTooLarge);
        }
        Ok(signed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedClaimReceiptV2 {
    pub receipt: ClaimReceiptUnsignedV2,
    pub signature_mldsa65_b64url: String,
}

impl SignedClaimReceiptV2 {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ClaimError> {
        let mut out = self.receipt.canonical_bytes()?;
        validate_mldsa65_sig_b64url(&self.signature_mldsa65_b64url)?;
        field(
            &mut out,
            "signature_mldsa65_b64url",
            &self.signature_mldsa65_b64url,
        );
        Ok(out)
    }

    pub fn verify_coordinator(&self, coordinator: &MlDsa65PublicKey) -> Result<(), ClaimError> {
        self.receipt.validate()?;
        require_key_id(
            &self.receipt.coordinator_key_id,
            coordinator,
            ClaimError::Pin,
        )?;
        let sig = MlDsa65Signature::from_b64url(&self.signature_mldsa65_b64url)
            .map_err(|_| ClaimError::Signature)?;
        let preimage = self.receipt.canonical_bytes()?;
        coordinator
            .verify_raw(&preimage, &sig)
            .map_err(|_| ClaimError::Signature)
    }

    pub fn verify_binding(
        &self,
        request: &SignedClaimRequestV2,
        actor: &MlDsa65PublicKey,
        coordinator: &MlDsa65PublicKey,
    ) -> Result<(), ClaimError> {
        request.verify_actor(actor)?;
        self.verify_coordinator(coordinator)?;
        let req = &request.request;
        let got = &self.receipt;
        if req.claim_id != got.claim_id
            || req.actor_key_id != got.actor_key_id
            || req.session != got.session
            || req.pr != got.pr
            || req.files != got.files
            || req.issued != got.issued
            || req.expiry != got.expiry
        {
            return Err(ClaimError::Mismatch);
        }
        let digest = decode_hex_exact::<32>(&got.request_sha256)?;
        if !bool::from(request.request_sha256()?.ct_eq(&digest)) {
            return Err(ClaimError::Mismatch);
        }
        revisions_match(req.expected_revision, got.revision)
    }
}

pub fn parse_signed_request_v2(bytes: &[u8]) -> Result<SignedClaimRequestV2, ClaimError> {
    if bytes.len() > MAX_JSON_BYTES_V2 {
        return Err(ClaimError::InputTooLarge);
    }
    let parsed: SignedClaimRequestV2 =
        serde_json::from_slice(bytes).map_err(|_| ClaimError::Malformed)?;
    parsed.request.validate()?;
    validate_mldsa65_sig_b64url(&parsed.signature_mldsa65_b64url)?;
    Ok(parsed)
}

pub fn parse_signed_receipt_v2(bytes: &[u8]) -> Result<SignedClaimReceiptV2, ClaimError> {
    if bytes.len() > MAX_JSON_BYTES_V2 {
        return Err(ClaimError::InputTooLarge);
    }
    let parsed: SignedClaimReceiptV2 =
        serde_json::from_slice(bytes).map_err(|_| ClaimError::Malformed)?;
    parsed.receipt.validate()?;
    validate_mldsa65_sig_b64url(&parsed.signature_mldsa65_b64url)?;
    Ok(parsed)
}

/// One exact wire serialization of a v2 signed claim request (`<= 16 KiB` raw / `<= 21,846 B` b64url).
#[derive(Clone, Debug)]
pub struct PreparedClaimV2 {
    signed: SignedClaimRequestV2,
    request_json: String,
    request_sha256: [u8; 32],
    wire_sha256: [u8; 32],
}

impl PreparedClaimV2 {
    pub fn from_signed(
        signed: SignedClaimRequestV2,
        actor: &MlDsa65PublicKey,
    ) -> Result<Self, ClaimError> {
        signed.verify_actor(actor)?;
        let request_sha256 = signed.request_sha256()?;
        let request_json = serde_json::to_string(&signed).map_err(|_| ClaimError::Malformed)?;
        if request_json.len() > MAX_JSON_BYTES_V2 {
            return Err(ClaimError::InputTooLarge);
        }
        Ok(Self {
            signed,
            wire_sha256: sha256(request_json.as_bytes()),
            request_json,
            request_sha256,
        })
    }

    pub fn from_request_json_exact(
        bytes: &[u8],
        actor: &MlDsa65PublicKey,
    ) -> Result<Self, ClaimError> {
        if bytes.len() > MAX_JSON_BYTES_V2 {
            return Err(ClaimError::InputTooLarge);
        }
        let request_json = std::str::from_utf8(bytes).map_err(|_| ClaimError::Malformed)?;
        let signed = parse_signed_request_v2(bytes)?;
        signed.verify_actor(actor)?;
        let request_sha256 = signed.request_sha256()?;
        Ok(Self {
            signed,
            request_json: request_json.to_owned(),
            request_sha256,
            wire_sha256: sha256(bytes),
        })
    }

    pub fn request_json(&self) -> &str {
        &self.request_json
    }

    pub fn request_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.request_json.as_bytes())
    }

    pub fn signed(&self) -> &SignedClaimRequestV2 {
        &self.signed
    }

    pub fn request_sha256(&self) -> &[u8; 32] {
        &self.request_sha256
    }

    pub fn wire_sha256(&self) -> &[u8; 32] {
        &self.wire_sha256
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportedDispositionV2 {
    FreshlyStored,
    OutcomeResolution,
}

impl ReportedDispositionV2 {
    pub fn label(self) -> &'static str {
        match self {
            Self::FreshlyStored => "freshly_stored",
            Self::OutcomeResolution => "outcome_resolution",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyEnvelopeV2 {
    pub schema: String,
    pub disposition: ReportedDispositionV2,
    /// Canonical unpadded `base64url` encoding of the exact raw `<= 16 KiB` signed receipt JSON.
    pub receipt_b64url: String,
}

pub fn encode_claim_reply_v2(
    disposition: ReportedDispositionV2,
    receipt_json_bytes: &[u8],
) -> Result<Vec<u8>, ClaimError> {
    if receipt_json_bytes.len() > MAX_JSON_BYTES_V2 {
        return Err(ClaimError::InputTooLarge);
    }
    let _ = parse_signed_receipt_v2(receipt_json_bytes)?;
    let receipt_b64url = URL_SAFE_NO_PAD.encode(receipt_json_bytes);
    if receipt_b64url.len() > MAX_ENCODED_CLAIM_B64URL_BYTES {
        return Err(ClaimError::InputTooLarge);
    }
    let env = ReplyEnvelopeV2 {
        schema: REPLY_SCHEMA_V2.to_owned(),
        disposition,
        receipt_b64url,
    };
    let wire = serde_json::to_vec(&env).map_err(|_| ClaimError::Malformed)?;
    if wire.len() > MAX_REPLY_BODY_BYTES_V2 {
        return Err(ClaimError::InputTooLarge);
    }
    Ok(wire)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AuthenticatedReplyV2 {
    receipt_json: String,
    receipt: SignedClaimReceiptV2,
    receipt_json_sha256: [u8; 32],
}

/// Historical binding-only reply (`v2` ML-DSA-65). Cannot be promoted to `FreshReplyV2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalReplyV2 {
    inner: AuthenticatedReplyV2,
}

impl HistoricalReplyV2 {
    pub fn receipt_json(&self) -> &str {
        &self.inner.receipt_json
    }

    pub fn receipt(&self) -> &SignedClaimReceiptV2 {
        &self.inner.receipt
    }

    pub fn receipt_json_sha256(&self) -> &[u8; 32] {
        &self.inner.receipt_json_sha256
    }
}

/// Freshly stored classification (`v2` ML-DSA-65). `check_current` is not a write permit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreshReplyV2 {
    inner: AuthenticatedReplyV2,
}

impl FreshReplyV2 {
    pub fn receipt_json(&self) -> &str {
        &self.inner.receipt_json
    }

    pub fn receipt(&self) -> &SignedClaimReceiptV2 {
        &self.inner.receipt
    }

    pub fn receipt_json_sha256(&self) -> &[u8; 32] {
        &self.inner.receipt_json_sha256
    }

    pub fn check_current(
        &self,
        policy: &ClaimPolicy,
        now: u64,
        watermark: u64,
        current_session: &str,
    ) -> Result<(), ClaimError> {
        ObservedTime::at(watermark)?.observe(now)?;
        let receipt = &self.inner.receipt.receipt;
        if now < receipt.issued || now >= receipt.expiry {
            return Err(ClaimError::Ttl);
        }
        if current_session != receipt.session {
            return Err(ClaimError::Mismatch);
        }
        policy.authorize(receipt.pr, &receipt.files)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedClaimReplyV2 {
    Historical(HistoricalReplyV2),
    FreshlyStored(FreshReplyV2),
}

pub fn parse_claim_reply_v2(
    body: &[u8],
    expected: &SignedClaimRequestV2,
    actor: &MlDsa65PublicKey,
    coordinator: &MlDsa65PublicKey,
) -> Result<ParsedClaimReplyV2, ClaimError> {
    if body.len() > MAX_REPLY_BODY_BYTES_V2 {
        return Err(ClaimError::InputTooLarge);
    }
    let envelope: ReplyEnvelopeV2 =
        serde_json::from_slice(body).map_err(|_| ClaimError::Malformed)?;
    if envelope.schema != REPLY_SCHEMA_V2 {
        return Err(ClaimError::Malformed);
    }
    if envelope.receipt_b64url.len() > MAX_ENCODED_CLAIM_B64URL_BYTES {
        return Err(ClaimError::InputTooLarge);
    }
    let receipt_bytes = decode_b64url_canonical(&envelope.receipt_b64url)?;
    if receipt_bytes.len() > MAX_JSON_BYTES_V2 {
        return Err(ClaimError::InputTooLarge);
    }
    let receipt_json = String::from_utf8(receipt_bytes).map_err(|_| ClaimError::Malformed)?;
    let receipt = parse_signed_receipt_v2(receipt_json.as_bytes())?;
    receipt.verify_binding(expected, actor, coordinator)?;
    // Security M-7: envelope disposition MUST equal the coordinator-signed receipt disposition!
    if envelope.disposition != receipt.receipt.disposition {
        return Err(ClaimError::Signature);
    }
    let inner = AuthenticatedReplyV2 {
        receipt_json_sha256: sha256(receipt_json.as_bytes()),
        receipt,
        receipt_json,
    };
    Ok(match envelope.disposition {
        ReportedDispositionV2::OutcomeResolution => {
            ParsedClaimReplyV2::Historical(HistoricalReplyV2 { inner })
        }
        ReportedDispositionV2::FreshlyStored => {
            ParsedClaimReplyV2::FreshlyStored(FreshReplyV2 { inner })
        }
    })
}

pub fn decode_b64url_canonical(encoded: &str) -> Result<Vec<u8>, ClaimError> {
    if encoded.contains('=') || encoded.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(ClaimError::Noncanonical);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ClaimError::Noncanonical)?;
    if URL_SAFE_NO_PAD.encode(&decoded) != encoded {
        return Err(ClaimError::Noncanonical);
    }
    Ok(decoded)
}

fn validate_mldsa65_sig_b64url(text: &str) -> Result<(), ClaimError> {
    if text.len() != ML_DSA_65_SIG_B64URL_LEN {
        return Err(ClaimError::Noncanonical);
    }
    MlDsa65Signature::from_b64url(text)
        .map(|_| ())
        .map_err(|_| ClaimError::Noncanonical)
}

fn require_key_id(
    hex_id: &str,
    key: &MlDsa65PublicKey,
    mismatch: ClaimError,
) -> Result<(), ClaimError> {
    let raw = decode_hex_exact::<32>(hex_id)?;
    let expected = key.key_id();
    if !bool::from(raw.ct_eq(&expected)) {
        return Err(mismatch);
    }
    Ok(())
}

/// Issue a `SignedClaimReceiptV2` for a verified `SignedClaimRequestV2`.
pub fn issue_receipt_v2(
    request: &SignedClaimRequestV2,
    coordinator_seed: &MlDsa65Seed,
    disposition: ReportedDispositionV2,
) -> Result<SignedClaimReceiptV2, ClaimError> {
    let coord_pk = coordinator_seed.verifying_key();
    ClaimReceiptUnsignedV2 {
        claim_id: request.request.claim_id.clone(),
        actor_key_id: request.request.actor_key_id.clone(),
        session: request.request.session.clone(),
        pr: request.request.pr,
        files: request.request.files.clone(),
        revision: receipt_revision_for(request.request.expected_revision)?,
        issued: request.request.issued,
        expiry: request.request.expiry,
        request_sha256: request.request_sha256_hex()?,
        coordinator_key_id: encode_hex(&coord_pk.key_id()),
        disposition,
    }
    .sign(coordinator_seed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_PATH_BYTES;

    fn max_32_long_paths() -> Vec<String> {
        let mut paths = Vec::with_capacity(32);
        for i in 0..32 {
            let prefix = format!("crates/chinwag-claim/src/deep/subdir_{i:02}/");
            let suffix = ".rs";
            let fill = MAX_PATH_BYTES - prefix.len() - suffix.len();
            let path = format!("{prefix}{}{suffix}", "a".repeat(fill));
            assert_eq!(path.len(), MAX_PATH_BYTES);
            paths.push(path);
        }
        paths
    }

    #[test]
    fn check_08_mldsa65_32_max_length_paths_roundtrip_and_exact_bounds() {
        let actor_seed = MlDsa65Seed::from_bytes([0x17u8; 32]).unwrap();
        let coord_seed = MlDsa65Seed::from_bytes([0x29u8; 32]).unwrap();
        let other_seed = MlDsa65Seed::from_bytes([0x3bu8; 32]).unwrap();

        let actor_pk = actor_seed.verifying_key();
        let coord_pk = coord_seed.verifying_key();
        let files = max_32_long_paths();

        let mut policy = ClaimPolicy::default();
        for f in &files {
            policy.allow(Pr::Pr01, f).unwrap();
        }

        let req = ClaimRequestUnsignedV2 {
            claim_id: encode_hex(&[0x11; 32]),
            actor_key_id: encode_hex(&actor_pk.key_id()),
            session: encode_hex(&[0x22; 32]),
            nonce: encode_hex(&[0x33; 32]),
            pr: Pr::Pr01,
            files: files.clone(),
            expected_revision: 0,
            issued: 1_798_000_000,
            expiry: 1_798_000_120,
        };
        let signed = req.sign(&actor_seed).unwrap();
        let prepared = PreparedClaimV2::from_signed(signed.clone(), &actor_pk).unwrap();
        assert!(prepared.request_json().len() <= MAX_JSON_BYTES_V2);
        assert!(prepared.request_b64url().len() <= MAX_ENCODED_CLAIM_B64URL_BYTES);

        let receipt =
            issue_receipt_v2(&signed, &coord_seed, ReportedDispositionV2::FreshlyStored).unwrap();
        let receipt_json = serde_json::to_vec(&receipt).unwrap();
        assert!(receipt_json.len() <= MAX_JSON_BYTES_V2);

        let reply_wire =
            encode_claim_reply_v2(ReportedDispositionV2::FreshlyStored, &receipt_json).unwrap();
        assert!(reply_wire.len() <= MAX_REPLY_BODY_BYTES_V2);
        let reply_b64 = URL_SAFE_NO_PAD.encode(&reply_wire);
        assert!(reply_b64.len() <= MAX_ENCODED_REPLY_B64URL_BYTES);

        // ALISTAIR M-7: on-path promotion of Historical -> FreshlyStored MUST fail closed!
        let hist_receipt = issue_receipt_v2(
            &signed,
            &coord_seed,
            ReportedDispositionV2::OutcomeResolution,
        )
        .unwrap();
        let hist_json = serde_json::to_vec(&hist_receipt).unwrap();
        let forged_promotion =
            encode_claim_reply_v2(ReportedDispositionV2::FreshlyStored, &hist_json).unwrap();
        assert_eq!(
            parse_claim_reply_v2(&forged_promotion, &signed, &actor_pk, &coord_pk),
            Err(ClaimError::Signature)
        );

        let parsed = parse_claim_reply_v2(&reply_wire, &signed, &actor_pk, &coord_pk).unwrap();
        let ParsedClaimReplyV2::FreshlyStored(fresh) = parsed else {
            panic!("expected FreshlyStored");
        };
        assert_eq!(fresh.receipt_json().as_bytes(), receipt_json.as_slice());
        assert_eq!(fresh.receipt(), &receipt);
        fresh
            .check_current(
                &policy,
                1_798_000_060,
                1_798_000_000,
                &signed.request.session,
            )
            .unwrap();

        // Exact +1 byte boundary enforcement
        assert_eq!(
            parse_signed_request_v2(&vec![b' '; MAX_JSON_BYTES_V2 + 1]),
            Err(ClaimError::InputTooLarge)
        );
        assert_eq!(
            parse_signed_receipt_v2(&vec![b' '; MAX_JSON_BYTES_V2 + 1]),
            Err(ClaimError::InputTooLarge)
        );
        assert_eq!(
            parse_claim_reply_v2(
                &vec![b' '; MAX_REPLY_BODY_BYTES_V2 + 1],
                &signed,
                &actor_pk,
                &coord_pk
            ),
            Err(ClaimError::InputTooLarge)
        );

        // Tamper, wrong pin, wrong actor, and clock rollback all fail closed
        assert_eq!(
            parse_claim_reply_v2(&reply_wire, &signed, &actor_pk, &other_seed.verifying_key()),
            Err(ClaimError::Pin)
        );
        let mut tampered_req = signed.clone();
        let mut chars: Vec<char> = tampered_req.signature_mldsa65_b64url.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        tampered_req.signature_mldsa65_b64url = chars.into_iter().collect();
        assert_eq!(
            tampered_req.verify_actor(&actor_pk),
            Err(ClaimError::Signature)
        );
        assert_eq!(
            fresh.check_current(
                &policy,
                1_798_000_050,
                1_798_000_100,
                &signed.request.session
            ),
            Err(ClaimError::ClockRollback)
        );

        eprintln!(
            "CHECK_08_CLAIM_V2_SIZING request_json_bytes={} request_b64url_bytes={} receipt_json_bytes={} reply_wire_bytes={} reply_b64url_bytes={}",
            prepared.request_json().len(),
            prepared.request_b64url().len(),
            receipt_json.len(),
            reply_wire.len(),
            reply_b64.len()
        );
    }
}
