// Copyright 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Post-Quantum (`ML-DSA-65`) Zero-Source Slack Beat & Coordinator Dispatch Contract v2
//! (`CHWG-PQC-01` Wave 4C Check #17).
//!
//! Upgrades `K1` beat signatures, `K2` coordinator dispatch receipts, and `UninstallReceiptV2`
//! to NIST FIPS 204 `ML-DSA-65` (`mldsa65:<64-hex-key-id>` + unpadded base64url `4,412 B`
//! signature) over `BLAKE3(RFC8785CanonicalJson)`, preserving strict `<= 32,768 B`
//! (`MAX_SLACK_BEAT_BYTES`) wire limits, `#[serde(deny_unknown_fields)]`, zero-source/zero-diff
//! invariants, and Cloudflare Worker `< 5 KB` (`5,120 B`) env-var headroom for `32 B` seed
//! secrets and `2,603 B` base64url `ML-DSA-65` public keys.

#![forbid(unsafe_code)]

use crate::ContractError;
use crate::jcs::to_jcs_bytes;
use crate::signing::domain_separated_jcs_signing_input;
use crate::types::{
    ApprovedHttpsUrl, AuthorizationRef, BeatSourceV1, BlindEvidenceV1, CanonicalU64, Digest32,
    EventId, LedgerActionV1, MAX_SLACK_BEAT_BYTES, OpaqueOperationId, OpaqueOrgId, OpaqueRef,
    SceneProgressV1, SlackMetadataV1,
};
use chinwag_pqc::mldsa::{
    ML_DSA_65_PK_B64URL_LEN, ML_DSA_65_SIG_B64URL_LEN, MlDsa65PublicKey, MlDsa65Seed,
    MlDsa65Signature,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

pub const SCHEMA_VERSION_V2: u16 = 2;
pub const K1_BEAT_V2_DOMAIN: &[u8] = b"chinwag.slack.beat.v2.mldsa65\0";
pub const K2_DISPATCH_V2_DOMAIN: &[u8] = b"chinwag.slack.dispatch.v2.mldsa65\0";
pub const UNINSTALL_RECEIPT_V2_DOMAIN: &[u8] = b"chinwag.slack.uninstall.v2.mldsa65\0";
/// Cloudflare Workers single environment variable ceiling (`5 KiB` = `5,120 B`).
pub const CLOUDFLARE_WORKER_ENV_VAR_LIMIT_BYTES: usize = 5 * 1024;

/// `mldsa65:<64-lowercase-hex>` canonical key identifier from `SHA-256("chinwag-key-id/v1\0ml-dsa-65\0" || pk)`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa65KeyId([u8; 32]);

impl MlDsa65KeyId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn from_public_key(pk: &MlDsa65PublicKey) -> Self {
        Self(pk.key_id())
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn parse_prefixed(raw: &str) -> Result<Self, ContractError> {
        let hex_part = raw
            .strip_prefix("mldsa65:")
            .ok_or(ContractError::InvalidPublicKey)?;
        if hex_part.len() != 64
            || !hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ContractError::InvalidPublicKey);
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(hex_part, &mut out).map_err(|_| ContractError::InvalidPublicKey)?;
        Ok(Self(out))
    }

    #[must_use]
    pub fn to_prefixed_string(&self) -> String {
        format!("mldsa65:{}", hex::encode(self.0))
    }
}

impl std::fmt::Debug for MlDsa65KeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_prefixed_string())
    }
}

impl Serialize for MlDsa65KeyId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_prefixed_string())
    }
}

impl<'de> Deserialize<'de> for MlDsa65KeyId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse_prefixed(&s).map_err(serde::de::Error::custom)
    }
}

/// Unpadded base64url `ML-DSA-65` signature (`4,412` ASCII bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa65SigWire(String);

impl MlDsa65SigWire {
    pub fn from_signature(sig: &MlDsa65Signature) -> Self {
        Self(sig.to_b64url())
    }

    pub fn parse(raw: String) -> Result<Self, ContractError> {
        if raw.len() != ML_DSA_65_SIG_B64URL_LEN || raw.contains('=') {
            return Err(ContractError::InvalidSignature);
        }
        MlDsa65Signature::from_b64url(&raw).map_err(|_| ContractError::InvalidSignature)?;
        Ok(Self(raw))
    }

    pub fn decode(&self) -> Result<MlDsa65Signature, ContractError> {
        MlDsa65Signature::from_b64url(&self.0).map_err(|_| ContractError::InvalidSignature)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for MlDsa65SigWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlDsa65SigWire({} B)", self.0.len())
    }
}

impl Serialize for MlDsa65SigWire {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for MlDsa65SigWire {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(s).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlindSlackBeatV2 {
    pub schema_version: u16,
    pub event_id: EventId,
    pub org_id: OpaqueOrgId,
    pub operation_id: OpaqueOperationId,
    pub source: BeatSourceV1,
    pub source_sequence: CanonicalU64,
    pub attempt: u32,
    pub occurred_at_ms: CanonicalU64,
    pub progress: SceneProgressV1,
    pub evidence: BlindEvidenceV1,
    pub metadata: SlackMetadataV1,
    pub authorization_ref: AuthorizationRef,
    pub k1_key_id: MlDsa65KeyId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBlindSlackBeatV2 {
    pub beat: BlindSlackBeatV2,
    pub k1_signature: MlDsa65SigWire,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoordinatorDispatchReceiptBodyV2 {
    pub schema_version: u16,
    pub dispatch_id: OpaqueRef,
    pub beat_digest: Digest32,
    pub org_id: OpaqueOrgId,
    pub event_id: EventId,
    pub coordinator_sequence: CanonicalU64,
    pub ledger_receipt_ref: OpaqueRef,
    pub ledger_action: LedgerActionV1,
    pub credits_charged: CanonicalU64,
    pub remaining_credits: CanonicalU64,
    pub authorization_epoch: CanonicalU64,
    pub destination_binding_ref: OpaqueRef,
    pub dispatch_audience: ApprovedHttpsUrl,
    pub dispatched_at_ms: CanonicalU64,
    pub k2_key_id: MlDsa65KeyId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSlackDispatchEnvelopeV2 {
    pub signed_beat: SignedBlindSlackBeatV2,
    pub coordinator_receipt: CoordinatorDispatchReceiptBodyV2,
    pub k2_signature: MlDsa65SigWire,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UninstallReceiptBodyV2 {
    pub schema_version: u16,
    pub receipt_id: OpaqueRef,
    pub org_id: OpaqueOrgId,
    pub slack_team_id: OpaqueRef,
    pub authorization_epoch: CanonicalU64,
    pub revoked_at_ms: CanonicalU64,
    pub k2_key_id: MlDsa65KeyId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedUninstallReceiptV2 {
    pub body: UninstallReceiptBodyV2,
    pub k2_signature: MlDsa65SigWire,
}

/// Explicit pinned `ML-DSA-65` key policy for Slack Contract v2 (`fail-closed` when key missing).
#[derive(Clone, Debug)]
pub struct VerificationPolicyV2 {
    pub max_payload_bytes: usize,
    pub allowed_dispatch_hosts: Vec<String>,
    pub trusted_k1_keys: BTreeMap<MlDsa65KeyId, MlDsa65PublicKey>,
    pub trusted_k2_keys: BTreeMap<MlDsa65KeyId, MlDsa65PublicKey>,
}

impl Default for VerificationPolicyV2 {
    fn default() -> Self {
        Self {
            max_payload_bytes: MAX_SLACK_BEAT_BYTES,
            allowed_dispatch_hosts: vec![
                "slack.chinwag.sh".to_owned(),
                "chinwag.sh".to_owned(),
                "docs.chinwag.sh".to_owned(),
            ],
            trusted_k1_keys: BTreeMap::new(),
            trusted_k2_keys: BTreeMap::new(),
        }
    }
}

impl VerificationPolicyV2 {
    pub fn enroll_k1(&mut self, pk: MlDsa65PublicKey) -> MlDsa65KeyId {
        let kid = MlDsa65KeyId::from_public_key(&pk);
        self.trusted_k1_keys.insert(kid.clone(), pk);
        kid
    }

    pub fn enroll_k2(&mut self, pk: MlDsa65PublicKey) -> MlDsa65KeyId {
        let kid = MlDsa65KeyId::from_public_key(&pk);
        self.trusted_k2_keys.insert(kid.clone(), pk);
        kid
    }
}

pub fn sign_blind_slack_beat_v2(
    k1_seed: &MlDsa65Seed,
    beat: BlindSlackBeatV2,
) -> Result<(Digest32, SignedBlindSlackBeatV2), ContractError> {
    if beat.schema_version != SCHEMA_VERSION_V2 {
        return Err(ContractError::UnsupportedSchemaVersion(beat.schema_version));
    }
    if beat.evidence.plaintext_source_bytes != 0 {
        return Err(ContractError::NonZeroPlaintextBytes);
    }
    let expected_kid = MlDsa65KeyId::from_public_key(&k1_seed.verifying_key());
    if !bool::from(beat.k1_key_id.as_bytes().ct_eq(expected_kid.as_bytes())) {
        return Err(ContractError::SignerKeyMismatch);
    }
    let (digest, signing_input) = domain_separated_jcs_signing_input(K1_BEAT_V2_DOMAIN, &beat)?;
    let sig = k1_seed
        .sign_raw(&signing_input)
        .map_err(|_| ContractError::SignatureVerificationFailed)?;
    let signed = SignedBlindSlackBeatV2 {
        beat,
        k1_signature: MlDsa65SigWire::from_signature(&sig),
    };
    let encoded = to_jcs_bytes(&signed)?;
    if encoded.len() > MAX_SLACK_BEAT_BYTES {
        return Err(ContractError::PayloadTooLarge(encoded.len()));
    }
    Ok((digest, signed))
}

pub fn verify_signed_blind_slack_beat_v2(
    signed: &SignedBlindSlackBeatV2,
    policy: &VerificationPolicyV2,
) -> Result<Digest32, ContractError> {
    if signed.beat.schema_version != SCHEMA_VERSION_V2 {
        return Err(ContractError::UnsupportedSchemaVersion(
            signed.beat.schema_version,
        ));
    }
    if signed.beat.evidence.plaintext_source_bytes != 0 {
        return Err(ContractError::NonZeroPlaintextBytes);
    }
    let pk = policy
        .trusted_k1_keys
        .get(&signed.beat.k1_key_id)
        .ok_or(ContractError::UntrustedSignerKey)?;
    let (digest, signing_input) =
        domain_separated_jcs_signing_input(K1_BEAT_V2_DOMAIN, &signed.beat)?;
    let sig = signed.k1_signature.decode()?;
    pk.verify_raw(&signing_input, &sig)
        .map_err(|_| ContractError::SignatureVerificationFailed)?;
    Ok(digest)
}

pub fn sign_coordinator_dispatch_envelope_v2(
    k2_seed: &MlDsa65Seed,
    signed_beat: SignedBlindSlackBeatV2,
    receipt: CoordinatorDispatchReceiptBodyV2,
    policy: &VerificationPolicyV2,
) -> Result<SignedSlackDispatchEnvelopeV2, ContractError> {
    if receipt.schema_version != SCHEMA_VERSION_V2 {
        return Err(ContractError::UnsupportedSchemaVersion(
            receipt.schema_version,
        ));
    }
    let beat_digest = verify_signed_blind_slack_beat_v2(&signed_beat, policy)?;
    if !bool::from(receipt.beat_digest.as_bytes().ct_eq(beat_digest.as_bytes())) {
        return Err(ContractError::ReceiptBeatDigestMismatch);
    }
    if receipt.org_id != signed_beat.beat.org_id || receipt.event_id != signed_beat.beat.event_id {
        return Err(ContractError::ReceiptIdentityMismatch);
    }
    if !policy
        .allowed_dispatch_hosts
        .iter()
        .any(|h| receipt.dispatch_audience.host().as_deref() == Some(h.as_str()))
    {
        return Err(ContractError::DisallowedDispatchAudience);
    }
    let expected_kid = MlDsa65KeyId::from_public_key(&k2_seed.verifying_key());
    if !bool::from(receipt.k2_key_id.as_bytes().ct_eq(expected_kid.as_bytes())) {
        return Err(ContractError::SignerKeyMismatch);
    }
    let (_receipt_digest, signing_input) =
        domain_separated_jcs_signing_input(K2_DISPATCH_V2_DOMAIN, &receipt)?;
    let sig = k2_seed
        .sign_raw(&signing_input)
        .map_err(|_| ContractError::SignatureVerificationFailed)?;
    let envelope = SignedSlackDispatchEnvelopeV2 {
        signed_beat,
        coordinator_receipt: receipt,
        k2_signature: MlDsa65SigWire::from_signature(&sig),
    };
    let encoded = to_jcs_bytes(&envelope)?;
    if encoded.len() > policy.max_payload_bytes || encoded.len() > MAX_SLACK_BEAT_BYTES {
        return Err(ContractError::PayloadTooLarge(encoded.len()));
    }
    Ok(envelope)
}

pub fn decode_and_verify_dispatch_envelope_v2_bytes(
    bytes: &[u8],
    policy: &VerificationPolicyV2,
) -> Result<(SignedSlackDispatchEnvelopeV2, Digest32), ContractError> {
    let limit = policy.max_payload_bytes.min(MAX_SLACK_BEAT_BYTES);
    if bytes.len() > limit {
        return Err(ContractError::PayloadTooLarge(bytes.len()));
    }
    let envelope: SignedSlackDispatchEnvelopeV2 =
        serde_json::from_slice(bytes).map_err(|_| ContractError::SchemaRejected)?;
    let beat_digest = verify_signed_blind_slack_beat_v2(&envelope.signed_beat, policy)?;
    let r = &envelope.coordinator_receipt;
    if r.schema_version != SCHEMA_VERSION_V2 {
        return Err(ContractError::UnsupportedSchemaVersion(r.schema_version));
    }
    if !bool::from(r.beat_digest.as_bytes().ct_eq(beat_digest.as_bytes())) {
        return Err(ContractError::ReceiptBeatDigestMismatch);
    }
    if r.org_id != envelope.signed_beat.beat.org_id
        || r.event_id != envelope.signed_beat.beat.event_id
    {
        return Err(ContractError::ReceiptIdentityMismatch);
    }
    if !policy
        .allowed_dispatch_hosts
        .iter()
        .any(|h| r.dispatch_audience.host().as_deref() == Some(h.as_str()))
    {
        return Err(ContractError::DisallowedDispatchAudience);
    }
    let pk = policy
        .trusted_k2_keys
        .get(&r.k2_key_id)
        .ok_or(ContractError::UntrustedSignerKey)?;
    let (_receipt_digest, signing_input) =
        domain_separated_jcs_signing_input(K2_DISPATCH_V2_DOMAIN, r)?;
    let sig = envelope.k2_signature.decode()?;
    pk.verify_raw(&signing_input, &sig)
        .map_err(|_| ContractError::SignatureVerificationFailed)?;
    Ok((envelope, beat_digest))
}

pub fn sign_uninstall_receipt_v2(
    k2_seed: &MlDsa65Seed,
    body: UninstallReceiptBodyV2,
) -> Result<SignedUninstallReceiptV2, ContractError> {
    if body.schema_version != SCHEMA_VERSION_V2 {
        return Err(ContractError::UnsupportedSchemaVersion(body.schema_version));
    }
    let expected_kid = MlDsa65KeyId::from_public_key(&k2_seed.verifying_key());
    if !bool::from(body.k2_key_id.as_bytes().ct_eq(expected_kid.as_bytes())) {
        return Err(ContractError::SignerKeyMismatch);
    }
    let (_d, signing_input) =
        domain_separated_jcs_signing_input(UNINSTALL_RECEIPT_V2_DOMAIN, &body)?;
    let sig = k2_seed
        .sign_raw(&signing_input)
        .map_err(|_| ContractError::SignatureVerificationFailed)?;
    Ok(SignedUninstallReceiptV2 {
        body,
        k2_signature: MlDsa65SigWire::from_signature(&sig),
    })
}

pub fn verify_uninstall_receipt_v2(
    receipt: &SignedUninstallReceiptV2,
    policy: &VerificationPolicyV2,
) -> Result<(), ContractError> {
    if receipt.body.schema_version != SCHEMA_VERSION_V2 {
        return Err(ContractError::UnsupportedSchemaVersion(
            receipt.body.schema_version,
        ));
    }
    let pk = policy
        .trusted_k2_keys
        .get(&receipt.body.k2_key_id)
        .ok_or(ContractError::UntrustedSignerKey)?;
    let (_d, signing_input) =
        domain_separated_jcs_signing_input(UNINSTALL_RECEIPT_V2_DOMAIN, &receipt.body)?;
    let sig = receipt.k2_signature.decode()?;
    pk.verify_raw(&signing_input, &sig)
        .map_err(|_| ContractError::SignatureVerificationFailed)
}

/// Checks Cloudflare Worker `< 5 KB` (`5,120 B`) single env-var headroom for `ML-DSA-65`
/// base64url public keys (`2,603 B`) and 32-byte seed secrets (`43 B`).
pub fn verify_cloudflare_5kb_env_headroom() -> (usize, usize) {
    const {
        assert!(ML_DSA_65_PK_B64URL_LEN < CLOUDFLARE_WORKER_ENV_VAR_LIMIT_BYTES);
    }
    let seed_b64url_len = 43usize;
    assert!(seed_b64url_len < CLOUDFLARE_WORKER_ENV_VAR_LIMIT_BYTES);
    (seed_b64url_len, ML_DSA_65_PK_B64URL_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        BlindSummaryV1, CiProviderV1, CiRemediationStepV1, HpkeSuiteV1, QueueStatusV1,
    };

    fn sample_beat_v2(k1_kid: MlDsa65KeyId) -> BlindSlackBeatV2 {
        BlindSlackBeatV2 {
            schema_version: SCHEMA_VERSION_V2,
            event_id: EventId::parse("ev_01JCHINWAG_PQC_17").unwrap(),
            org_id: OpaqueOrgId::parse("org_01JCHINWAG_PQC_ORG").unwrap(),
            operation_id: OpaqueOperationId::parse("op_ci_pqc_17").unwrap(),
            source: BeatSourceV1::Ci {
                provider: CiProviderV1::GithubActions,
                runner_lease_ref: OpaqueRef::parse("lease_pqc_17").unwrap(),
                run_ref: OpaqueRef::parse("run_pqc_17").unwrap(),
                shard_ref: Some(OpaqueRef::parse("shard_01").unwrap()),
            },
            source_sequence: CanonicalU64::new(17),
            attempt: 1,
            occurred_at_ms: CanonicalU64::new(1_798_000_017_000),
            progress: SceneProgressV1::CiRemediation {
                step: CiRemediationStepV1::Passed,
            },
            evidence: BlindEvidenceV1 {
                cwcard_digest: Digest32::from_bytes(*blake3::hash(b"cwcard_pqc_17").as_bytes()),
                hpke_suite: HpkeSuiteV1::X25519MlKem768HkdfSha256ChaCha20Poly1305,
                sealed_locator_ref: Some(OpaqueRef::parse("obj_cwcard_pqc_17").unwrap()),
                policy_gate_id: Some(OpaqueRef::parse("WP-17").unwrap()),
                tombstone_id: None,
                ed25519_attestation_count: 0,
                plaintext_source_bytes: 0,
            },
            metadata: SlackMetadataV1::StrictZk {
                summary: BlindSummaryV1 {
                    queue_status: QueueStatusV1::TerminalGreen,
                    specs_passed: 99,
                    specs_total: 99,
                    gates_passed: 6,
                    gates_total: 6,
                    loc_added: 12,
                    loc_removed: 4,
                    command_exit_code: Some(0),
                    duration_ms: CanonicalU64::new(12_345),
                    est_minutes_saved: 15,
                    credits_charged: CanonicalU64::new(50),
                    credit_receipt_ref: Some(OpaqueRef::parse("lrcpt_pqc_17").unwrap()),
                },
            },
            authorization_ref: AuthorizationRef::parse("auth_bind_pqc_17").unwrap(),
            k1_key_id: k1_kid,
        }
    }

    #[test]
    fn check_17_slack_contract_v2_k1_k2_mldsa65_32kib_and_cf_5kb_headroom() {
        let (seed_len, pk_len) = verify_cloudflare_5kb_env_headroom();
        assert_eq!(seed_len, 43);
        assert_eq!(pk_len, 2_603);

        let k1 = MlDsa65Seed::from_bytes([0x17; 32]).unwrap();
        let k2 = MlDsa65Seed::from_bytes([0x27; 32]).unwrap();
        let mut policy = VerificationPolicyV2::default();
        let k1_kid = policy.enroll_k1(k1.verifying_key());
        let k2_kid = policy.enroll_k2(k2.verifying_key());

        let beat = sample_beat_v2(k1_kid);
        let (beat_digest, signed_beat) = sign_blind_slack_beat_v2(&k1, beat).unwrap();
        let receipt = CoordinatorDispatchReceiptBodyV2 {
            schema_version: SCHEMA_VERSION_V2,
            dispatch_id: OpaqueRef::parse("disp_pqc_17").unwrap(),
            beat_digest: beat_digest.clone(),
            org_id: OpaqueOrgId::parse("org_01JCHINWAG_PQC_ORG").unwrap(),
            event_id: EventId::parse("ev_01JCHINWAG_PQC_17").unwrap(),
            coordinator_sequence: CanonicalU64::new(77),
            ledger_receipt_ref: OpaqueRef::parse("lrcpt_pqc_17").unwrap(),
            ledger_action: LedgerActionV1::Commit,
            credits_charged: CanonicalU64::new(50),
            remaining_credits: CanonicalU64::new(950),
            authorization_epoch: CanonicalU64::new(2),
            destination_binding_ref: OpaqueRef::parse("dest_slack_T01PQC").unwrap(),
            dispatch_audience: ApprovedHttpsUrl::parse(
                "https://slack.chinwag.sh/api/slack/receipts",
            )
            .unwrap(),
            dispatched_at_ms: CanonicalU64::new(1_798_000_017_500),
            k2_key_id: k2_kid.clone(),
        };
        let env =
            sign_coordinator_dispatch_envelope_v2(&k2, signed_beat, receipt, &policy).unwrap();
        let bytes = to_jcs_bytes(&env).unwrap();
        assert!(bytes.len() <= MAX_SLACK_BEAT_BYTES);
        let (decoded, verified_digest) =
            decode_and_verify_dispatch_envelope_v2_bytes(&bytes, &policy).unwrap();
        assert_eq!(verified_digest, beat_digest);
        assert_eq!(decoded.signed_beat.beat.schema_version, SCHEMA_VERSION_V2);

        // Exact 32,768 B acceptance boundary vs +1 B (32,769 B) refusal (closes Codex L-02)!
        let mut exact_max_bytes = bytes.clone();
        exact_max_bytes.resize(MAX_SLACK_BEAT_BYTES, b' ');
        assert_eq!(exact_max_bytes.len(), MAX_SLACK_BEAT_BYTES);
        let (decoded_exact, exact_digest) =
            decode_and_verify_dispatch_envelope_v2_bytes(&exact_max_bytes, &policy).unwrap();
        assert_eq!(exact_digest, beat_digest);
        assert_eq!(
            decoded_exact.signed_beat.beat.schema_version,
            SCHEMA_VERSION_V2
        );

        let mut oversized = exact_max_bytes;
        oversized.push(b' ');
        assert_eq!(oversized.len(), MAX_SLACK_BEAT_BYTES + 1);
        assert_eq!(
            decode_and_verify_dispatch_envelope_v2_bytes(&oversized, &policy),
            Err(ContractError::PayloadTooLarge(MAX_SLACK_BEAT_BYTES + 1))
        );

        // Unknown field injection fails closed!
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["signed_beat"]["beat"]["source_diff"] = serde_json::json!("leaked");
        let bad_bytes = serde_json::to_vec(&v).unwrap();
        assert_eq!(
            decode_and_verify_dispatch_envelope_v2_bytes(&bad_bytes, &policy),
            Err(ContractError::SchemaRejected)
        );

        // Untrusted K2 key fails closed!
        let mut empty_k2_policy = policy.clone();
        empty_k2_policy.trusted_k2_keys.clear();
        assert_eq!(
            decode_and_verify_dispatch_envelope_v2_bytes(&bytes, &empty_k2_policy),
            Err(ContractError::UntrustedSignerKey)
        );

        // UninstallReceiptV2 round-trip + tamper rejection!
        let uninstall = sign_uninstall_receipt_v2(
            &k2,
            UninstallReceiptBodyV2 {
                schema_version: SCHEMA_VERSION_V2,
                receipt_id: OpaqueRef::parse("uninst_pqc_17").unwrap(),
                org_id: OpaqueOrgId::parse("org_01JCHINWAG_PQC_ORG").unwrap(),
                slack_team_id: OpaqueRef::parse("T01PQC").unwrap(),
                authorization_epoch: CanonicalU64::new(3),
                revoked_at_ms: CanonicalU64::new(1_798_000_099_000),
                k2_key_id: k2_kid,
            },
        )
        .unwrap();
        verify_uninstall_receipt_v2(&uninstall, &policy).unwrap();
        let mut tampered_uninstall = uninstall;
        tampered_uninstall.body.authorization_epoch = CanonicalU64::new(4);
        assert_eq!(
            verify_uninstall_receipt_v2(&tampered_uninstall, &policy),
            Err(ContractError::SignatureVerificationFailed)
        );
        println!(
            "CHECK_17_SLACK_V2_OK envelope_bytes={} max_bytes={} cf_seed_b64={} cf_pk_b64={}",
            bytes.len(),
            MAX_SLACK_BEAT_BYTES,
            seed_len,
            pk_len
        );
    }
}
