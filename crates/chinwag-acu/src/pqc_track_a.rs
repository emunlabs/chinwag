// Copyright (c) 2026 Emun Labs, Inc. (1401 Lavaca St STE 81335, Austin, TX 78701)
// SPDX-License-Identifier: Apache-2.0

//! `CHWG-PQC-01` Track A Post-Quantum Continuity Layer for `chinwag-acu` (Check #18 & #19).
//!
//! Preserves 100% of `chinwag-acu`'s live dynamic policy evolution (`CHWGACU3` + `CHWGAEA2`:
//! seat insertion, warm-fork sibling attachment, threshold escalation, ciphertext-only
//! revocation, and emergency lock with unchanged `immutable_aead_blake3`) while adding:
//! 1. **Evolution-Preservation Guard ([`AcuProfileTransitionGuard`]):** Blocks any profile
//!    transition that would drop dynamic policy evolution BEFORE mutating persisted state.
//! 2. **`ML-DSA-65` Authority, Policy, Author, Share & Evolution Receipt Signatures:**
//!    [`AcuPolicySignatureV2`], [`PolicyEvolutionReceiptV2`], [`SeatAuthorSignV2`], and
//!    [`AcuAuditRecordV2`] (verified in dual-transition or strict-PQC mode).
//! 3. **Pure `ML-KEM-768` (`0x0041`) Non-ACU Companion Sidecar ([`PureMlKem768NonAcuSidecar`]):**
//!    Adds pure NIST FIPS 203 `ML-KEM-768` non-ACU capsules alongside `X-Wing 0x647a`,
//!    strictly enforcing the **0-ACU-row quantum gate-blindness invariant**.
//! 4. **`CHWGHPKE` v3 ACU Share RPC Transport ([`AcuShareRpcV3`]):** Routes ACU share
//!    requests and responses end-to-end inside `CHWGHPKE` v3 (`X-Wing 0x647a` `7,898 B`
//!    or pure `ML-KEM-768 0x0041` `7,866 B`, `ML-DSA-65` `K1`+`K2` Verify-Before-Decrypt,
//!    `decap_counter == 0` on forged frames).
//! 5. **Single Policy Writer Lease & Single Committed Version Per Op ([`AcuObjectLifecycleStore`]):**
//!    Guarantees one live policy writer per object, idempotent retry deduplication without
//!    double epoch advancement, strict epoch-floor monotonicity across upgrade/restart, and
//!    explicit operational distinction between (a) local stop, (b) committed seat revocation,
//!    and (c) emergency lock.

#![forbid(unsafe_code)]

use crate::AcuError;
use crate::acu::{
    AcuCiphertext, CoalitionInsertionRowShare, WarmForkRequest, acu_partial_decrypt_at_epoch,
    emergency_lock_and_rerandomize, escalate_threshold, insert_authorized_seat, insert_sibling_key,
    revoke_and_rerandomize,
};
use crate::aead::EncryptedCiPayload;
use crate::framing::lp64_str;
use crate::keys::{SeatPublicKey, SeatSecretKey, is_valid_seat_id};
use crate::share::PartialDecryptionShare;
use chinwag_pqc::kem::{HpkeKemSuite, KemPublicKey, KemSeed};
use chinwag_pqc::mldsa::{MlDsa65PublicKey, MlDsa65Seed, MlDsa65Signature};
use chinwag_swarm::relay_failover::ReplayWindow;
use chinwag_swarm::signed_hpke::{
    DEFAULT_MAX_CLOCK_SKEW_MICROS, SignedHpkeError, derive_blinded_coalesce_tag,
    v3::{
        OriginKeyRingV3, RelayKeyRingV3, RelaySignaturePolicyV3, SealBlobParamsV3,
        countersign_relay_blob_k2_v3, seal_for_blind_relay_transit_v3,
        verify_and_open_v3_with_decap_counter,
    },
};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const TRACK_A_POLICY_SIGN_DOMAIN: &[u8] = b"chinwag.acu.track_a.policy-sign.v2\0";
const TRACK_A_EVOLUTION_RECEIPT_DOMAIN: &[u8] = b"chinwag.acu.track_a.evolution-receipt.v2\0";
const TRACK_A_SEAT_AUTHOR_DOMAIN: &[u8] = b"chinwag.acu.track_a.seat-author.v2\0";
const TRACK_A_AUDIT_DOMAIN: &[u8] = b"chinwag.acu.track_a.audit.v2\0";
const TRACK_A_PURE_MLKEM_INFO: &[u8] = b"chinwag.acu.track_a.pure-mlkem768-sidecar.v1\0";
const TRACK_A_PURE_MLKEM_AAD_DOMAIN: &[u8] = b"chinwag.acu.track_a.pure-mlkem768-aad.v1\0";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AcuTrackAError {
    #[error(
        "profile transition refused before state mutation: target drops dynamic policy evolution"
    )]
    DynamicPolicyEvolutionDropRefused,
    #[error("profile downgrade from TrackAStrictPqc refused")]
    ProfileDowngradeRefused,
    #[error("policy epoch downgrade refused: {attempted} < floor {floor}")]
    EpochFloorViolation { attempted: u64, floor: u64 },
    #[error("concurrent policy writer refused: active lease held by '{holder}'")]
    ConcurrentPolicyWriterConflict { holder: String },
    #[error("policy writer lease mismatch or missing lease")]
    InvalidWriterLease,
    #[error("idempotency operation_id '{op_id}' reused with conflicting parameters")]
    OperationIdConflict { op_id: String },
    #[error("seat '{0}' is locally stopped (no ciphertext mutation or revocation committed)")]
    SeatLocallyStopped(String),
    #[error("seat '{0}' is permanently revoked and cannot be revived on restore")]
    SeatPermanentlyRevoked(String),
    #[error("unknown seat '{0}' in Track A PQC registry")]
    UnknownSeat(String),
    #[error("ACU seat '{0}' forbidden inside pure ML-KEM-768 non-ACU sidecar")]
    AcuSeatForbiddenInPqSidecar(String),
    #[error("pure ML-KEM-768 key required (suite 0x0041)")]
    PureMlKem768KeyRequired,
    #[error("pure ML-KEM-768 sidecar verification or decapsulation failed")]
    PureMlKem768SidecarFailed,
    #[error("ML-DSA-65 signature verification failed for {0}")]
    MlDsa65SignatureInvalid(&'static str),
    #[error("evolution receipt hash chain or immutable_aead_blake3 continuity check failed")]
    EvolutionChainBroken,
    #[error("CHWGHPKE v3 share RPC transport error: {0}")]
    ShareRpcTransport(#[from] SignedHpkeError),
    #[error("core ACU error: {0}")]
    Acu(#[from] AcuError),
    #[error("malformed Track A wire payload")]
    Malformed,
}

/// Active ACU Track A profile (`CHWG-PQC-01` Effective v1.5 Decision 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcuTrackAProfile {
    /// Transition profile: dual-verifies legacy Ed25519 + `ML-DSA-65`, preserves dynamic
    /// policy evolution (`CHWGACU3` + `CHWGAEA2`) 100% live.
    TrackADualVerify,
    /// Strict Track A PQ profile: requires `ML-DSA-65`, pure `ML-KEM-768` sidecar +
    /// `X-Wing 0x647a`, `CHWGHPKE` v3 share transport, and preserves dynamic policy evolution.
    TrackAStrictPqc,
    /// Explicitly modeled forbidden profile representing any attempt to drop dynamic policy
    /// evolution (e.g., replacing ACU with static HPKE-only encryption). MUST be blocked
    /// BEFORE mutating persisted state!
    StaticNoEvolutionRejected,
}

impl AcuTrackAProfile {
    pub const fn preserves_dynamic_policy_evolution(self) -> bool {
        matches!(self, Self::TrackADualVerify | Self::TrackAStrictPqc)
    }
}

/// Persisted profile guard that blocks any evolution-dropping or downgrading profile change
/// BEFORE mutating state (`CHWG-PQC-01` Decision 5 & Check #19).
/// Fields are private (Codex M-04) so every state mutation MUST pass [`Self::transition_to`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcuProfileTransitionGuard {
    active_profile: AcuTrackAProfile,
    min_policy_epoch_floor: u64,
    transitions_applied: u64,
}

impl AcuProfileTransitionGuard {
    pub fn new(
        initial: AcuTrackAProfile,
        min_policy_epoch_floor: u64,
    ) -> Result<Self, AcuTrackAError> {
        if !initial.preserves_dynamic_policy_evolution() {
            return Err(AcuTrackAError::DynamicPolicyEvolutionDropRefused);
        }
        if min_policy_epoch_floor == 0 {
            return Err(AcuTrackAError::Malformed);
        }
        Ok(Self {
            active_profile: initial,
            min_policy_epoch_floor,
            transitions_applied: 0,
        })
    }

    pub const fn active_profile(&self) -> AcuTrackAProfile {
        self.active_profile
    }

    pub const fn min_policy_epoch_floor(&self) -> u64 {
        self.min_policy_epoch_floor
    }

    pub const fn transitions_applied(&self) -> u64 {
        self.transitions_applied
    }

    /// Validates `target` and `new_epoch_floor` strictly BEFORE mutating any field.
    pub fn transition_to(
        &mut self,
        target: AcuTrackAProfile,
        new_epoch_floor: u64,
    ) -> Result<(), AcuTrackAError> {
        if !target.preserves_dynamic_policy_evolution() {
            return Err(AcuTrackAError::DynamicPolicyEvolutionDropRefused);
        }
        if self.active_profile == AcuTrackAProfile::TrackAStrictPqc
            && target == AcuTrackAProfile::TrackADualVerify
        {
            return Err(AcuTrackAError::ProfileDowngradeRefused);
        }
        if new_epoch_floor < self.min_policy_epoch_floor {
            return Err(AcuTrackAError::EpochFloorViolation {
                attempted: new_epoch_floor,
                floor: self.min_policy_epoch_floor,
            });
        }
        self.active_profile = target;
        self.min_policy_epoch_floor = new_epoch_floor;
        self.transitions_applied += 1;
        Ok(())
    }

    pub(crate) fn raise_epoch_floor(&mut self, epoch: u64) {
        self.min_policy_epoch_floor = self.min_policy_epoch_floor.max(epoch);
    }
}

/// Track A seat entry separating local operational stop from committed revocation.
#[derive(Clone, Debug)]
pub struct TrackASeatRecord {
    pub seat_id: String,
    pub mldsa65_pk: MlDsa65PublicKey,
    pub acu_public_key: SeatPublicKey,
    pub pure_mlkem768_pk: Option<KemPublicKey>,
    /// Local daemon/seat stop (operational pause only; does NOT mutate ciphertext or revoke seat).
    pub locally_stopped: bool,
    /// Committed revocation (permanent across restores; NEVER revived by restore).
    pub permanently_revoked: bool,
}

#[derive(Clone, Debug, Default)]
pub struct AllowedSignersPqcAcuRegistry {
    records: BTreeMap<String, TrackASeatRecord>,
}

impl AllowedSignersPqcAcuRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_seat(
        &mut self,
        seat_id: impl Into<String>,
        mldsa65_pk: MlDsa65PublicKey,
        acu_public_key: SeatPublicKey,
        pure_mlkem768_pk: Option<KemPublicKey>,
    ) -> Result<(), AcuTrackAError> {
        let seat_id = seat_id.into();
        if !is_valid_seat_id(&seat_id) || acu_public_key.seat_id != seat_id {
            return Err(AcuTrackAError::Acu(AcuError::InvalidPublicKey(seat_id)));
        }
        if !acu_public_key.verify_consistency() {
            return Err(AcuTrackAError::Acu(AcuError::InvalidPublicKey(seat_id)));
        }
        if let Some(ref pk) = pure_mlkem768_pk
            && pk.suite() != HpkeKemSuite::MlKem768
        {
            return Err(AcuTrackAError::PureMlKem768KeyRequired);
        }
        // Anti-revival invariant: restoring or re-registering an already permanently revoked seat
        // MUST NOT clear `permanently_revoked`!
        let already_revoked = self
            .records
            .get(&seat_id)
            .is_some_and(|existing| existing.permanently_revoked);
        if already_revoked {
            return Err(AcuTrackAError::SeatPermanentlyRevoked(seat_id));
        }
        self.records.insert(
            seat_id.clone(),
            TrackASeatRecord {
                seat_id,
                mldsa65_pk,
                acu_public_key,
                pure_mlkem768_pk,
                locally_stopped: false,
                permanently_revoked: false,
            },
        );
        Ok(())
    }

    /// Operational local stop ONLY (e.g., daemon paused on a host). Does NOT revoke seat or bump epoch.
    pub fn set_local_stop(&mut self, seat_id: &str, stopped: bool) -> Result<(), AcuTrackAError> {
        let rec = self
            .records
            .get_mut(seat_id)
            .ok_or_else(|| AcuTrackAError::UnknownSeat(seat_id.to_owned()))?;
        if rec.permanently_revoked {
            return Err(AcuTrackAError::SeatPermanentlyRevoked(seat_id.to_owned()));
        }
        rec.locally_stopped = stopped;
        Ok(())
    }

    /// Permanent seat revocation committed with ciphertext rerandomization.
    pub fn commit_permanent_revocation(&mut self, seat_id: &str) -> Result<(), AcuTrackAError> {
        let rec = self
            .records
            .get_mut(seat_id)
            .ok_or_else(|| AcuTrackAError::UnknownSeat(seat_id.to_owned()))?;
        rec.permanently_revoked = true;
        rec.locally_stopped = false;
        Ok(())
    }

    pub fn get_active_for_share(&self, seat_id: &str) -> Result<&TrackASeatRecord, AcuTrackAError> {
        let rec = self
            .records
            .get(seat_id)
            .ok_or_else(|| AcuTrackAError::UnknownSeat(seat_id.to_owned()))?;
        if rec.permanently_revoked {
            return Err(AcuTrackAError::SeatPermanentlyRevoked(seat_id.to_owned()));
        }
        if rec.locally_stopped {
            return Err(AcuTrackAError::SeatLocallyStopped(seat_id.to_owned()));
        }
        Ok(rec)
    }

    pub fn get_any(&self, seat_id: &str) -> Result<&TrackASeatRecord, AcuTrackAError> {
        self.records
            .get(seat_id)
            .ok_or_else(|| AcuTrackAError::UnknownSeat(seat_id.to_owned()))
    }

    pub fn active_acu_keys(&self) -> BTreeMap<String, SeatPublicKey> {
        self.records
            .iter()
            .filter(|(_, r)| !r.permanently_revoked)
            .map(|(k, r)| (k.clone(), r.acu_public_key.clone()))
            .collect()
    }

    pub fn revoked_seats(&self) -> BTreeSet<String> {
        self.records
            .iter()
            .filter(|(_, r)| r.permanently_revoked)
            .map(|(k, _)| k.clone())
            .collect()
    }
}

/// Detached `ML-DSA-65` policy header signature (`AcuPolicySignatureV2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcuPolicySignatureV2 {
    pub signer_seat_id: String,
    pub signer_key_id_hex: String,
    pub object_digest_hex: String,
    pub policy_epoch: u64,
    pub acu_header_blake3_hex: String,
    pub immutable_aead_blake3_hex: String,
    pub signature_mldsa65_b64url: String,
}

impl AcuPolicySignatureV2 {
    pub fn sign(
        signer_seat_id: impl Into<String>,
        payload: &EncryptedCiPayload,
        seed: &MlDsa65Seed,
    ) -> Result<Self, AcuTrackAError> {
        let signer_seat_id = signer_seat_id.into();
        let key_id_hex = hex::encode(seed.verifying_key().key_id());
        let acu_hash = *blake3::hash(&payload.acu_ciphertext.to_bytes()).as_bytes();
        let imm_hash = payload.immutable_aead_blake3();
        let preimage = Self::preimage(
            &signer_seat_id,
            &key_id_hex,
            &payload.acu_ciphertext.object_digest,
            payload.acu_ciphertext.policy_epoch,
            &acu_hash,
            &imm_hash,
        );
        let sig = seed
            .sign_raw(&preimage)
            .map_err(|_| AcuTrackAError::MlDsa65SignatureInvalid("acu_policy_signature_v2"))?;
        Ok(Self {
            signer_seat_id,
            signer_key_id_hex: key_id_hex,
            object_digest_hex: hex::encode(payload.acu_ciphertext.object_digest),
            policy_epoch: payload.acu_ciphertext.policy_epoch,
            acu_header_blake3_hex: hex::encode(acu_hash),
            immutable_aead_blake3_hex: hex::encode(imm_hash),
            signature_mldsa65_b64url: sig.to_b64url(),
        })
    }

    pub fn verify(
        &self,
        payload: &EncryptedCiPayload,
        registry: &AllowedSignersPqcAcuRegistry,
    ) -> Result<(), AcuTrackAError> {
        let rec = registry.get_any(&self.signer_seat_id)?;
        let expected_kid = hex::encode(rec.mldsa65_pk.key_id());
        let expected_obj = hex::encode(payload.acu_ciphertext.object_digest);
        let acu_hash = *blake3::hash(&payload.acu_ciphertext.to_bytes()).as_bytes();
        let imm_hash = payload.immutable_aead_blake3();
        if self.signer_key_id_hex != expected_kid
            || self.object_digest_hex != expected_obj
            || self.policy_epoch != payload.acu_ciphertext.policy_epoch
            || self.acu_header_blake3_hex != hex::encode(acu_hash)
            || self.immutable_aead_blake3_hex != hex::encode(imm_hash)
        {
            return Err(AcuTrackAError::MlDsa65SignatureInvalid(
                "acu_policy_signature_v2_binding",
            ));
        }
        let sig = MlDsa65Signature::from_b64url(&self.signature_mldsa65_b64url)
            .map_err(|_| AcuTrackAError::MlDsa65SignatureInvalid("acu_policy_signature_v2"))?;
        let preimage = Self::preimage(
            &self.signer_seat_id,
            &self.signer_key_id_hex,
            &payload.acu_ciphertext.object_digest,
            self.policy_epoch,
            &acu_hash,
            &imm_hash,
        );
        rec.mldsa65_pk
            .verify_raw(&preimage, &sig)
            .map_err(|_| AcuTrackAError::MlDsa65SignatureInvalid("acu_policy_signature_v2"))
    }

    fn preimage(
        signer_seat_id: &str,
        key_id_hex: &str,
        object_digest: &[u8; 32],
        policy_epoch: u64,
        acu_hash: &[u8; 32],
        imm_hash: &[u8; 32],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(TRACK_A_POLICY_SIGN_DOMAIN);
        lp64_str(&mut out, signer_seat_id);
        lp64_str(&mut out, key_id_hex);
        out.extend_from_slice(object_digest);
        out.extend_from_slice(&policy_epoch.to_be_bytes());
        out.extend_from_slice(acu_hash);
        out.extend_from_slice(imm_hash);
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyEvolutionKind {
    InitialTrackABinding,
    SeatInsertion,
    WarmForkSibling,
    ThresholdEscalation,
    SeatRevocation,
    EmergencyLock,
}

/// Hash-chained `ML-DSA-65` receipt authenticating every dynamic policy evolution step
/// (including `params_digest_hex` for durable idempotency reconciliation per Codex H-04)
/// while proving `immutable_aead_blake3` (`C_1`) never mutates across Epochs 1..N!
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyEvolutionReceiptV2 {
    pub op_id: String,
    pub params_digest_hex: String,
    pub kind: PolicyEvolutionKind,
    pub committed_version: u64,
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub object_digest_hex: String,
    pub immutable_aead_blake3_hex: String,
    pub post_acu_header_blake3_hex: String,
    pub prev_receipt_blake3_hex: String,
    pub operator_seat_id: String,
    pub operator_key_id_hex: String,
    pub signature_mldsa65_b64url: String,
}

impl PolicyEvolutionReceiptV2 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        op_id: impl Into<String>,
        params_digest_hex: impl Into<String>,
        kind: PolicyEvolutionKind,
        committed_version: u64,
        from_epoch: u64,
        payload_after: &EncryptedCiPayload,
        prev_receipt_blake3: [u8; 32],
        operator_seat_id: impl Into<String>,
        operator_seed: &MlDsa65Seed,
    ) -> Result<Self, AcuTrackAError> {
        let op_id = op_id.into();
        let params_digest_hex = params_digest_hex.into();
        let operator_seat_id = operator_seat_id.into();
        let operator_key_id_hex = hex::encode(operator_seed.verifying_key().key_id());
        let to_epoch = payload_after.acu_ciphertext.policy_epoch;
        let obj_hex = hex::encode(payload_after.acu_ciphertext.object_digest);
        let imm_hex = hex::encode(payload_after.immutable_aead_blake3());
        let post_acu_hex =
            hex::encode(blake3::hash(&payload_after.acu_ciphertext.to_bytes()).as_bytes());
        let prev_hex = hex::encode(prev_receipt_blake3);

        let preimage = Self::preimage(
            &op_id,
            &params_digest_hex,
            kind,
            committed_version,
            from_epoch,
            to_epoch,
            &obj_hex,
            &imm_hex,
            &post_acu_hex,
            &prev_hex,
            &operator_seat_id,
            &operator_key_id_hex,
        );
        let sig = operator_seed
            .sign_raw(&preimage)
            .map_err(|_| AcuTrackAError::MlDsa65SignatureInvalid("policy_evolution_receipt_v2"))?;
        Ok(Self {
            op_id,
            params_digest_hex,
            kind,
            committed_version,
            from_epoch,
            to_epoch,
            object_digest_hex: obj_hex,
            immutable_aead_blake3_hex: imm_hex,
            post_acu_header_blake3_hex: post_acu_hex,
            prev_receipt_blake3_hex: prev_hex,
            operator_seat_id,
            operator_key_id_hex,
            signature_mldsa65_b64url: sig.to_b64url(),
        })
    }

    pub fn receipt_blake3(&self) -> [u8; 32] {
        let mut pre = Self::preimage(
            &self.op_id,
            &self.params_digest_hex,
            self.kind,
            self.committed_version,
            self.from_epoch,
            self.to_epoch,
            &self.object_digest_hex,
            &self.immutable_aead_blake3_hex,
            &self.post_acu_header_blake3_hex,
            &self.prev_receipt_blake3_hex,
            &self.operator_seat_id,
            &self.operator_key_id_hex,
        );
        lp64_str(&mut pre, &self.signature_mldsa65_b64url);
        *blake3::hash(&pre).as_bytes()
    }

    pub fn verify(
        &self,
        expected_prev_blake3: [u8; 32],
        expected_immutable_aead_blake3: [u8; 32],
        registry: &AllowedSignersPqcAcuRegistry,
    ) -> Result<(), AcuTrackAError> {
        if self.prev_receipt_blake3_hex != hex::encode(expected_prev_blake3)
            || self.immutable_aead_blake3_hex != hex::encode(expected_immutable_aead_blake3)
        {
            return Err(AcuTrackAError::EvolutionChainBroken);
        }
        let rec = registry.get_any(&self.operator_seat_id)?;
        if self.operator_key_id_hex != hex::encode(rec.mldsa65_pk.key_id()) {
            return Err(AcuTrackAError::MlDsa65SignatureInvalid(
                "policy_evolution_receipt_v2_kid",
            ));
        }
        let sig = MlDsa65Signature::from_b64url(&self.signature_mldsa65_b64url)
            .map_err(|_| AcuTrackAError::MlDsa65SignatureInvalid("policy_evolution_receipt_v2"))?;
        let preimage = Self::preimage(
            &self.op_id,
            &self.params_digest_hex,
            self.kind,
            self.committed_version,
            self.from_epoch,
            self.to_epoch,
            &self.object_digest_hex,
            &self.immutable_aead_blake3_hex,
            &self.post_acu_header_blake3_hex,
            &self.prev_receipt_blake3_hex,
            &self.operator_seat_id,
            &self.operator_key_id_hex,
        );
        rec.mldsa65_pk
            .verify_raw(&preimage, &sig)
            .map_err(|_| AcuTrackAError::MlDsa65SignatureInvalid("policy_evolution_receipt_v2"))
    }

    #[allow(clippy::too_many_arguments)]
    fn preimage(
        op_id: &str,
        params_digest_hex: &str,
        kind: PolicyEvolutionKind,
        committed_version: u64,
        from_epoch: u64,
        to_epoch: u64,
        object_digest_hex: &str,
        immutable_aead_blake3_hex: &str,
        post_acu_header_blake3_hex: &str,
        prev_receipt_blake3_hex: &str,
        operator_seat_id: &str,
        operator_key_id_hex: &str,
    ) -> Vec<u8> {
        let kind_tag: u8 = match kind {
            PolicyEvolutionKind::InitialTrackABinding => 1,
            PolicyEvolutionKind::SeatInsertion => 2,
            PolicyEvolutionKind::WarmForkSibling => 3,
            PolicyEvolutionKind::ThresholdEscalation => 4,
            PolicyEvolutionKind::SeatRevocation => 5,
            PolicyEvolutionKind::EmergencyLock => 6,
        };
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(TRACK_A_EVOLUTION_RECEIPT_DOMAIN);
        lp64_str(&mut out, op_id);
        lp64_str(&mut out, params_digest_hex);
        out.push(kind_tag);
        out.extend_from_slice(&committed_version.to_be_bytes());
        out.extend_from_slice(&from_epoch.to_be_bytes());
        out.extend_from_slice(&to_epoch.to_be_bytes());
        lp64_str(&mut out, object_digest_hex);
        lp64_str(&mut out, immutable_aead_blake3_hex);
        lp64_str(&mut out, post_acu_header_blake3_hex);
        lp64_str(&mut out, prev_receipt_blake3_hex);
        lp64_str(&mut out, operator_seat_id);
        lp64_str(&mut out, operator_key_id_hex);
        out
    }
}

/// Inner `ML-DSA-65` author attestation (`SeatAuthorSignV2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatAuthorSignV2 {
    pub author_seat_id: String,
    pub author_key_id_hex: String,
    pub message_id: String,
    pub timestamp_utc: u64,
    pub body_blake3_hex: String,
    pub signature_mldsa65_b64url: String,
}

impl SeatAuthorSignV2 {
    pub fn sign(
        author_seat_id: impl Into<String>,
        message_id: impl Into<String>,
        timestamp_utc: u64,
        body: &[u8],
        author_seed: &MlDsa65Seed,
    ) -> Result<Self, AcuTrackAError> {
        let author_seat_id = author_seat_id.into();
        let message_id = message_id.into();
        let author_key_id_hex = hex::encode(author_seed.verifying_key().key_id());
        let body_blake3_hex = hex::encode(blake3::hash(body).as_bytes());
        let preimage = Self::preimage(
            &author_seat_id,
            &author_key_id_hex,
            &message_id,
            timestamp_utc,
            &body_blake3_hex,
        );
        let sig = author_seed
            .sign_raw(&preimage)
            .map_err(|_| AcuTrackAError::MlDsa65SignatureInvalid("seat_author_sign_v2"))?;
        Ok(Self {
            author_seat_id,
            author_key_id_hex,
            message_id,
            timestamp_utc,
            body_blake3_hex,
            signature_mldsa65_b64url: sig.to_b64url(),
        })
    }

    pub fn verify(
        &self,
        body: &[u8],
        registry: &AllowedSignersPqcAcuRegistry,
    ) -> Result<(), AcuTrackAError> {
        let rec = registry.get_any(&self.author_seat_id)?;
        if self.author_key_id_hex != hex::encode(rec.mldsa65_pk.key_id())
            || self.body_blake3_hex != hex::encode(blake3::hash(body).as_bytes())
        {
            return Err(AcuTrackAError::MlDsa65SignatureInvalid(
                "seat_author_sign_v2_binding",
            ));
        }
        let sig = MlDsa65Signature::from_b64url(&self.signature_mldsa65_b64url)
            .map_err(|_| AcuTrackAError::MlDsa65SignatureInvalid("seat_author_sign_v2"))?;
        let preimage = Self::preimage(
            &self.author_seat_id,
            &self.author_key_id_hex,
            &self.message_id,
            self.timestamp_utc,
            &self.body_blake3_hex,
        );
        rec.mldsa65_pk
            .verify_raw(&preimage, &sig)
            .map_err(|_| AcuTrackAError::MlDsa65SignatureInvalid("seat_author_sign_v2"))
    }

    fn preimage(
        author_seat_id: &str,
        author_key_id_hex: &str,
        message_id: &str,
        timestamp_utc: u64,
        body_blake3_hex: &str,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(TRACK_A_SEAT_AUTHOR_DOMAIN);
        lp64_str(&mut out, author_seat_id);
        lp64_str(&mut out, author_key_id_hex);
        lp64_str(&mut out, message_id);
        out.extend_from_slice(&timestamp_utc.to_be_bytes());
        lp64_str(&mut out, body_blake3_hex);
        out
    }
}

/// Pure `ML-KEM-768` (`0x0041`) non-ACU companion capsule bound to `(object_digest, policy_epoch,
/// immutable_aead_blake3, seat_id)`. Strictly enforces 0 ACU rows (`AcuSeatForbiddenInPqSidecar`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PureMlKem768SeatCapsule {
    pub seat_id: String,
    pub kem_id: u16,
    pub encapped_key_hex: String,
    pub ciphertext_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PureMlKem768NonAcuSidecar {
    pub object_digest_hex: String,
    pub policy_epoch: u64,
    pub immutable_aead_blake3_hex: String,
    pub acu_seat_id: String,
    pub binding_secret_blake3_hex: String,
    pub capsules: Vec<PureMlKem768SeatCapsule>,
}

impl PureMlKem768NonAcuSidecar {
    fn capsule_aad(
        object_digest_hex: &str,
        policy_epoch: u64,
        immutable_aead_blake3_hex: &str,
        seat_id: &str,
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(256);
        aad.extend_from_slice(TRACK_A_PURE_MLKEM_AAD_DOMAIN);
        lp64_str(&mut aad, object_digest_hex);
        aad.extend_from_slice(&policy_epoch.to_be_bytes());
        lp64_str(&mut aad, immutable_aead_blake3_hex);
        lp64_str(&mut aad, seat_id);
        aad
    }

    pub fn create(
        payload: &EncryptedCiPayload,
        non_acu_seats: &[(&str, &KemPublicKey)],
        binding_secret: &[u8; 32],
    ) -> Result<Self, AcuTrackAError> {
        let acu_seat_id = payload.acu_ciphertext.acu_seat_id.clone();
        let object_digest_hex = hex::encode(payload.acu_ciphertext.object_digest);
        let immutable_aead_blake3_hex = hex::encode(payload.immutable_aead_blake3());
        let policy_epoch = payload.acu_ciphertext.policy_epoch;

        let mut capsules = Vec::with_capacity(non_acu_seats.len());
        for &(seat_id, pk) in non_acu_seats {
            if seat_id == acu_seat_id {
                return Err(AcuTrackAError::AcuSeatForbiddenInPqSidecar(
                    seat_id.to_owned(),
                ));
            }
            if pk.suite() != HpkeKemSuite::MlKem768 {
                return Err(AcuTrackAError::PureMlKem768KeyRequired);
            }
            let aad = Self::capsule_aad(
                &object_digest_hex,
                policy_epoch,
                &immutable_aead_blake3_hex,
                seat_id,
            );
            let (enc, ct) = pk
                .seal_base(TRACK_A_PURE_MLKEM_INFO, &aad, binding_secret)
                .map_err(|_| AcuTrackAError::PureMlKem768SidecarFailed)?;
            capsules.push(PureMlKem768SeatCapsule {
                seat_id: seat_id.to_owned(),
                kem_id: HpkeKemSuite::MlKem768.kem_id(),
                encapped_key_hex: hex::encode(&enc),
                ciphertext_hex: hex::encode(&ct),
            });
        }
        let sidecar = Self {
            object_digest_hex,
            policy_epoch,
            immutable_aead_blake3_hex,
            acu_seat_id,
            binding_secret_blake3_hex: hex::encode(blake3::hash(binding_secret).as_bytes()),
            capsules,
        };
        sidecar.validate()?;
        Ok(sidecar)
    }

    pub fn validate(&self) -> Result<(), AcuTrackAError> {
        for c in &self.capsules {
            if c.seat_id == self.acu_seat_id {
                return Err(AcuTrackAError::AcuSeatForbiddenInPqSidecar(
                    c.seat_id.clone(),
                ));
            }
            if c.kem_id != HpkeKemSuite::MlKem768.kem_id() {
                return Err(AcuTrackAError::PureMlKem768KeyRequired);
            }
        }
        Ok(())
    }

    pub fn open_for_seat(
        &self,
        seat_id: &str,
        seat_mlkem_seed: &KemSeed,
    ) -> Result<Zeroizing<[u8; 32]>, AcuTrackAError> {
        self.validate()?;
        if seat_id == self.acu_seat_id {
            return Err(AcuTrackAError::AcuSeatForbiddenInPqSidecar(
                seat_id.to_owned(),
            ));
        }
        if seat_mlkem_seed.suite() != HpkeKemSuite::MlKem768 {
            return Err(AcuTrackAError::PureMlKem768KeyRequired);
        }
        let cap = self
            .capsules
            .iter()
            .find(|c| c.seat_id == seat_id)
            .ok_or_else(|| AcuTrackAError::UnknownSeat(seat_id.to_owned()))?;
        let enc = hex::decode(&cap.encapped_key_hex)
            .map_err(|_| AcuTrackAError::PureMlKem768SidecarFailed)?;
        let ct = hex::decode(&cap.ciphertext_hex)
            .map_err(|_| AcuTrackAError::PureMlKem768SidecarFailed)?;
        let aad = Self::capsule_aad(
            &self.object_digest_hex,
            self.policy_epoch,
            &self.immutable_aead_blake3_hex,
            seat_id,
        );
        let opened = seat_mlkem_seed
            .open_base(&enc, TRACK_A_PURE_MLKEM_INFO, &aad, &ct)
            .map_err(|_| AcuTrackAError::PureMlKem768SidecarFailed)?;
        let arr: [u8; 32] = opened
            .as_slice()
            .try_into()
            .map_err(|_| AcuTrackAError::PureMlKem768SidecarFailed)?;
        let secret = Zeroizing::new(arr);
        let actual_hash = hex::encode(blake3::hash(&*secret).as_bytes());
        if !bool::from(
            actual_hash
                .as_bytes()
                .ct_eq(self.binding_secret_blake3_hex.as_bytes()),
        ) {
            return Err(AcuTrackAError::PureMlKem768SidecarFailed);
        }
        Ok(secret)
    }

    pub fn rewrap_for_epoch(
        &self,
        new_epoch: u64,
        active_non_acu_seats: &[(&str, &KemPublicKey)],
        binding_secret: &[u8; 32],
    ) -> Result<Self, AcuTrackAError> {
        let mut capsules = Vec::with_capacity(active_non_acu_seats.len());
        for &(seat_id, pk) in active_non_acu_seats {
            if seat_id == self.acu_seat_id {
                return Err(AcuTrackAError::AcuSeatForbiddenInPqSidecar(
                    seat_id.to_owned(),
                ));
            }
            if pk.suite() != HpkeKemSuite::MlKem768 {
                return Err(AcuTrackAError::PureMlKem768KeyRequired);
            }
            let aad = Self::capsule_aad(
                &self.object_digest_hex,
                new_epoch,
                &self.immutable_aead_blake3_hex,
                seat_id,
            );
            let (enc, ct) = pk
                .seal_base(TRACK_A_PURE_MLKEM_INFO, &aad, binding_secret)
                .map_err(|_| AcuTrackAError::PureMlKem768SidecarFailed)?;
            capsules.push(PureMlKem768SeatCapsule {
                seat_id: seat_id.to_owned(),
                kem_id: HpkeKemSuite::MlKem768.kem_id(),
                encapped_key_hex: hex::encode(&enc),
                ciphertext_hex: hex::encode(&ct),
            });
        }
        let next = Self {
            object_digest_hex: self.object_digest_hex.clone(),
            policy_epoch: new_epoch,
            immutable_aead_blake3_hex: self.immutable_aead_blake3_hex.clone(),
            acu_seat_id: self.acu_seat_id.clone(),
            binding_secret_blake3_hex: hex::encode(blake3::hash(binding_secret).as_bytes()),
            capsules,
        };
        next.validate()?;
        Ok(next)
    }
}

/// `ML-DSA-65` signed Track A audit record for ACU share issuance / denial.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcuAuditRecordV2 {
    pub request_id: String,
    pub requester_seat: String,
    pub object_digest_hex: String,
    pub policy_epoch: u64,
    pub granted: bool,
    pub reason: String,
    pub acu_seat_id: String,
    pub acu_key_id_hex: String,
    pub signature_mldsa65_b64url: String,
}

impl AcuAuditRecordV2 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        request_id: impl Into<String>,
        requester_seat: impl Into<String>,
        object_digest: &[u8; 32],
        policy_epoch: u64,
        granted: bool,
        reason: impl Into<String>,
        acu_seat_id: impl Into<String>,
        acu_mldsa_seed: &MlDsa65Seed,
    ) -> Result<Self, AcuTrackAError> {
        let request_id = request_id.into();
        let requester_seat = requester_seat.into();
        let object_digest_hex = hex::encode(object_digest);
        let reason = reason.into();
        let acu_seat_id = acu_seat_id.into();
        let acu_key_id_hex = hex::encode(acu_mldsa_seed.verifying_key().key_id());
        let preimage = Self::preimage(
            &request_id,
            &requester_seat,
            &object_digest_hex,
            policy_epoch,
            granted,
            &reason,
            &acu_seat_id,
            &acu_key_id_hex,
        );
        let sig = acu_mldsa_seed
            .sign_raw(&preimage)
            .map_err(|_| AcuTrackAError::MlDsa65SignatureInvalid("acu_audit_record_v2"))?;
        Ok(Self {
            request_id,
            requester_seat,
            object_digest_hex,
            policy_epoch,
            granted,
            reason,
            acu_seat_id,
            acu_key_id_hex,
            signature_mldsa65_b64url: sig.to_b64url(),
        })
    }

    pub fn verify(&self, registry: &AllowedSignersPqcAcuRegistry) -> Result<(), AcuTrackAError> {
        let rec = registry.get_any(&self.acu_seat_id)?;
        if self.acu_key_id_hex != hex::encode(rec.mldsa65_pk.key_id()) {
            return Err(AcuTrackAError::MlDsa65SignatureInvalid(
                "acu_audit_record_v2_kid",
            ));
        }
        let sig = MlDsa65Signature::from_b64url(&self.signature_mldsa65_b64url)
            .map_err(|_| AcuTrackAError::MlDsa65SignatureInvalid("acu_audit_record_v2"))?;
        let preimage = Self::preimage(
            &self.request_id,
            &self.requester_seat,
            &self.object_digest_hex,
            self.policy_epoch,
            self.granted,
            &self.reason,
            &self.acu_seat_id,
            &self.acu_key_id_hex,
        );
        rec.mldsa65_pk
            .verify_raw(&preimage, &sig)
            .map_err(|_| AcuTrackAError::MlDsa65SignatureInvalid("acu_audit_record_v2"))
    }

    #[allow(clippy::too_many_arguments)]
    fn preimage(
        request_id: &str,
        requester_seat: &str,
        object_digest_hex: &str,
        policy_epoch: u64,
        granted: bool,
        reason: &str,
        acu_seat_id: &str,
        acu_key_id_hex: &str,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(TRACK_A_AUDIT_DOMAIN);
        lp64_str(&mut out, request_id);
        lp64_str(&mut out, requester_seat);
        lp64_str(&mut out, object_digest_hex);
        out.extend_from_slice(&policy_epoch.to_be_bytes());
        out.push(u8::from(granted));
        lp64_str(&mut out, reason);
        lp64_str(&mut out, acu_seat_id);
        lp64_str(&mut out, acu_key_id_hex);
        out
    }
}

/// Share RPC request carried end-to-end inside `CHWGHPKE` v3 (`X-Wing 0x647a` or pure `ML-KEM-768 0x0041`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcuShareRpcRequestV3 {
    pub request_id: String,
    pub requester_seat: String,
    pub object_digest_hex: String,
    pub policy_epoch: u64,
}

/// Share RPC response carried back inside `CHWGHPKE` v3 with `ML-DSA-65` audit proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcuShareRpcResponseV3 {
    pub partial_share_bytes_hex: String,
    pub audit_record: AcuAuditRecordV2,
}

/// `CHWGHPKE` v3 ACU Share RPC blind-relay endpoint enforcing Verify-Before-Decrypt
/// (`decap_counter == 0` on every forged/rogue/replayed share frame).
pub struct AcuShareRpcV3 {
    origin_ring: OriginKeyRingV3,
    relay_ring: RelayKeyRingV3,
    replay_window: ReplayWindow,
    decap_counter: AtomicUsize,
}

impl AcuShareRpcV3 {
    pub fn new(origin_ring: OriginKeyRingV3, relay_ring: RelayKeyRingV3) -> Self {
        Self {
            origin_ring,
            relay_ring,
            replay_window: ReplayWindow::new(),
            decap_counter: AtomicUsize::new(0),
        }
    }

    pub fn decap_count(&self) -> usize {
        self.decap_counter.load(Ordering::SeqCst)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal_relayed_json<T: Serialize>(
        msg: &T,
        room_secret: &[u8; 32],
        origin_k1: &MlDsa65Seed,
        relay_k2: &MlDsa65Seed,
        origin_ring: &OriginKeyRingV3,
        recipient_kem_pk: &KemPublicKey,
        sequence: u64,
        timestamp_unix_micros: u64,
    ) -> Result<Vec<u8>, AcuTrackAError> {
        let json = serde_json::to_vec(msg).map_err(|_| AcuTrackAError::Malformed)?;
        let t_coalesce = derive_blinded_coalesce_tag(room_secret, b"acu_share_rpc:chinwag-mesh");
        let pre_relay = seal_for_blind_relay_transit_v3(SealBlobParamsV3 {
            origin_signing_seed_k1: origin_k1,
            recipient_kem_public: recipient_kem_pk,
            t_coalesce,
            sequence,
            timestamp_unix_micros,
            plaintext: &json,
        })?;
        Ok(countersign_relay_blob_k2_v3(
            pre_relay,
            origin_ring,
            relay_k2,
        )?)
    }

    pub fn open_relayed_json<T: for<'de> Deserialize<'de>>(
        &mut self,
        wire: &[u8],
        recipient_kem_seed: &KemSeed,
        now_unix_micros: u64,
    ) -> Result<T, AcuTrackAError> {
        let opened = verify_and_open_v3_with_decap_counter(
            wire,
            &self.origin_ring,
            RelaySignaturePolicyV3::RequireCloudK2(&self.relay_ring),
            recipient_kem_seed,
            &mut self.replay_window,
            now_unix_micros,
            DEFAULT_MAX_CLOCK_SKEW_MICROS,
            Some(&self.decap_counter),
        )?;
        serde_json::from_slice(&opened.plaintext).map_err(|_| AcuTrackAError::Malformed)
    }
}

/// Active exclusive policy-writer lease for a single ACU object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinglePolicyWriterLease {
    pub holder_seat_id: String,
    pub lease_token: u64,
}

/// Persisted snapshot enabling restart/upgrade continuity verification across Epochs 1..N.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedAcuObjectSnapshot {
    pub payload_wire_hex: String,
    pub sidecar: Option<PureMlKem768NonAcuSidecar>,
    pub guard: AcuProfileTransitionGuard,
    pub committed_version: u64,
    pub policy_signature: AcuPolicySignatureV2,
    pub receipts: Vec<PolicyEvolutionReceiptV2>,
    pub applied_ops: BTreeMap<String, (u64, String)>,
}

/// Single-writer, idempotent, restart-safe lifecycle store enforcing Check #18 invariants:
/// - Single live policy writer lease per object (concurrent second writer fails closed).
/// - Single committed version per `op_id` (retries with identical params return the same version;
///   conflicting reuse fails closed).
/// - Epoch floor monotonicity across restarts/upgrades (never lowers floor).
/// - `immutable_aead_blake3` (`C_1`) never mutates across all dynamic policy evolutions!
pub struct AcuObjectLifecycleStore {
    payload_wire: Vec<u8>,
    sidecar: Option<PureMlKem768NonAcuSidecar>,
    guard: AcuProfileTransitionGuard,
    committed_version: u64,
    active_lease: Option<SinglePolicyWriterLease>,
    next_lease_token: u64,
    policy_signature: AcuPolicySignatureV2,
    receipts: Vec<PolicyEvolutionReceiptV2>,
    /// `op_id -> (committed_version, params_digest_hex)`
    applied_ops: BTreeMap<String, (u64, String)>,
    immutable_aead_blake3: [u8; 32],
}

impl AcuObjectLifecycleStore {
    /// Adopts a pre-existing Epoch 1 `CHWGAEA2`/`CHWGACU3` wire blob (created BEFORE Track A
    /// upgrade!) into the Track A lifecycle store without re-encrypting `C_1`.
    pub fn adopt_preexisting_object(
        preexisting_wire: Vec<u8>,
        guard: AcuProfileTransitionGuard,
        operator_seat_id: &str,
        operator_mldsa_seed: &MlDsa65Seed,
    ) -> Result<Self, AcuTrackAError> {
        if !guard.active_profile().preserves_dynamic_policy_evolution() {
            return Err(AcuTrackAError::DynamicPolicyEvolutionDropRefused);
        }
        let payload = EncryptedCiPayload::from_bytes(&preexisting_wire)?;
        if payload.acu_ciphertext.policy_epoch < guard.min_policy_epoch_floor() {
            return Err(AcuTrackAError::EpochFloorViolation {
                attempted: payload.acu_ciphertext.policy_epoch,
                floor: guard.min_policy_epoch_floor(),
            });
        }
        let immutable_aead_blake3 = payload.immutable_aead_blake3();
        let policy_signature =
            AcuPolicySignatureV2::sign(operator_seat_id, &payload, operator_mldsa_seed)?;
        let initial_receipt = PolicyEvolutionReceiptV2::sign(
            "op-adopt-preexisting-epoch-1",
            "adopt:preexisting",
            PolicyEvolutionKind::InitialTrackABinding,
            1,
            payload.acu_ciphertext.policy_epoch,
            &payload,
            [0u8; 32],
            operator_seat_id,
            operator_mldsa_seed,
        )?;
        Ok(Self {
            payload_wire: preexisting_wire,
            sidecar: None,
            guard,
            committed_version: 1,
            active_lease: None,
            next_lease_token: 1,
            policy_signature,
            receipts: vec![initial_receipt],
            applied_ops: BTreeMap::new(),
            immutable_aead_blake3,
        })
    }

    pub fn snapshot(&self) -> PersistedAcuObjectSnapshot {
        PersistedAcuObjectSnapshot {
            payload_wire_hex: hex::encode(&self.payload_wire),
            sidecar: self.sidecar.clone(),
            guard: self.guard.clone(),
            committed_version: self.committed_version,
            policy_signature: self.policy_signature.clone(),
            receipts: self.receipts.clone(),
            applied_ops: self.applied_ops.clone(),
        }
    }

    /// Simulates a full process restart / binary upgrade from persisted snapshot bytes,
    /// verifying policy signature, receipt chain, epoch floor, and sidecar invariants!
    pub fn restore_from_snapshot(
        snap: PersistedAcuObjectSnapshot,
        registry: &AllowedSignersPqcAcuRegistry,
        min_expected_epoch_floor: u64,
    ) -> Result<Self, AcuTrackAError> {
        let payload_wire =
            hex::decode(&snap.payload_wire_hex).map_err(|_| AcuTrackAError::Malformed)?;
        let payload = EncryptedCiPayload::from_bytes(&payload_wire)?;
        if snap.guard.min_policy_epoch_floor() < min_expected_epoch_floor
            || payload.acu_ciphertext.policy_epoch < snap.guard.min_policy_epoch_floor()
        {
            return Err(AcuTrackAError::EpochFloorViolation {
                attempted: payload.acu_ciphertext.policy_epoch,
                floor: min_expected_epoch_floor.max(snap.guard.min_policy_epoch_floor()),
            });
        }
        if !snap
            .guard
            .active_profile()
            .preserves_dynamic_policy_evolution()
        {
            return Err(AcuTrackAError::DynamicPolicyEvolutionDropRefused);
        }
        // Revoked-seat non-revival invariant on restore: no active row may belong to a seat
        // already permanently revoked in the registry!
        let revoked = registry.revoked_seats();
        if payload
            .acu_ciphertext
            .rows
            .iter()
            .any(|r| revoked.contains(&r.seat_id))
        {
            return Err(AcuTrackAError::SeatPermanentlyRevoked(
                "restored ciphertext attempted to revive revoked seat".into(),
            ));
        }
        snap.policy_signature.verify(&payload, registry)?;
        let immutable_aead_blake3 = payload.immutable_aead_blake3();
        let expected_obj_hex = hex::encode(payload.acu_ciphertext.object_digest);
        let current_acu_hash_hex =
            hex::encode(blake3::hash(&payload.acu_ciphertext.to_bytes()).as_bytes());
        // Codex H-04: strictly reconcile committed_version, applied_ops, and current payload header
        // against the cryptographically verified ML-DSA-65 PolicyEvolutionReceiptV2 chain!
        if snap.receipts.is_empty() {
            return Err(AcuTrackAError::EvolutionChainBroken);
        }
        let mut prev_hash = [0u8; 32];
        let mut expected_ver = 0u64;
        let mut reconstructed_ops: BTreeMap<String, (u64, String)> = BTreeMap::new();
        for r in &snap.receipts {
            expected_ver += 1;
            if r.committed_version != expected_ver || r.object_digest_hex != expected_obj_hex {
                return Err(AcuTrackAError::EvolutionChainBroken);
            }
            r.verify(prev_hash, immutable_aead_blake3, registry)?;
            if expected_ver > 1
                && reconstructed_ops
                    .insert(
                        r.op_id.clone(),
                        (r.committed_version, r.params_digest_hex.clone()),
                    )
                    .is_some()
            {
                return Err(AcuTrackAError::EvolutionChainBroken);
            }
            prev_hash = r.receipt_blake3();
        }
        let last_receipt = snap
            .receipts
            .last()
            .ok_or(AcuTrackAError::EvolutionChainBroken)?;
        if snap.committed_version != expected_ver
            || snap.applied_ops != reconstructed_ops
            || last_receipt.to_epoch != payload.acu_ciphertext.policy_epoch
            || last_receipt.post_acu_header_blake3_hex != current_acu_hash_hex
        {
            return Err(AcuTrackAError::EvolutionChainBroken);
        }
        if let Some(ref sc) = snap.sidecar {
            sc.validate()?;
            if sc.object_digest_hex != expected_obj_hex
                || sc.policy_epoch != payload.acu_ciphertext.policy_epoch
                || sc.immutable_aead_blake3_hex != hex::encode(immutable_aead_blake3)
                || sc.acu_seat_id != payload.acu_ciphertext.acu_seat_id
            {
                return Err(AcuTrackAError::PureMlKem768SidecarFailed);
            }
            if sc.capsules.iter().any(|c| revoked.contains(&c.seat_id)) {
                return Err(AcuTrackAError::SeatPermanentlyRevoked(
                    "restored sidecar attempted to revive revoked seat".into(),
                ));
            }
        }
        Ok(Self {
            payload_wire,
            sidecar: snap.sidecar,
            guard: snap.guard,
            committed_version: expected_ver,
            active_lease: None,
            next_lease_token: 1,
            policy_signature: snap.policy_signature,
            receipts: snap.receipts,
            applied_ops: reconstructed_ops,
            immutable_aead_blake3,
        })
    }

    pub fn acquire_writer_lease(
        &mut self,
        holder_seat_id: &str,
    ) -> Result<SinglePolicyWriterLease, AcuTrackAError> {
        if let Some(ref existing) = self.active_lease {
            return Err(AcuTrackAError::ConcurrentPolicyWriterConflict {
                holder: existing.holder_seat_id.clone(),
            });
        }
        let lease = SinglePolicyWriterLease {
            holder_seat_id: holder_seat_id.to_owned(),
            lease_token: self.next_lease_token,
        };
        self.next_lease_token += 1;
        self.active_lease = Some(lease.clone());
        Ok(lease)
    }

    pub fn release_writer_lease(
        &mut self,
        lease: &SinglePolicyWriterLease,
    ) -> Result<(), AcuTrackAError> {
        if self.active_lease.as_ref() != Some(lease) {
            return Err(AcuTrackAError::InvalidWriterLease);
        }
        self.active_lease = None;
        Ok(())
    }

    /// Validated profile transition (Codex M-04: no raw `guard_mut()` escape hatch).
    pub fn transition_profile(
        &mut self,
        target: AcuTrackAProfile,
        new_epoch_floor: u64,
    ) -> Result<(), AcuTrackAError> {
        self.guard.transition_to(target, new_epoch_floor)
    }

    pub fn guard(&self) -> &AcuProfileTransitionGuard {
        &self.guard
    }

    pub fn payload(&self) -> Result<EncryptedCiPayload, AcuTrackAError> {
        Ok(EncryptedCiPayload::from_bytes(&self.payload_wire)?)
    }

    pub fn sidecar(&self) -> Option<&PureMlKem768NonAcuSidecar> {
        self.sidecar.as_ref()
    }

    pub fn attach_sidecar(
        &mut self,
        sidecar: PureMlKem768NonAcuSidecar,
    ) -> Result<(), AcuTrackAError> {
        sidecar.validate()?;
        let payload = self.payload()?;
        if sidecar.object_digest_hex != hex::encode(payload.acu_ciphertext.object_digest)
            || sidecar.policy_epoch != payload.acu_ciphertext.policy_epoch
            || sidecar.immutable_aead_blake3_hex != hex::encode(self.immutable_aead_blake3)
            || sidecar.acu_seat_id != payload.acu_ciphertext.acu_seat_id
        {
            return Err(AcuTrackAError::PureMlKem768SidecarFailed);
        }
        self.sidecar = Some(sidecar);
        Ok(())
    }

    pub fn committed_version(&self) -> u64 {
        self.committed_version
    }

    pub fn receipts(&self) -> &[PolicyEvolutionReceiptV2] {
        &self.receipts
    }

    pub fn immutable_aead_blake3(&self) -> [u8; 32] {
        self.immutable_aead_blake3
    }

    /// Executes an atomic single-writer policy evolution with idempotency retry safety
    /// (`op_id` + `params_digest`), guaranteeing exactly one committed version per operation
    /// and unchanged `immutable_aead_blake3`.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_evolution<F>(
        &mut self,
        lease: &SinglePolicyWriterLease,
        op_id: &str,
        params_digest_hex: &str,
        kind: PolicyEvolutionKind,
        operator_mldsa_seed: &MlDsa65Seed,
        mutate_fn: F,
    ) -> Result<u64, AcuTrackAError>
    where
        F: FnOnce(
            &mut EncryptedCiPayload,
            &mut Option<PureMlKem768NonAcuSidecar>,
        ) -> Result<(), AcuTrackAError>,
    {
        if self.active_lease.as_ref() != Some(lease) {
            return Err(AcuTrackAError::InvalidWriterLease);
        }
        if let Some((prev_ver, prev_params)) = self.applied_ops.get(op_id) {
            if prev_params == params_digest_hex {
                return Ok(*prev_ver);
            }
            return Err(AcuTrackAError::OperationIdConflict {
                op_id: op_id.to_owned(),
            });
        }

        let mut working = EncryptedCiPayload::from_bytes(&self.payload_wire)?;
        let from_epoch = working.acu_ciphertext.policy_epoch;
        let mut working_sidecar = self.sidecar.clone();
        mutate_fn(&mut working, &mut working_sidecar)?;

        if working.immutable_aead_blake3() != self.immutable_aead_blake3 {
            return Err(AcuTrackAError::EvolutionChainBroken);
        }
        if working.acu_ciphertext.policy_epoch < from_epoch {
            return Err(AcuTrackAError::EpochFloorViolation {
                attempted: working.acu_ciphertext.policy_epoch,
                floor: from_epoch,
            });
        }
        if let Some(ref sc) = working_sidecar {
            sc.validate()?;
            if sc.object_digest_hex != hex::encode(working.acu_ciphertext.object_digest)
                || sc.policy_epoch != working.acu_ciphertext.policy_epoch
                || sc.immutable_aead_blake3_hex != hex::encode(self.immutable_aead_blake3)
                || sc.acu_seat_id != working.acu_ciphertext.acu_seat_id
            {
                return Err(AcuTrackAError::PureMlKem768SidecarFailed);
            }
        }

        let next_version = self.committed_version + 1;
        let prev_receipt_hash = self
            .receipts
            .last()
            .map(PolicyEvolutionReceiptV2::receipt_blake3)
            .unwrap_or([0u8; 32]);
        let receipt = PolicyEvolutionReceiptV2::sign(
            op_id,
            params_digest_hex,
            kind,
            next_version,
            from_epoch,
            &working,
            prev_receipt_hash,
            &lease.holder_seat_id,
            operator_mldsa_seed,
        )?;
        let new_sig =
            AcuPolicySignatureV2::sign(&lease.holder_seat_id, &working, operator_mldsa_seed)?;
        let new_wire = working.to_bytes();

        self.payload_wire = new_wire;
        self.sidecar = working_sidecar;
        self.committed_version = next_version;
        self.guard
            .raise_epoch_floor(working.acu_ciphertext.policy_epoch);
        self.policy_signature = new_sig;
        self.receipts.push(receipt);
        self.applied_ops.insert(
            op_id.to_owned(),
            (next_version, params_digest_hex.to_owned()),
        );
        Ok(next_version)
    }

    /// Issues a Track A ACU partial share ONLY after enforcing registry active state (refusing
    /// both `SeatLocallyStopped` and `SeatPermanentlyRevoked`) and returns an `ML-DSA-65`-signed
    /// audit record alongside the `PartialDecryptionShare`.
    pub fn issue_acu_share_for_requester(
        &self,
        request: &AcuShareRpcRequestV3,
        acu_secret: &SeatSecretKey,
        acu_mldsa_seed: &MlDsa65Seed,
        registry: &AllowedSignersPqcAcuRegistry,
    ) -> Result<(PartialDecryptionShare, AcuAuditRecordV2), AcuTrackAError> {
        let _req_rec = registry.get_active_for_share(&request.requester_seat)?;
        let payload = self.payload()?;
        if hex::encode(payload.acu_ciphertext.object_digest) != request.object_digest_hex
            || payload.acu_ciphertext.policy_epoch != request.policy_epoch
        {
            return Err(AcuTrackAError::Acu(AcuError::EpochMismatch {
                expected: payload.acu_ciphertext.policy_epoch,
                actual: request.policy_epoch,
            }));
        }
        // Verify requester still holds a row in the current epoch ciphertext
        if !payload
            .acu_ciphertext
            .rows
            .iter()
            .any(|r| r.seat_id == request.requester_seat)
        {
            return Err(AcuTrackAError::Acu(AcuError::SeatRevoked(
                request.requester_seat.clone(),
            )));
        }
        let acu_row = payload
            .acu_ciphertext
            .rows
            .iter()
            .find(|r| r.seat_id == acu_secret.seat_id)
            .ok_or_else(|| AcuTrackAError::UnknownSeat(acu_secret.seat_id.clone()))?;
        let share =
            acu_partial_decrypt_at_epoch(acu_row, acu_secret, payload.acu_ciphertext.policy_epoch);
        let audit = AcuAuditRecordV2::sign(
            &request.request_id,
            &request.requester_seat,
            &payload.acu_ciphertext.object_digest,
            payload.acu_ciphertext.policy_epoch,
            true,
            "track_a_authorized_share",
            &acu_secret.seat_id,
            acu_mldsa_seed,
        )?;
        Ok((share, audit))
    }
}

/// Helper re-exporting evolution primitives used in Track A continuity orchestrations.
pub fn evolve_seat_insertion(
    ct: &mut AcuCiphertext,
    acu_sk: &SeatSecretKey,
    new_seat_id: &str,
    row_vec: Vec<bls12_381::Scalar>,
    shares: &[CoalitionInsertionRowShare],
    seat_keys: &BTreeMap<String, SeatPublicKey>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<usize, AcuError> {
    insert_authorized_seat(ct, acu_sk, new_seat_id, row_vec, shares, seat_keys, rng)
}

pub fn evolve_warm_fork(
    ct: &mut AcuCiphertext,
    acu_sk: &SeatSecretKey,
    wf_req: &WarmForkRequest,
    seat_keys: &BTreeMap<String, SeatPublicKey>,
) -> Result<usize, AcuError> {
    insert_sibling_key(ct, acu_sk, wf_req, seat_keys)
}

pub fn evolve_threshold_escalation(
    ct: &mut AcuCiphertext,
    acu_sk: &SeatSecretKey,
    row_indices: &[usize],
    delta_t: usize,
    seat_keys: &BTreeMap<String, SeatPublicKey>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(), AcuError> {
    escalate_threshold(ct, acu_sk, row_indices, delta_t, seat_keys, rng)
}

pub fn evolve_revocation(
    ct: &mut AcuCiphertext,
    acu_sk: &SeatSecretKey,
    revoked_seats: &[&str],
    seat_keys: &BTreeMap<String, SeatPublicKey>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(), AcuError> {
    revoke_and_rerandomize(ct, acu_sk, revoked_seats, seat_keys, rng)
}

pub fn evolve_emergency_lock(
    ct: &mut AcuCiphertext,
    acu_sk: &SeatSecretKey,
    revoked_seats: &[&str],
    seat_keys: &BTreeMap<String, SeatPublicKey>,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(), AcuError> {
    emergency_lock_and_rerandomize(ct, acu_sk, revoked_seats, seat_keys, rng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::DEFAULT_CISO_ACU_ID;
    use bls12_381::Scalar;
    use rand_core::OsRng;
    use sha2::{Digest, Sha256};

    // Genuine pre-upgrade Epoch 1 `CHWGAEA2`/`CHWGACU3` fixture generated directly by an untouched
    // clean baseline build (`3020a812bfac1a8dbd1b076b0d4cf620a5172033`), closing Codex M-03!
    const BASELINE_3020A812_EP1_WIRE: &[u8] =
        include_bytes!("../tests/fixtures/baseline-3020a812-ep1.bin");
    const BASELINE_3020A812_EP1_SHA256: &str =
        "289bcba759ef028f8fb9b5965a7fa0840f265544556d60bf5ed9a1f7674688d4";
    const BASELINE_3020A812_EP1_IMMUTABLE_BLAKE3: &str =
        "baed2bb50c08aa6a1784e7e050fb3847b85572cd4dc0913ee849ed3e4043cf3a";
    const SAMPLE_SECRET_DOC: &[u8] = br#"{"ticket":"CHWG-PQC-01","check":18,"producer":"3020a812bfac1a8dbd1b076b0d4cf620a5172033","secret":"baseline-3020a812-epoch1-continuity-fixture"}"#;

    #[test]
    fn check_18_acu_track_a_preexisting_object_epochs_1_to_5_upgrade_continuity() {
        let mut rng = OsRng;
        // Exact deterministic non-secret synthetic test seat keys matching baseline `3020a812` producer
        let (sk_acu, pk_acu) = SeatSecretKey::from_scalar_and_pq_seed(
            DEFAULT_CISO_ACU_ID,
            Scalar::from(0x1001u64),
            [0xA0; 32],
        )
        .unwrap();
        let (sk_a, pk_a) = SeatSecretKey::from_scalar_and_pq_seed(
            "branch:alpha",
            Scalar::from(0x1002u64),
            [0xA1; 32],
        )
        .unwrap();
        let (sk_b, pk_b) = SeatSecretKey::from_scalar_and_pq_seed(
            "branch:beta",
            Scalar::from(0x1003u64),
            [0xA2; 32],
        )
        .unwrap();
        let (sk_c, pk_c) = SeatSecretKey::generate("branch:gamma", &mut rng).unwrap();
        let (sk_d, pk_d) = SeatSecretKey::generate("branch:delta", &mut rng).unwrap();

        let mldsa_acu = MlDsa65Seed::from_bytes([0x10; 32]).unwrap();
        let mldsa_a = MlDsa65Seed::from_bytes([0x11; 32]).unwrap();
        let mldsa_b = MlDsa65Seed::from_bytes([0x12; 32]).unwrap();
        let mldsa_c = MlDsa65Seed::from_bytes([0x13; 32]).unwrap();
        let mldsa_d = MlDsa65Seed::from_bytes([0x14; 32]).unwrap();
        let mldsa_relay = MlDsa65Seed::from_bytes([0x19; 32]).unwrap();

        let mlkem_a = KemSeed::from_bytes(HpkeKemSuite::MlKem768, [0x21; 32]).unwrap();
        let mlkem_b = KemSeed::from_bytes(HpkeKemSuite::MlKem768, [0x22; 32]).unwrap();
        let mlkem_c = KemSeed::from_bytes(HpkeKemSuite::MlKem768, [0x23; 32]).unwrap();
        let mlkem_d = KemSeed::from_bytes(HpkeKemSuite::MlKem768, [0x24; 32]).unwrap();
        let rpc_acu_xwing = KemSeed::from_bytes(HpkeKemSuite::XWing, [0x31; 32]).unwrap();
        let rpc_acu_mlkem = KemSeed::from_bytes(HpkeKemSuite::MlKem768, [0x32; 32]).unwrap();

        let mut registry = AllowedSignersPqcAcuRegistry::new();
        registry
            .register_seat(
                DEFAULT_CISO_ACU_ID,
                mldsa_acu.verifying_key(),
                pk_acu.clone(),
                None,
            )
            .unwrap();
        registry
            .register_seat(
                "branch:alpha",
                mldsa_a.verifying_key(),
                pk_a.clone(),
                Some(mlkem_a.public_key()),
            )
            .unwrap();
        registry
            .register_seat(
                "branch:beta",
                mldsa_b.verifying_key(),
                pk_b.clone(),
                Some(mlkem_b.public_key()),
            )
            .unwrap();
        registry
            .register_seat(
                "branch:gamma",
                mldsa_c.verifying_key(),
                pk_c.clone(),
                Some(mlkem_c.public_key()),
            )
            .unwrap();
        registry
            .register_seat(
                "branch:delta",
                mldsa_d.verifying_key(),
                pk_d.clone(),
                Some(mlkem_d.public_key()),
            )
            .unwrap();

        let all_seat_keys = registry.active_acu_keys();

        // 0. GENUINE PRE-EXISTING EPOCH 1 OBJECT PRODUCED BY UNTOUCHED BASELINE `3020a812`!
        // Policy: `(branch:alpha OR branch:beta) AND acu:98939834`
        assert_eq!(
            hex::encode(Sha256::digest(BASELINE_3020A812_EP1_WIRE)),
            BASELINE_3020A812_EP1_SHA256
        );
        let author_sig_v2 = SeatAuthorSignV2::sign(
            "branch:alpha",
            "msg-preexisting-01",
            1_798_000_000_000,
            SAMPLE_SECRET_DOC,
            &mldsa_a,
        )
        .unwrap();
        author_sig_v2.verify(SAMPLE_SECRET_DOC, &registry).unwrap();

        let preexisting_ep1 = EncryptedCiPayload::from_bytes(BASELINE_3020A812_EP1_WIRE).unwrap();
        let ep1_immutable_hash = preexisting_ep1.immutable_aead_blake3();
        assert_eq!(
            hex::encode(ep1_immutable_hash),
            BASELINE_3020A812_EP1_IMMUTABLE_BLAKE3
        );
        let preexisting_wire = BASELINE_3020A812_EP1_WIRE.to_vec();

        // 1. PROFILE-DROP GUARD (Codex M-04 encapsulated): attempting to drop dynamic policy evolution
        // MUST fail BEFORE state mutation!
        let mut guard =
            AcuProfileTransitionGuard::new(AcuTrackAProfile::TrackADualVerify, 1).unwrap();
        let guard_before = guard.clone();
        assert_eq!(
            guard.transition_to(AcuTrackAProfile::StaticNoEvolutionRejected, 1),
            Err(AcuTrackAError::DynamicPolicyEvolutionDropRefused)
        );
        assert_eq!(
            guard, guard_before,
            "blocked profile drop must not mutate state!"
        );
        // Upgrade DualVerify -> TrackAStrictPqc succeeds; downgrading back fails!
        guard
            .transition_to(AcuTrackAProfile::TrackAStrictPqc, 1)
            .unwrap();
        assert_eq!(
            guard.transition_to(AcuTrackAProfile::TrackADualVerify, 1),
            Err(AcuTrackAError::ProfileDowngradeRefused)
        );

        let mut store = AcuObjectLifecycleStore::adopt_preexisting_object(
            preexisting_wire,
            guard,
            DEFAULT_CISO_ACU_ID,
            &mldsa_acu,
        )
        .unwrap();
        // Store-level encapsulated transition guard also refuses evolution-dropping profile pre-mutation!
        assert_eq!(
            store.transition_profile(AcuTrackAProfile::StaticNoEvolutionRejected, 1),
            Err(AcuTrackAError::DynamicPolicyEvolutionDropRefused)
        );
        assert_eq!(
            store.guard().active_profile(),
            AcuTrackAProfile::TrackAStrictPqc
        );

        // Attach pure ML-KEM-768 (0x0041) non-ACU sidecar for Epoch 1 seats (0 ACU rows!).
        let sidecar_secret = [0x99u8; 32];
        let ep1_sidecar = PureMlKem768NonAcuSidecar::create(
            &store.payload().unwrap(),
            &[
                ("branch:alpha", &mlkem_a.public_key()),
                ("branch:beta", &mlkem_b.public_key()),
            ],
            &sidecar_secret,
        )
        .unwrap();
        assert_eq!(
            *ep1_sidecar.open_for_seat("branch:alpha", &mlkem_a).unwrap(),
            sidecar_secret
        );
        store.attach_sidecar(ep1_sidecar).unwrap();

        // Setup CHWGHPKE v3 blind-relay share RPC channel (X-Wing + pure ML-KEM-768)
        let mut origin_ring = OriginKeyRingV3::new();
        for s in [&mldsa_acu, &mldsa_a, &mldsa_b, &mldsa_c, &mldsa_d] {
            origin_ring.enroll(s.verifying_key());
        }
        let mut relay_ring = RelayKeyRingV3::new();
        relay_ring.enroll(mldsa_relay.verifying_key());
        let mut rpc_xwing = AcuShareRpcV3::new(origin_ring.clone(), relay_ring.clone());
        let mut rpc_mlkem = AcuShareRpcV3::new(origin_ring.clone(), relay_ring.clone());
        let room_secret = [0x77; 32];
        let now_us = 1_798_000_000_000_000u64;

        // Epoch 1 share issuance via CHWGHPKE v3 (X-Wing 0x647a) -> alpha decrypts; cache ep1 ACU share!
        let req_ep1 = AcuShareRpcRequestV3 {
            request_id: "req-ep1-alpha".into(),
            requester_seat: "branch:alpha".into(),
            object_digest_hex: hex::encode(store.payload().unwrap().acu_ciphertext.object_digest),
            policy_epoch: 1,
        };
        let req_ep1_wire = AcuShareRpcV3::seal_relayed_json(
            &req_ep1,
            &room_secret,
            &mldsa_a,
            &mldsa_relay,
            &origin_ring,
            &rpc_acu_xwing.public_key(),
            1,
            now_us + 1_000,
        )
        .unwrap();
        let opened_req_ep1: AcuShareRpcRequestV3 = rpc_xwing
            .open_relayed_json(&req_ep1_wire, &rpc_acu_xwing, now_us + 2_000)
            .unwrap();
        let (cached_acu_share_ep1, audit_ep1) = store
            .issue_acu_share_for_requester(&opened_req_ep1, &sk_acu, &mldsa_acu, &registry)
            .unwrap();
        audit_ep1.verify(&registry).unwrap();
        let p_ep1 = store.payload().unwrap();
        let d_a_ep1 = acu_partial_decrypt_at_epoch(&p_ep1.acu_ciphertext.rows[0], &sk_a, 1);
        assert_eq!(
            p_ep1
                .decrypt_with_local_key(
                    &[d_a_ep1, cached_acu_share_ep1.clone()],
                    &sk_a,
                    &all_seat_keys
                )
                .unwrap(),
            SAMPLE_SECRET_DOC
        );
        // Gamma is NOT authorized in Epoch 1!
        let req_ep1_gamma = AcuShareRpcRequestV3 {
            request_id: "req-ep1-gamma".into(),
            requester_seat: "branch:gamma".into(),
            object_digest_hex: hex::encode(p_ep1.acu_ciphertext.object_digest),
            policy_epoch: 1,
        };
        assert!(
            store
                .issue_acu_share_for_requester(&req_ep1_gamma, &sk_acu, &mldsa_acu, &registry)
                .is_err()
        );

        // === EPOCH 1 -> EPOCH 2 (Seat Insertion: append `branch:gamma`) + Single-Writer Conflict ===
        let snap1 = store.snapshot();
        store = AcuObjectLifecycleStore::restore_from_snapshot(snap1, &registry, 1).unwrap();
        let lease = store.acquire_writer_lease(DEFAULT_CISO_ACU_ID).unwrap();
        // Second concurrent policy writer MUST fail closed!
        assert!(matches!(
            store.acquire_writer_lease("branch:rogue-writer"),
            Err(AcuTrackAError::ConcurrentPolicyWriterConflict { .. })
        ));

        let v2 = store
            .apply_evolution(
                &lease,
                "op-ep1-to-ep2-insert-gamma",
                "insert:branch:gamma",
                PolicyEvolutionKind::SeatInsertion,
                &mldsa_acu,
                |p, sc| {
                    let alpha_vec = p.acu_ciphertext.rows[0].matrix_row.clone();
                    let c_alpha =
                        CoalitionInsertionRowShare::issue_for_row(&p.acu_ciphertext, 0, &sk_a)?;
                    let c_acu =
                        CoalitionInsertionRowShare::issue_for_row(&p.acu_ciphertext, 2, &sk_acu)?;
                    evolve_seat_insertion(
                        &mut p.acu_ciphertext,
                        &sk_acu,
                        "branch:gamma",
                        alpha_vec,
                        &[c_alpha, c_acu],
                        &all_seat_keys,
                        &mut rng,
                    )?;
                    let pq_alpha = p.decapsulate_pq_shares_for_seat(&sk_a)?;
                    let pq_alpha_vec = p.pq_header.as_ref().unwrap().rows[0].matrix_row.clone();
                    p.insert_authorized_pq_seat(
                        "branch:gamma",
                        pq_alpha_vec,
                        &pq_alpha,
                        &all_seat_keys,
                        &mut rng,
                    )?;
                    if let Some(cur) = sc.as_ref() {
                        *sc = Some(cur.rewrap_for_epoch(
                            p.acu_ciphertext.policy_epoch,
                            &[
                                ("branch:alpha", &mlkem_a.public_key()),
                                ("branch:beta", &mlkem_b.public_key()),
                                ("branch:gamma", &mlkem_c.public_key()),
                            ],
                            &sidecar_secret,
                        )?);
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(v2, 2);
        // Retry with same op_id + params returns identical single committed version (no double bump)!
        let v2_retry = store
            .apply_evolution(
                &lease,
                "op-ep1-to-ep2-insert-gamma",
                "insert:branch:gamma",
                PolicyEvolutionKind::SeatInsertion,
                &mldsa_acu,
                |_, _| panic!("idempotent retry must not re-run mutation"),
            )
            .unwrap();
        assert_eq!(v2_retry, 2);
        // Conflicting params under same op_id MUST fail closed!
        assert!(matches!(
            store.apply_evolution(
                &lease,
                "op-ep1-to-ep2-insert-gamma",
                "insert:branch:evil",
                PolicyEvolutionKind::SeatInsertion,
                &mldsa_acu,
                |_, _| Ok(()),
            ),
            Err(AcuTrackAError::OperationIdConflict { .. })
        ));
        store.release_writer_lease(&lease).unwrap();

        // Simulate restart/upgrade after Epoch 2!
        let snap2 = store.snapshot();
        // Codex H-04: tampered committed_version, tampered applied_ops, or mismatched sidecar
        // metadata in persisted snapshot MUST fail closed against authenticated receipts!
        let mut tampered_ver = snap2.clone();
        tampered_ver.committed_version = 99;
        assert_eq!(
            AcuObjectLifecycleStore::restore_from_snapshot(tampered_ver, &registry, 2).err(),
            Some(AcuTrackAError::EvolutionChainBroken)
        );
        let mut tampered_ops = snap2.clone();
        tampered_ops.applied_ops.insert(
            "op-ep1-to-ep2-insert-gamma".into(),
            (2, "tampered-params".into()),
        );
        assert_eq!(
            AcuObjectLifecycleStore::restore_from_snapshot(tampered_ops, &registry, 2).err(),
            Some(AcuTrackAError::EvolutionChainBroken)
        );
        let mut tampered_sc = snap2.clone();
        tampered_sc.sidecar.as_mut().unwrap().policy_epoch = 99;
        assert_eq!(
            AcuObjectLifecycleStore::restore_from_snapshot(tampered_sc, &registry, 2).err(),
            Some(AcuTrackAError::PureMlKem768SidecarFailed)
        );
        store = AcuObjectLifecycleStore::restore_from_snapshot(snap2, &registry, 2).unwrap();
        let p_ep2 = store.payload().unwrap();
        assert_eq!(p_ep2.acu_ciphertext.policy_epoch, 2);
        assert_eq!(p_ep2.immutable_aead_blake3(), ep1_immutable_hash);
        // Cached Epoch 1 ACU share MUST fail at Epoch 2!
        let d_c_ep2 = acu_partial_decrypt_at_epoch(&p_ep2.acu_ciphertext.rows[3], &sk_c, 2);
        assert!(matches!(
            p_ep2.decrypt_with_local_key(
                &[d_c_ep2.clone(), cached_acu_share_ep1],
                &sk_c,
                &all_seat_keys
            ),
            Err(AcuError::EpochMismatch {
                expected: 2,
                actual: 1
            })
        ));
        // Fresh Epoch 2 ACU share lets `branch:gamma` decrypt cleanly!
        let d_acu_ep2 = acu_partial_decrypt_at_epoch(&p_ep2.acu_ciphertext.rows[2], &sk_acu, 2);
        assert_eq!(
            p_ep2
                .decrypt_with_local_key(&[d_c_ep2, d_acu_ep2], &sk_c, &all_seat_keys)
                .unwrap(),
            SAMPLE_SECRET_DOC
        );
        assert_eq!(
            *store
                .sidecar()
                .unwrap()
                .open_for_seat("branch:gamma", &mlkem_c)
                .unwrap(),
            sidecar_secret
        );

        // === EPOCH 2 -> EPOCH 3 (Warm-Fork Sibling: `branch:delta` sibling of `branch:beta`) ===
        let lease = store.acquire_writer_lease(DEFAULT_CISO_ACU_ID).unwrap();
        let v3 = store
            .apply_evolution(
                &lease,
                "op-ep2-to-ep3-warm-fork-delta",
                "warmfork:beta->delta",
                PolicyEvolutionKind::WarmForkSibling,
                &mldsa_acu,
                |p, sc| {
                    let wf = WarmForkRequest::create(&p.acu_ciphertext, 1, &sk_b, &pk_d, &mut rng)?;
                    evolve_warm_fork(&mut p.acu_ciphertext, &sk_acu, &wf, &all_seat_keys)?;
                    p.attach_pq_sibling_capsule(&sk_b, &pk_d, &mut rng)?;
                    if let Some(cur) = sc.as_ref() {
                        *sc = Some(cur.rewrap_for_epoch(
                            p.acu_ciphertext.policy_epoch,
                            &[
                                ("branch:alpha", &mlkem_a.public_key()),
                                ("branch:beta", &mlkem_b.public_key()),
                                ("branch:gamma", &mlkem_c.public_key()),
                                ("branch:delta", &mlkem_d.public_key()),
                            ],
                            &sidecar_secret,
                        )?);
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(v3, 3);
        store.release_writer_lease(&lease).unwrap();
        store =
            AcuObjectLifecycleStore::restore_from_snapshot(store.snapshot(), &registry, 3).unwrap();
        let p_ep3 = store.payload().unwrap();
        assert_eq!(p_ep3.acu_ciphertext.policy_epoch, 3);
        assert_eq!(p_ep3.immutable_aead_blake3(), ep1_immutable_hash);
        let d_d_ep3 = acu_partial_decrypt_at_epoch(&p_ep3.acu_ciphertext.rows[4], &sk_d, 3);
        let d_acu_ep3 = acu_partial_decrypt_at_epoch(&p_ep3.acu_ciphertext.rows[2], &sk_acu, 3);
        assert_eq!(
            p_ep3
                .decrypt_with_local_key(&[d_d_ep3, d_acu_ep3], &sk_d, &all_seat_keys)
                .unwrap(),
            SAMPLE_SECRET_DOC
        );

        // === EPOCH 3 -> EPOCH 4 (Threshold Escalation: 1-of-4 -> 2-of-4) ===
        let lease = store.acquire_writer_lease(DEFAULT_CISO_ACU_ID).unwrap();
        let v4 = store
            .apply_evolution(
                &lease,
                "op-ep3-to-ep4-escalate-2of4",
                "escalate:[0,1,3,4]+1",
                PolicyEvolutionKind::ThresholdEscalation,
                &mldsa_acu,
                |p, sc| {
                    evolve_threshold_escalation(
                        &mut p.acu_ciphertext,
                        &sk_acu,
                        &[0, 1, 3, 4],
                        1,
                        &all_seat_keys,
                        &mut rng,
                    )?;
                    if let Some(cur) = sc.as_ref() {
                        *sc = Some(cur.rewrap_for_epoch(
                            p.acu_ciphertext.policy_epoch,
                            &[
                                ("branch:alpha", &mlkem_a.public_key()),
                                ("branch:beta", &mlkem_b.public_key()),
                                ("branch:gamma", &mlkem_c.public_key()),
                                ("branch:delta", &mlkem_d.public_key()),
                            ],
                            &sidecar_secret,
                        )?);
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(v4, 4);
        store.release_writer_lease(&lease).unwrap();
        let snap4 = store.snapshot();
        store =
            AcuObjectLifecycleStore::restore_from_snapshot(snap4.clone(), &registry, 4).unwrap();
        let p_ep4 = store.payload().unwrap();
        assert_eq!(p_ep4.acu_ciphertext.policy_epoch, 4);
        assert_eq!(p_ep4.immutable_aead_blake3(), ep1_immutable_hash);
        let d_a_ep4 = acu_partial_decrypt_at_epoch(&p_ep4.acu_ciphertext.rows[0], &sk_a, 4);
        let d_b_ep4 = acu_partial_decrypt_at_epoch(&p_ep4.acu_ciphertext.rows[1], &sk_b, 4);
        let d_acu_ep4 = acu_partial_decrypt_at_epoch(&p_ep4.acu_ciphertext.rows[2], &sk_acu, 4);
        // 1 branch + ACU MUST fail under 2-of-4!
        assert_eq!(
            p_ep4.decrypt_with_local_key(
                &[d_a_ep4.clone(), d_acu_ep4.clone()],
                &sk_a,
                &all_seat_keys
            ),
            Err(AcuError::PolicyNotSatisfied)
        );
        // 2 branches + ACU succeeds!
        let mut pq_ab = p_ep4.decapsulate_pq_shares_for_seat(&sk_a).unwrap();
        pq_ab.extend(p_ep4.decapsulate_pq_shares_for_seat(&sk_b).unwrap());
        assert_eq!(
            p_ep4
                .decrypt(&[d_a_ep4, d_b_ep4, d_acu_ep4], &pq_ab, &all_seat_keys)
                .unwrap(),
            SAMPLE_SECRET_DOC
        );

        // DISTINCT LOCAL STOP TEST: stopping `branch:alpha` locally refuses share issuance WITHOUT
        // mutating policy_epoch, committed_version, or revoking `branch:alpha`!
        let ver_before_stop = store.committed_version();
        registry.set_local_stop("branch:alpha", true).unwrap();
        let req_ep4_stopped = AcuShareRpcRequestV3 {
            request_id: "req-ep4-alpha-stopped".into(),
            requester_seat: "branch:alpha".into(),
            object_digest_hex: hex::encode(p_ep4.acu_ciphertext.object_digest),
            policy_epoch: 4,
        };
        assert_eq!(
            store.issue_acu_share_for_requester(&req_ep4_stopped, &sk_acu, &mldsa_acu, &registry),
            Err(AcuTrackAError::SeatLocallyStopped("branch:alpha".into()))
        );
        assert_eq!(store.committed_version(), ver_before_stop);
        assert_eq!(store.payload().unwrap().acu_ciphertext.policy_epoch, 4);
        // Clearing local stop allows alpha again (proving local stop != revocation!)
        registry.set_local_stop("branch:alpha", false).unwrap();
        store
            .issue_acu_share_for_requester(&req_ep4_stopped, &sk_acu, &mldsa_acu, &registry)
            .unwrap();

        // === EPOCH 4 -> EPOCH 5 (Committed Revocation: `branch:alpha` & `branch:delta`) ===
        let lease = store.acquire_writer_lease(DEFAULT_CISO_ACU_ID).unwrap();
        let v5 = store
            .apply_evolution(
                &lease,
                "op-ep4-to-ep5-revoke-alpha-delta",
                "revoke:alpha,delta",
                PolicyEvolutionKind::SeatRevocation,
                &mldsa_acu,
                |p, sc| {
                    evolve_revocation(
                        &mut p.acu_ciphertext,
                        &sk_acu,
                        &["branch:alpha", "branch:delta"],
                        &all_seat_keys,
                        &mut rng,
                    )?;
                    p.prune_revoked_pq_capsules(&["branch:alpha", "branch:delta"])?;
                    if let Some(cur) = sc.as_ref() {
                        *sc = Some(cur.rewrap_for_epoch(
                            p.acu_ciphertext.policy_epoch,
                            &[
                                ("branch:beta", &mlkem_b.public_key()),
                                ("branch:gamma", &mlkem_c.public_key()),
                            ],
                            &sidecar_secret,
                        )?);
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(v5, 5);
        store.release_writer_lease(&lease).unwrap();
        registry
            .commit_permanent_revocation("branch:alpha")
            .unwrap();
        registry
            .commit_permanent_revocation("branch:delta")
            .unwrap();

        // ANTI-REVIVAL RESTORE CHECK: attempting to restore Epoch 4 snapshot (which still contains
        // revoked `branch:alpha` & `branch:delta`) MUST FAIL CLOSED!
        assert!(matches!(
            AcuObjectLifecycleStore::restore_from_snapshot(snap4, &registry, 4),
            Err(AcuTrackAError::SeatPermanentlyRevoked(_))
        ));
        // Re-registering revoked `branch:alpha` MUST NOT revive it!
        assert!(matches!(
            registry.register_seat(
                "branch:alpha",
                mldsa_a.verifying_key(),
                pk_a.clone(),
                Some(mlkem_a.public_key())
            ),
            Err(AcuTrackAError::SeatPermanentlyRevoked(_))
        ));

        // Genuine Epoch 5 restore succeeds; route Epoch 5 share RPC via pure ML-KEM-768 CHWGHPKE v3!
        store =
            AcuObjectLifecycleStore::restore_from_snapshot(store.snapshot(), &registry, 5).unwrap();
        let p_ep5 = store.payload().unwrap();
        assert_eq!(p_ep5.acu_ciphertext.policy_epoch, 5);
        assert_eq!(p_ep5.immutable_aead_blake3(), ep1_immutable_hash);
        let req_ep5 = AcuShareRpcRequestV3 {
            request_id: "req-ep5-beta-mlkem768".into(),
            requester_seat: "branch:beta".into(),
            object_digest_hex: hex::encode(p_ep5.acu_ciphertext.object_digest),
            policy_epoch: 5,
        };
        let req_ep5_wire = AcuShareRpcV3::seal_relayed_json(
            &req_ep5,
            &room_secret,
            &mldsa_b,
            &mldsa_relay,
            &origin_ring,
            &rpc_acu_mlkem.public_key(),
            1,
            now_us + 10_000,
        )
        .unwrap();
        let opened_req_ep5: AcuShareRpcRequestV3 = rpc_mlkem
            .open_relayed_json(&req_ep5_wire, &rpc_acu_mlkem, now_us + 12_000)
            .unwrap();
        let (d_acu_ep5, audit_ep5) = store
            .issue_acu_share_for_requester(&opened_req_ep5, &sk_acu, &mldsa_acu, &registry)
            .unwrap();
        audit_ep5.verify(&registry).unwrap();

        let active_ep5_keys = registry.active_acu_keys();
        let d_b_ep5 = acu_partial_decrypt_at_epoch(&p_ep5.acu_ciphertext.rows[0], &sk_b, 5);
        let d_c_ep5 = acu_partial_decrypt_at_epoch(&p_ep5.acu_ciphertext.rows[2], &sk_c, 5);
        let mut pq_bc = p_ep5.decapsulate_pq_shares_for_seat(&sk_b).unwrap();
        pq_bc.extend(p_ep5.decapsulate_pq_shares_for_seat(&sk_c).unwrap());
        assert_eq!(
            p_ep5
                .decrypt(&[d_b_ep5, d_c_ep5, d_acu_ep5], &pq_bc, &active_ep5_keys)
                .unwrap(),
            SAMPLE_SECRET_DOC
        );
        // Sidecar also revoked alpha & delta while keeping beta & gamma!
        assert!(
            store
                .sidecar()
                .unwrap()
                .open_for_seat("branch:alpha", &mlkem_a)
                .is_err()
        );
        assert_eq!(
            *store
                .sidecar()
                .unwrap()
                .open_for_seat("branch:beta", &mlkem_b)
                .unwrap(),
            sidecar_secret
        );

        // === EPOCH 5 -> EPOCH 6 (Distinct Emergency Lock — locks all seats intentionally!) ===
        let lease = store.acquire_writer_lease(DEFAULT_CISO_ACU_ID).unwrap();
        let v6 = store
            .apply_evolution(
                &lease,
                "op-ep5-to-ep6-emergency-lock",
                "emergency_lock:all",
                PolicyEvolutionKind::EmergencyLock,
                &mldsa_acu,
                |p, sc| {
                    evolve_emergency_lock(
                        &mut p.acu_ciphertext,
                        &sk_acu,
                        &["branch:beta", "branch:gamma"],
                        &active_ep5_keys,
                        &mut rng,
                    )?;
                    *sc = None;
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(v6, 6);
        store.release_writer_lease(&lease).unwrap();
        let p_ep6 = store.payload().unwrap();
        assert_eq!(p_ep6.acu_ciphertext.policy_epoch, 6);
        assert_eq!(p_ep6.immutable_aead_blake3(), ep1_immutable_hash);
        // Even beta + gamma cannot decrypt after EmergencyLock!
        let req_ep6 = AcuShareRpcRequestV3 {
            request_id: "req-ep6-locked".into(),
            requester_seat: "branch:beta".into(),
            object_digest_hex: hex::encode(p_ep6.acu_ciphertext.object_digest),
            policy_epoch: 6,
        };
        assert!(
            store
                .issue_acu_share_for_requester(&req_ep6, &sk_acu, &mldsa_acu, &registry)
                .is_err()
        );
        assert_eq!(store.receipts().len(), 6);
        assert_eq!(
            store.receipts().last().unwrap().kind,
            PolicyEvolutionKind::EmergencyLock
        );
        println!(
            "CHECK_18_ACU_TRACK_A_CONTINUITY_OK epochs=1..6 receipts=6 immutable_c1_preserved=true local_stop_vs_revoke_vs_lock=distinct"
        );
    }

    #[test]
    fn check_18_pure_mlkem768_sidecar_enforces_zero_acu_rows_and_verify_before_decrypt_rpc() {
        let mut rng = OsRng;
        let (_sk_acu, pk_acu) = SeatSecretKey::generate(DEFAULT_CISO_ACU_ID, &mut rng).unwrap();
        let (_sk_a, pk_a) = SeatSecretKey::generate("branch:alpha", &mut rng).unwrap();
        let payload = EncryptedCiPayload::encrypt_split_key_with_acu(
            SAMPLE_SECRET_DOC,
            &pk_a,
            &pk_acu,
            "emunlabs/chinwag",
            "CHWG-PQC-01-SIDECAR-INV",
            &mut rng,
        )
        .unwrap();

        let mlkem_acu = KemSeed::from_bytes(HpkeKemSuite::MlKem768, [0x41; 32]).unwrap();
        let xwing_a = KemSeed::from_bytes(HpkeKemSuite::XWing, [0x42; 32]).unwrap();
        // ACU seat MUST NEVER appear inside PureMlKem768NonAcuSidecar!
        assert_eq!(
            PureMlKem768NonAcuSidecar::create(
                &payload,
                &[(DEFAULT_CISO_ACU_ID, &mlkem_acu.public_key())],
                &[0x88; 32]
            ),
            Err(AcuTrackAError::AcuSeatForbiddenInPqSidecar(
                DEFAULT_CISO_ACU_ID.into()
            ))
        );
        // Non-ML-KEM-768 key (e.g. X-Wing) MUST fail PureMlKem768KeyRequired!
        assert_eq!(
            PureMlKem768NonAcuSidecar::create(
                &payload,
                &[("branch:alpha", &xwing_a.public_key())],
                &[0x88; 32]
            ),
            Err(AcuTrackAError::PureMlKem768KeyRequired)
        );

        // Forged CHWGHPKE v3 ACU share RPC frame MUST fail with decap_counter == 0!
        let mldsa_a = MlDsa65Seed::from_bytes([0x51; 32]).unwrap();
        let mldsa_relay = MlDsa65Seed::from_bytes([0x52; 32]).unwrap();
        let rpc_recipient = KemSeed::from_bytes(HpkeKemSuite::MlKem768, [0x53; 32]).unwrap();
        let mut origin_ring = OriginKeyRingV3::new();
        origin_ring.enroll(mldsa_a.verifying_key());
        let mut relay_ring = RelayKeyRingV3::new();
        relay_ring.enroll(mldsa_relay.verifying_key());
        let mut rpc = AcuShareRpcV3::new(origin_ring.clone(), relay_ring);

        let req = AcuShareRpcRequestV3 {
            request_id: "req-forged".into(),
            requester_seat: "branch:alpha".into(),
            object_digest_hex: hex::encode(payload.acu_ciphertext.object_digest),
            policy_epoch: 1,
        };
        let mut wire = AcuShareRpcV3::seal_relayed_json(
            &req,
            &[0x66; 32],
            &mldsa_a,
            &mldsa_relay,
            &origin_ring,
            &rpc_recipient.public_key(),
            1,
            1_798_000_000_000_000,
        )
        .unwrap();
        let last = wire.len() - 1;
        wire[last] ^= 0x01;
        assert!(
            rpc.open_relayed_json::<AcuShareRpcRequestV3>(
                &wire,
                &rpc_recipient,
                1_798_000_000_005_000
            )
            .is_err()
        );
        assert_eq!(rpc.decap_count(), 0);
    }

    #[test]
    fn check_18_negative_adopt_profile_drop_and_inline_sidecar_mismatch_fail_closed() {
        let mldsa_acu = MlDsa65Seed::from_bytes([0x91; 32]).unwrap();
        let mlkem_a = KemSeed::from_bytes(HpkeKemSuite::MlKem768, [0x92; 32]).unwrap();

        // 1. Codex M-04 negative regression: deserialized guard with StaticNoEvolutionRejected
        // MUST be refused by adopt_preexisting_object before any state creation!
        let bad_guard_json = r#"{"active_profile":"StaticNoEvolutionRejected","min_policy_epoch_floor":1,"transitions_applied":0}"#;
        let bad_guard: AcuProfileTransitionGuard = serde_json::from_str(bad_guard_json).unwrap();
        assert!(matches!(
            AcuObjectLifecycleStore::adopt_preexisting_object(
                BASELINE_3020A812_EP1_WIRE.to_vec(),
                bad_guard,
                DEFAULT_CISO_ACU_ID,
                &mldsa_acu,
            ),
            Err(AcuTrackAError::DynamicPolicyEvolutionDropRefused)
        ));

        // 2. ALISTAIR #4 negative regression: apply_evolution MUST reject a sidecar with
        // mismatched policy_epoch or object_digest inline BEFORE mutating state!
        let mut store = AcuObjectLifecycleStore::adopt_preexisting_object(
            BASELINE_3020A812_EP1_WIRE.to_vec(),
            AcuProfileTransitionGuard::new(AcuTrackAProfile::TrackAStrictPqc, 1).unwrap(),
            DEFAULT_CISO_ACU_ID,
            &mldsa_acu,
        )
        .unwrap();
        let p = store.payload().unwrap();
        let valid_sidecar = PureMlKem768NonAcuSidecar::create(
            &p,
            &[("branch:alpha", &mlkem_a.public_key())],
            &[0x44; 32],
        )
        .unwrap();
        store.attach_sidecar(valid_sidecar).unwrap();

        let pre_version = store.committed_version();
        let pre_epoch = store.payload().unwrap().acu_ciphertext.policy_epoch;
        let lease = store.acquire_writer_lease(DEFAULT_CISO_ACU_ID).unwrap();
        let res_bad_epoch = store.apply_evolution(
            &lease,
            "op-bad-sidecar-epoch",
            "params:bad-epoch",
            PolicyEvolutionKind::EmergencyLock,
            &mldsa_acu,
            |_payload, sc| {
                if let Some(cur) = sc.as_mut() {
                    cur.policy_epoch = cur.policy_epoch.saturating_add(99);
                }
                Ok(())
            },
        );
        assert!(matches!(
            res_bad_epoch,
            Err(AcuTrackAError::PureMlKem768SidecarFailed)
        ));
        assert_eq!(store.committed_version(), pre_version);
        assert_eq!(
            store.payload().unwrap().acu_ciphertext.policy_epoch,
            pre_epoch
        );

        let res_bad_digest = store.apply_evolution(
            &lease,
            "op-bad-sidecar-digest",
            "params:bad-digest",
            PolicyEvolutionKind::EmergencyLock,
            &mldsa_acu,
            |_payload, sc| {
                if let Some(cur) = sc.as_mut() {
                    cur.object_digest_hex = "00".repeat(32);
                }
                Ok(())
            },
        );
        assert!(matches!(
            res_bad_digest,
            Err(AcuTrackAError::PureMlKem768SidecarFailed)
        ));
        assert_eq!(store.committed_version(), pre_version);
        store.release_writer_lease(&lease).unwrap();
    }
}
