// Copyright (c) 2026 Emun Labs, Inc. (1401 Lavaca St STE 81335, Austin, TX 78701)
// SPDX-License-Identifier: Apache-2.0

//! CHWG-PQC-01 Check #14: Post-quantum explicit `k`-of-`n` `ML-DSA-65` approval quorum.
//!
//! Replaces classical Ed25519 quorum signatures and deletes all `tBLS` / `BLS12-381` aggregate
//! signature paths (`bls12_381_aggregate_sig` removed; `tBLS`, `FROST`, `BBS+`, and `ECVRF`
//! frozen and rejected fail-closed). Preserves every CHWG-PAT-10 invariant:
//! - distinct-principal explicit `k`-of-`n` `ML-DSA-65` (`FIPS 204`) approvals;
//! - sole keypair per seat (`INV-SOLE-KEYPAIR-PER-SEAT-01`) with constant-time pubkey comparisons;
//! - model-family non-collinearity rejection (Claim 22);
//! - recomputed Gram-Schmidt residual `||r_K(f)||_2 <= eps_policy_threshold` and pairwise
//!   sycophancy `<= sigma_max`;
//! - key-rotation tombstoning, owner freeze, key floor rollback, and `.quorum` file refusal.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ml_dsa::{
    Keypair, MlDsa65, Signature as MlDsaSignature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cwcard::{
    MAX_CWCARD_CANONICAL_BYTES, MAX_CWCARD_TOKENS, MAX_DEFECT_VECTORS, MAX_LEASED_DIFF_LOC,
    MAX_LEASED_SCOPE_GLOBS, MAX_ROUND_INDEX, MAX_SEVERITY_TIER, StructuredDefectVectorV1,
    contains_conversational_smalltalk,
};
use crate::dictionary::{OmpDictionaryStateV1, UNIT_NORM_TOLERANCE};
use crate::encoding::{
    ct_eq, domain_separated, is_git_oid, is_lower_hex, is_valid_seat_id, is_valid_task_id, sha256,
    split_actor,
};
use crate::error::OmpError;
use crate::jcs;
use crate::linalg::{all_finite, l2_norm, orthonormalize_against, project_out};
use crate::merge_gate::{
    CLAIMED_PROJECTION_TOLERANCE, CwKeyDescriptorV1, KeyPurposeV1, MAX_CWCARDS_PER_GATE,
    MergeGatePolicy, VerifiedRepoKeysMirrorV1, derive_cwkey1_id, ensure_no_dot_quorum_file,
};
use crate::solver::{
    CpOmpSolution, MAX_QUORUM_CARDINALITY, MIN_QUORUM_CARDINALITY, weighted_sycophancy_unchecked,
};

pub const OMP_QUORUM_MANIFEST_SCHEMA_V2: &str = "chinwag-omp-quorum-manifest/v2";
pub const OMP_QUORUM_RECEIPT_SCHEMA_V2: &str = "chinwag-omp-quorum-receipt/v2";
pub const OMP_DICTIONARY_SCHEMA_V2: &str = "chinwag-omp-dictionary/v2";
pub const ZERO_SMALLTALK_CWCARD_SCHEMA_V2: &str = "chinwag-zero-smalltalk-cwcard/v2";
pub const MLDSA65_SUITE_ID: &str = "ml-dsa-65";

pub const MLDSA65_SEED_BYTES: usize = 32;
pub const MLDSA65_PK_BYTES: usize = 1952;
pub const MLDSA65_SIG_BYTES: usize = 3309;

const QUORUM_SEAT_SIG_DOMAIN_V2: &[u8] = b"chinwag-omp-quorum-seat-sig-v2\0";
const MANIFEST_DIGEST_DOMAIN_V2: &[u8] = b"chinwag-omp-quorum-manifest-blake3-v2\0";
const RECEIPT_DIGEST_DOMAIN_V2: &[u8] = b"chinwag-omp-quorum-receipt-blake3-v2\0";
const DICTIONARY_SIG_DOMAIN_V2: &[u8] = b"chinwag-omp-dictionary-sig-v2\0";
const DICTIONARY_DIGEST_DOMAIN_V2: &[u8] = b"chinwag-omp-dictionary-blake3-v2\0";
const CWCARD_SIG_DOMAIN_V2: &[u8] = b"chinwag-zero-smalltalk-cwcard-sig-v2\0";
const CWCARD_COMMITMENT_DOMAIN_V2: &[u8] = b"chinwag-zero-smalltalk-cwcard-commit-v2\0";

/// Frozen classical / pairing / discrete-log threshold schemes forbidden in PQC quorum paths.
const FROZEN_SCHEME_MARKERS: &[&str] = &[
    "tbls",
    "bls12",
    "bls12-381",
    "bls12_381",
    "frost",
    "bbs+",
    "bbs_plus",
    "bbs-plus",
    "ecvrf",
    "ed25519",
];

/// Enforce that `suite_id` is strictly `ml-dsa-65` and reject any frozen classical/pairing scheme.
pub fn enforce_pqc_quorum_suite(suite_id: &str) -> Result<(), OmpError> {
    let lower = suite_id.to_ascii_lowercase();
    for marker in FROZEN_SCHEME_MARKERS {
        if lower.contains(marker) {
            return Err(OmpError::FrozenClassicalSchemeRejected(
                "tBLS/BLS12-381/FROST/BBS+/ECVRF/Ed25519 frozen; use explicit k-of-n ML-DSA-65",
            ));
        }
    }
    if suite_id != MLDSA65_SUITE_ID {
        return Err(OmpError::SeatKeyBindingInvalid(
            "suite_id must be exactly ml-dsa-65",
        ));
    }
    Ok(())
}

/// Zeroizing 32-byte FIPS 204 `ML-DSA-65` seed with redacted `Debug`.
pub struct MlDsa65QuorumKeypair {
    seed: Zeroizing<[u8; MLDSA65_SEED_BYTES]>,
    signing: SigningKey<MlDsa65>,
    verifying: VerifyingKey<MlDsa65>,
    public_bytes: Vec<u8>,
}

impl std::fmt::Debug for MlDsa65QuorumKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa65QuorumKeypair")
            .field("seed", &"[REDACTED]")
            .field(
                "public_key_sha256",
                &hex::encode(sha256(&[&self.public_bytes])),
            )
            .finish()
    }
}

impl MlDsa65QuorumKeypair {
    pub fn from_seed(seed_bytes: [u8; MLDSA65_SEED_BYTES]) -> Result<Self, OmpError> {
        if ct_eq(&seed_bytes, &[0u8; MLDSA65_SEED_BYTES]) {
            return Err(OmpError::InvalidInput("all-zero ML-DSA-65 seed rejected"));
        }
        let seed = Zeroizing::new(seed_bytes);
        let arr = (*seed).into();
        let signing = SigningKey::<MlDsa65>::from_seed(&arr);
        let verifying = signing.verifying_key().clone();
        let public_bytes = verifying.encode().to_vec();
        if public_bytes.len() != MLDSA65_PK_BYTES {
            return Err(OmpError::InvalidInput(
                "unexpected ML-DSA-65 public key size",
            ));
        }
        Ok(Self {
            seed,
            signing,
            verifying,
            public_bytes,
        })
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_bytes
    }

    #[must_use]
    pub fn public_key_b64u(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.public_bytes)
    }

    #[must_use]
    pub fn verifying_key(&self) -> &VerifyingKey<MlDsa65> {
        &self.verifying
    }

    /// FIPS 204 `ML-DSA-65` signing with domain-prefixed payload (empty FIPS 204 `ctx`
    /// for cross-crate `chinwag-pqc` / OpenSSL 3.5 compatibility).
    pub fn sign_b64u(&self, domain: &[u8], message: &[u8]) -> Result<String, OmpError> {
        let _ = &self.seed;
        let full = domain_separated(domain, message);
        let sig: MlDsaSignature<MlDsa65> = self
            .signing
            .try_sign(&full)
            .map_err(|_| OmpError::QuorumSignatureInvalid)?;
        Ok(URL_SAFE_NO_PAD.encode(sig.encode()))
    }
}

pub fn decode_mldsa65_pubkey_b64u(
    encoded: &str,
) -> Result<(Vec<u8>, VerifyingKey<MlDsa65>), OmpError> {
    let raw = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| OmpError::ManifestInvalid("invalid ML-DSA-65 pubkey base64url"))?;
    if raw.len() != MLDSA65_PK_BYTES || URL_SAFE_NO_PAD.encode(&raw) != encoded {
        return Err(OmpError::ManifestInvalid(
            "non-canonical or wrong-length ML-DSA-65 public key",
        ));
    }
    if ct_eq(&raw, &[0u8; MLDSA65_PK_BYTES]) {
        return Err(OmpError::ManifestInvalid("all-zero ML-DSA-65 public key"));
    }
    let arr: [u8; MLDSA65_PK_BYTES] = raw
        .as_slice()
        .try_into()
        .map_err(|_| OmpError::ManifestInvalid("ML-DSA-65 public key length mismatch"))?;
    let vk = VerifyingKey::<MlDsa65>::decode(&arr.into());
    Ok((raw, vk))
}

pub fn verify_mldsa65_b64u(
    vk: &VerifyingKey<MlDsa65>,
    domain: &[u8],
    message: &[u8],
    sig_b64u: &str,
) -> bool {
    let Ok(raw) = URL_SAFE_NO_PAD.decode(sig_b64u) else {
        return false;
    };
    if raw.len() != MLDSA65_SIG_BYTES || URL_SAFE_NO_PAD.encode(&raw) != sig_b64u {
        return false;
    }
    let Ok(sig) = MlDsaSignature::<MlDsa65>::try_from(raw.as_slice()) else {
        return false;
    };
    let full = domain_separated(domain, message);
    vk.verify(&full, &sig).is_ok()
}

/// Strictly pinned `ML-DSA-65` allowed signers registry enforcing `INV-SOLE-KEYPAIR-PER-SEAT-01`
/// (1-to-1 bijection between seat IDs and `1,952`-byte `ML-DSA-65` public keys) plus canonical
/// `principal_id` identity mapping so distinct seats belonging to the same principal cannot double-vote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllowedSignersPqcV2 {
    entries: Vec<(String, String, Vec<u8>)>,
}

impl AllowedSignersPqcV2 {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a seat's sole `ML-DSA-65` public key with default canonical principal `"principal:<SEAT>"`.
    pub fn register_seat_pubkey(&mut self, seat: &str, pubkey_b64u: &str) -> Result<(), OmpError> {
        let principal = format!("principal:{}", seat.to_ascii_uppercase());
        self.register_seat_principal_pubkey(seat, &principal, pubkey_b64u)
    }

    /// Register a seat's sole `ML-DSA-65` public key bound to an explicit canonical `principal_id`.
    pub fn register_seat_principal_pubkey(
        &mut self,
        seat: &str,
        principal_id: &str,
        pubkey_b64u: &str,
    ) -> Result<(), OmpError> {
        let seat_upper = seat.to_ascii_uppercase();
        if principal_id.len() > 128 || principal_id.chars().any(char::is_control) {
            return Err(OmpError::AllowedSignersInvalid { line: 1 });
        }
        let norm_principal = principal_id.trim().to_lowercase();
        if !is_valid_seat_id(&seat_upper)
            || norm_principal.is_empty()
            || norm_principal.len() > 128
            || norm_principal.chars().any(char::is_whitespace)
        {
            return Err(OmpError::AllowedSignersInvalid { line: 1 });
        }
        let (raw, _) = decode_mldsa65_pubkey_b64u(pubkey_b64u)?;
        for (existing_seat, existing_principal, existing_key) in &self.entries {
            if existing_seat == &seat_upper
                && (!ct_eq(existing_key, &raw) || existing_principal != &norm_principal)
            {
                return Err(OmpError::SoleKeypairPerSeatViolation);
            }
            if existing_seat != &seat_upper && ct_eq(existing_key, &raw) {
                return Err(OmpError::SoleKeypairPerSeatViolation);
            }
        }
        if !self.entries.iter().any(|(s, _, _)| s == &seat_upper) {
            self.entries.push((seat_upper, norm_principal, raw));
        }
        Ok(())
    }

    pub fn sole_key_for_seat(&self, seat: &str) -> Result<Vec<u8>, OmpError> {
        let mut matches = self
            .entries
            .iter()
            .filter(|(s, _, _)| s == seat)
            .map(|(_, _, k)| k);
        let key = matches.next().ok_or(OmpError::SeatKeyNotAllowed)?;
        if matches.any(|other| !ct_eq(other, key)) {
            return Err(OmpError::SoleKeypairPerSeatViolation);
        }
        if self
            .entries
            .iter()
            .any(|(s, _, other)| s != seat && ct_eq(other, key))
        {
            return Err(OmpError::SoleKeypairPerSeatViolation);
        }
        Ok(key.clone())
    }

    pub fn principal_for_seat(&self, seat: &str) -> Result<&str, OmpError> {
        self.entries
            .iter()
            .find(|(s, _, _)| s == seat)
            .map(|(_, p, _)| p.as_str())
            .ok_or(OmpError::SeatKeyNotAllowed)
    }
}

/// Controller-signed `ML-DSA-65` defect-catch basis dictionary `D_t` and sycophancy tensor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmpDictionaryStateV2 {
    pub schema: String,
    pub repo_id_blake3: String,
    pub epoch: u64,
    pub risk_axis_slugs: Vec<String>,
    pub seat_ids: Vec<String>,
    pub model_families: Vec<String>,
    pub basis_columns: Vec<Vec<f64>>,
    pub sycophancy_penalty: Vec<Vec<Vec<f64>>>,
    pub precision_weights: Vec<Vec<f64>>,
    pub controller_sig_mldsa65_b64u: String,
}

impl OmpDictionaryStateV2 {
    pub fn from_v1_unsigned(v1: &OmpDictionaryStateV1) -> Self {
        Self {
            schema: OMP_DICTIONARY_SCHEMA_V2.to_owned(),
            repo_id_blake3: v1.repo_id_blake3.clone(),
            epoch: v1.epoch,
            risk_axis_slugs: v1.risk_axis_slugs.clone(),
            seat_ids: v1.seat_ids.clone(),
            model_families: v1.model_families.clone(),
            basis_columns: v1.basis_columns.clone(),
            sycophancy_penalty: v1.sycophancy_penalty.clone(),
            precision_weights: v1.precision_weights.clone(),
            controller_sig_mldsa65_b64u: String::new(),
        }
    }

    pub fn to_v1_geometry(&self) -> OmpDictionaryStateV1 {
        OmpDictionaryStateV1 {
            schema: crate::dictionary::OMP_DICTIONARY_SCHEMA_V1.to_owned(),
            repo_id_blake3: self.repo_id_blake3.clone(),
            epoch: self.epoch,
            risk_axis_slugs: self.risk_axis_slugs.clone(),
            seat_ids: self.seat_ids.clone(),
            model_families: self.model_families.clone(),
            basis_columns: self.basis_columns.clone(),
            sycophancy_penalty: self.sycophancy_penalty.clone(),
            precision_weights: self.precision_weights.clone(),
            controller_sig_ed25519: String::new(),
        }
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, OmpError> {
        if self.schema != OMP_DICTIONARY_SCHEMA_V2 {
            return Err(OmpError::DictionaryInvalid(
                "unexpected v2 dictionary schema",
            ));
        }
        self.to_v1_geometry().validate()?;
        let canonical = jcs::to_canonical_bytes_without(self, &["controller_sig_mldsa65_b64u"])?;
        Ok(domain_separated(DICTIONARY_SIG_DOMAIN_V2, &canonical))
    }

    pub fn content_blake3(&self) -> Result<String, OmpError> {
        let canonical = jcs::to_canonical_bytes_without(self, &["controller_sig_mldsa65_b64u"])?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(DICTIONARY_DIGEST_DOMAIN_V2);
        hasher.update(&canonical);
        Ok(hasher.finalize().to_hex().to_string())
    }

    pub fn sign(&mut self, controller: &MlDsa65QuorumKeypair) -> Result<(), OmpError> {
        let msg = self.signing_bytes()?;
        self.controller_sig_mldsa65_b64u = controller.sign_b64u(DICTIONARY_SIG_DOMAIN_V2, &msg)?;
        Ok(())
    }

    pub fn verify_signature(&self, controller_vk: &VerifyingKey<MlDsa65>) -> Result<(), OmpError> {
        let msg = self.signing_bytes()?;
        if !verify_mldsa65_b64u(
            controller_vk,
            DICTIONARY_SIG_DOMAIN_V2,
            &msg,
            &self.controller_sig_mldsa65_b64u,
        ) {
            return Err(OmpError::DictionarySignatureInvalid);
        }
        Ok(())
    }
}

/// Zero-smalltalk `.cwcard` handoff packet authenticated with `ML-DSA-65`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZeroSmalltalkCwCardPacketV2 {
    pub schema: String,
    pub task_id: String,
    pub round_index: u8,
    pub sender_actor: String,
    pub recipient_actor: String,
    pub git_tree_oid: String,
    pub jj_change_id: Option<String>,
    pub leased_scope_globs: Vec<String>,
    pub unified_diff_patch: String,
    pub defect_vectors: Vec<StructuredDefectVectorV1>,
    pub sandbox_test_exit_code: i32,
    pub sandbox_test_digest_blake3: String,
    pub claimed_token_count: u16,
    pub sender_sig_mldsa65_b64u: String,
}

impl ZeroSmalltalkCwCardPacketV2 {
    pub fn validate(&self) -> Result<(), OmpError> {
        if self.schema != ZERO_SMALLTALK_CWCARD_SCHEMA_V2 {
            return Err(OmpError::CwcardSchemaInvalid("unexpected v2 cwcard schema"));
        }
        let canonical = jcs::to_canonical_bytes_without(self, &["sender_sig_mldsa65_b64u"])?;
        if canonical.len() > MAX_CWCARD_CANONICAL_BYTES {
            return Err(OmpError::CwcardTokenBudgetExceeded);
        }
        if !is_valid_task_id(&self.task_id)
            || self.round_index > MAX_ROUND_INDEX
            || split_actor(&self.sender_actor).is_none()
            || split_actor(&self.recipient_actor).is_none()
            || !is_git_oid(&self.git_tree_oid)
            || !is_lower_hex(&self.sandbox_test_digest_blake3, 32)
            || self.leased_scope_globs.is_empty()
            || self.leased_scope_globs.len() > MAX_LEASED_SCOPE_GLOBS
            || self.defect_vectors.len() > MAX_DEFECT_VECTORS
        {
            return Err(OmpError::CwcardSchemaInvalid("invalid v2 cwcard header"));
        }
        if self.claimed_token_count > MAX_CWCARD_TOKENS {
            return Err(OmpError::CwcardTokenBudgetExceeded);
        }
        if self.unified_diff_patch.lines().count() > MAX_LEASED_DIFF_LOC {
            return Err(OmpError::DiffLocBudgetExceeded);
        }
        if contains_conversational_smalltalk(&self.unified_diff_patch) {
            return Err(OmpError::ChatterRejected);
        }
        for defect in &self.defect_vectors {
            if defect.severity_tier == 0 || defect.severity_tier > MAX_SEVERITY_TIER {
                return Err(OmpError::CwcardSchemaInvalid(
                    "invalid defect severity tier",
                ));
            }
        }
        Ok(())
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, OmpError> {
        self.validate()?;
        let canonical = jcs::to_canonical_bytes_without(self, &["sender_sig_mldsa65_b64u"])?;
        Ok(domain_separated(CWCARD_SIG_DOMAIN_V2, &canonical))
    }

    pub fn inner_commitment_sha256(&self) -> Result<[u8; 32], OmpError> {
        let canonical = jcs::to_canonical_bytes(self)?;
        Ok(sha256(&[CWCARD_COMMITMENT_DOMAIN_V2, &canonical]))
    }

    pub fn sign(&mut self, signer: &MlDsa65QuorumKeypair) -> Result<(), OmpError> {
        let msg = self.signing_bytes()?;
        self.sender_sig_mldsa65_b64u = signer.sign_b64u(CWCARD_SIG_DOMAIN_V2, &msg)?;
        Ok(())
    }

    pub fn verify_signature(&self, vk: &VerifyingKey<MlDsa65>) -> Result<(), OmpError> {
        let msg = self.signing_bytes()?;
        if !verify_mldsa65_b64u(
            vk,
            CWCARD_SIG_DOMAIN_V2,
            &msg,
            &self.sender_sig_mldsa65_b64u,
        ) {
            return Err(OmpError::CwcardSignatureInvalid);
        }
        Ok(())
    }
}

/// Certified CP-OMP quorum assignment authenticated by explicit `k`-of-`n` `ML-DSA-65`
/// distinct-principal signatures. Has NO `bls12_381_aggregate_sig` field (`deny_unknown_fields`
/// refuses any JSON carrying one).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmpQuorumManifestV2 {
    pub schema: String,
    pub task_id: String,
    pub approved_action: String,
    pub authorized_scope_globs: Vec<String>,
    pub governance_epoch: u64,
    pub approval_not_before_unix: u64,
    pub approval_expires_at_unix: u64,
    pub commit_sha: String,
    pub git_tree_oid: String,
    pub task_risk_vector_f: Vec<f64>,
    pub quorum_cardinality_k: u8,
    pub selected_seats: Vec<String>,
    pub selected_pubkeys_mldsa65_b64u: Vec<String>,
    pub orthonormal_basis_q: Vec<Vec<f64>>,
    pub residual_vector_rk_f: Vec<f64>,
    pub residual_norm_l2: f64,
    pub eps_policy_threshold: f64,
    pub seat_signatures_mldsa65_b64u: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct QuorumSeatSigningTupleV2<'a> {
    approved_action: &'a str,
    authorized_scope_globs: &'a [String],
    governance_epoch: u64,
    approval_not_before_unix: u64,
    approval_expires_at_unix: u64,
    commit_sha: &'a str,
    git_tree_oid: &'a str,
    omp_manifest_blake3: &'a str,
    test_receipt_blake3: &'a str,
}

impl OmpQuorumManifestV2 {
    #[allow(clippy::too_many_arguments)]
    pub fn from_solution(
        solution: &CpOmpSolution,
        task_id: &str,
        approved_action: &str,
        authorized_scope_globs: Vec<String>,
        governance_epoch: u64,
        approval_not_before_unix: u64,
        approval_expires_at_unix: u64,
        commit_sha: &str,
        git_tree_oid: &str,
        selected_pubkeys_mldsa65_b64u: Vec<String>,
    ) -> Result<Self, OmpError> {
        let manifest = Self {
            schema: OMP_QUORUM_MANIFEST_SCHEMA_V2.to_owned(),
            task_id: task_id.to_owned(),
            approved_action: approved_action.to_owned(),
            authorized_scope_globs,
            governance_epoch,
            approval_not_before_unix,
            approval_expires_at_unix,
            commit_sha: commit_sha.to_owned(),
            git_tree_oid: git_tree_oid.to_owned(),
            task_risk_vector_f: solution.risk_vector.clone(),
            quorum_cardinality_k: solution.quorum_cardinality_k,
            selected_seats: solution.selected_seats.clone(),
            selected_pubkeys_mldsa65_b64u,
            orthonormal_basis_q: solution.orthonormal_basis_q.clone(),
            residual_vector_rk_f: solution.residual_vector.clone(),
            residual_norm_l2: solution.residual_norm_l2,
            eps_policy_threshold: solution.eps_policy,
            seat_signatures_mldsa65_b64u: vec![
                String::new();
                usize::from(solution.quorum_cardinality_k)
            ],
        };
        manifest.validate_content()?;
        Ok(manifest)
    }

    pub fn validate_content(&self) -> Result<(), OmpError> {
        let invalid = |reason| Err(OmpError::ManifestInvalid(reason));
        if self.schema != OMP_QUORUM_MANIFEST_SCHEMA_V2 {
            return invalid("unexpected v2 manifest schema");
        }
        if !is_valid_task_id(&self.task_id) {
            return invalid("invalid task_id");
        }
        if self.approved_action.trim().is_empty()
            || self.approved_action.len() > 64
            || self.approved_action.chars().any(char::is_control)
        {
            return invalid("invalid approved_action");
        }
        if self.authorized_scope_globs.is_empty()
            || self.authorized_scope_globs.len() > MAX_LEASED_SCOPE_GLOBS
            || self
                .authorized_scope_globs
                .iter()
                .any(|g| g.trim().is_empty() || g.len() > 256 || g.chars().any(char::is_control))
        {
            return invalid("invalid authorized_scope_globs");
        }
        if self.governance_epoch == 0
            || self.approval_not_before_unix == 0
            || self.approval_expires_at_unix <= self.approval_not_before_unix
        {
            return invalid("invalid governance_epoch or approval validity window");
        }
        if !is_git_oid(&self.commit_sha) || !is_git_oid(&self.git_tree_oid) {
            return invalid("invalid commit_sha or git_tree_oid");
        }
        if self.quorum_cardinality_k < MIN_QUORUM_CARDINALITY
            || self.quorum_cardinality_k > MAX_QUORUM_CARDINALITY
        {
            return Err(OmpError::InvalidQuorumCardinality);
        }
        let k = usize::from(self.quorum_cardinality_k);
        if self.selected_seats.len() != k
            || self.selected_pubkeys_mldsa65_b64u.len() != k
            || self.orthonormal_basis_q.len() != k
            || self.seat_signatures_mldsa65_b64u.len() != k
        {
            return invalid("quorum arrays do not match quorum_cardinality_k");
        }
        let mut seen_seats = BTreeSet::new();
        for seat in &self.selected_seats {
            if !is_valid_seat_id(seat) || !seen_seats.insert(seat.as_str()) {
                return invalid("duplicate or invalid quorum seat");
            }
        }
        for pk in &self.selected_pubkeys_mldsa65_b64u {
            decode_mldsa65_pubkey_b64u(pk)?;
        }
        if self.task_risk_vector_f.is_empty()
            || !all_finite(&self.task_risk_vector_f)
            || (l2_norm(&self.task_risk_vector_f) - 1.0).abs() > UNIT_NORM_TOLERANCE
        {
            return invalid("task_risk_vector_f must be a finite unit vector");
        }
        let dim = self.task_risk_vector_f.len();
        if self.residual_vector_rk_f.len() != dim || !all_finite(&self.residual_vector_rk_f) {
            return invalid("residual vector dimension or finiteness invalid");
        }
        for col in &self.orthonormal_basis_q {
            if col.len() != dim || !all_finite(col) {
                return invalid("basis column dimension or finiteness invalid");
            }
        }
        if !self.residual_norm_l2.is_finite()
            || self.residual_norm_l2 < 0.0
            || !self.eps_policy_threshold.is_finite()
            || self.eps_policy_threshold <= 0.0
            || self.eps_policy_threshold >= 1.0
        {
            return invalid("residual or eps_policy_threshold out of range");
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), OmpError> {
        self.validate_content()?;
        for sig in &self.seat_signatures_mldsa65_b64u {
            let raw = URL_SAFE_NO_PAD
                .decode(sig)
                .map_err(|_| OmpError::ManifestInvalid("seat signature base64url invalid"))?;
            if raw.len() != MLDSA65_SIG_BYTES || URL_SAFE_NO_PAD.encode(&raw) != *sig {
                return Err(OmpError::ManifestInvalid(
                    "seat signature must be canonical 3,309-byte ML-DSA-65 base64url",
                ));
            }
        }
        Ok(())
    }

    pub fn manifest_blake3(&self) -> Result<String, OmpError> {
        self.validate_content()?;
        let canonical = jcs::to_canonical_bytes_without(self, &["seat_signatures_mldsa65_b64u"])?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(MANIFEST_DIGEST_DOMAIN_V2);
        hasher.update(&canonical);
        Ok(hasher.finalize().to_hex().to_string())
    }

    pub fn seat_signing_bytes(&self, test_receipt_blake3: &str) -> Result<Vec<u8>, OmpError> {
        if !is_lower_hex(test_receipt_blake3, 32) {
            return Err(OmpError::ManifestInvalid(
                "test receipt digest must be 64 lowercase hex characters",
            ));
        }
        let omp_manifest_blake3 = self.manifest_blake3()?;
        let tuple = QuorumSeatSigningTupleV2 {
            approved_action: &self.approved_action,
            authorized_scope_globs: &self.authorized_scope_globs,
            governance_epoch: self.governance_epoch,
            approval_not_before_unix: self.approval_not_before_unix,
            approval_expires_at_unix: self.approval_expires_at_unix,
            commit_sha: &self.commit_sha,
            git_tree_oid: &self.git_tree_oid,
            omp_manifest_blake3: &omp_manifest_blake3,
            test_receipt_blake3,
        };
        let canonical = jcs::to_canonical_bytes(&tuple)?;
        Ok(domain_separated(QUORUM_SEAT_SIG_DOMAIN_V2, &canonical))
    }

    pub fn sign_seat(
        &mut self,
        seat_index: usize,
        test_receipt_blake3: &str,
        signer: &MlDsa65QuorumKeypair,
    ) -> Result<(), OmpError> {
        if seat_index >= self.seat_signatures_mldsa65_b64u.len() {
            return Err(OmpError::ManifestInvalid("seat_index out of bounds"));
        }
        let msg = self.seat_signing_bytes(test_receipt_blake3)?;
        self.seat_signatures_mldsa65_b64u[seat_index] =
            signer.sign_b64u(QUORUM_SEAT_SIG_DOMAIN_V2, &msg)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmpQuorumReceiptV2 {
    pub schema: String,
    pub task_id: String,
    pub commit_sha: String,
    pub git_tree_oid: String,
    pub omp_manifest_blake3: String,
    pub test_receipt_blake3: String,
    pub dictionary_blake3: String,
    pub dictionary_epoch: u64,
    pub keys_policy_revision: u64,
    pub enforced_floor: u64,
    pub quorum_cardinality_k: u8,
    pub selected_seats: Vec<String>,
    pub selected_pubkeys_mldsa65_b64u: Vec<String>,
    pub seat_key_ids: Vec<String>,
    pub cwcard_inner_commitments_sha256: Vec<String>,
    pub recomputed_residual_norm_l2: f64,
    pub eps_policy_threshold: f64,
    pub required_tier_eps_policy: f64,
    pub max_pairwise_sycophancy: f64,
    pub sigma_max: f64,
}

impl OmpQuorumReceiptV2 {
    pub fn receipt_blake3(&self) -> Result<String, OmpError> {
        let canonical = jcs::to_canonical_bytes(self)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(RECEIPT_DIGEST_DOMAIN_V2);
        hasher.update(&canonical);
        Ok(hasher.finalize().to_hex().to_string())
    }
}

pub struct MergeGateInputsV2<'a> {
    pub repo_root: &'a Path,
    pub dictionary: &'a OmpDictionaryStateV2,
    pub controller_pubkey_bytes: &'a [u8],
    pub controller_verifying_key: &'a VerifyingKey<MlDsa65>,
    pub keys_mirror: &'a VerifiedRepoKeysMirrorV1,
    pub owner_local_floor: u64,
    pub artifacts_verified_head: u64,
    pub allowed_signers: &'a AllowedSignersPqcV2,
    pub seat_keys: &'a [CwKeyDescriptorV1],
    pub manifest: &'a OmpQuorumManifestV2,
    pub cwcards: &'a [ZeroSmalltalkCwCardPacketV2],
    pub policy: MergeGatePolicy,
    /// Trusted caller-supplied expected approval action (e.g. `"merge_gate"`).
    pub expected_action: &'a str,
    /// Trusted caller-supplied authorized file scope globs.
    pub expected_authorized_scope: &'a [String],
    /// Trusted caller-supplied governance epoch.
    pub expected_governance_epoch: u64,
    /// Trusted caller-supplied current Unix timestamp (seconds) enforcing approval expiry.
    pub now_unix: u64,
}

struct BoundPqcSeatKey {
    verifying_key: VerifyingKey<MlDsa65>,
    key_id: String,
}

fn bind_pqc_seat_keys(
    inputs: &MergeGateInputsV2<'_>,
    k: usize,
) -> Result<Vec<BoundPqcSeatKey>, OmpError> {
    let manifest = inputs.manifest;
    let mirror = inputs.keys_mirror;
    if inputs.seat_keys.len() != k {
        return Err(OmpError::SeatKeyBindingInvalid(
            "one key descriptor is required per quorum seat",
        ));
    }
    let mut raw_keys: Vec<(Vec<u8>, VerifyingKey<MlDsa65>)> = Vec::with_capacity(k);
    for encoded in &manifest.selected_pubkeys_mldsa65_b64u {
        let (raw, vk) = decode_mldsa65_pubkey_b64u(encoded)?;
        if raw_keys.iter().any(|(earlier, _)| ct_eq(earlier, &raw)) {
            return Err(OmpError::SoleKeypairPerSeatViolation);
        }
        raw_keys.push((raw, vk));
    }

    let mut bound = Vec::with_capacity(k);
    let mut seen_principals: BTreeSet<String> = BTreeSet::new();
    for ((seat, (raw_key, vk)), descriptor) in manifest
        .selected_seats
        .iter()
        .zip(raw_keys)
        .zip(inputs.seat_keys)
    {
        enforce_pqc_quorum_suite(&descriptor.suite_id)?;
        if mirror.is_pubkey_bytes_tombstoned(&raw_key) {
            return Err(OmpError::TombstonedSeatKey);
        }
        if descriptor.purpose != KeyPurposeV1::SeatAuthorSign {
            return Err(OmpError::SeatKeyBindingInvalid(
                "quorum seats sign with SeatAuthorSign keys only",
            ));
        }
        let desc_pk = URL_SAFE_NO_PAD
            .decode(&descriptor.pubkey_b64u)
            .map_err(|_| OmpError::SeatKeyBindingInvalid("invalid descriptor pubkey_b64u"))?;
        if !ct_eq(&desc_pk, &raw_key) {
            return Err(OmpError::SeatKeyBindingInvalid(
                "key descriptor does not describe the manifest ML-DSA-65 key",
            ));
        }
        let key_id = derive_cwkey1_id(descriptor)?;
        if mirror.is_key_id_tombstoned(&key_id) {
            return Err(OmpError::TombstonedSeatKey);
        }
        let pinned = inputs.allowed_signers.sole_key_for_seat(seat)?;
        if !ct_eq(&pinned, &raw_key) {
            return Err(OmpError::SeatKeyNotAllowed);
        }
        let principal = inputs.allowed_signers.principal_for_seat(seat)?;
        if !seen_principals.insert(principal.to_owned()) {
            return Err(OmpError::DuplicatePrincipalViolation);
        }
        bound.push(BoundPqcSeatKey {
            verifying_key: vk,
            key_id,
        });
    }
    Ok(bound)
}

fn verify_cwcard_lineage_v2(
    inputs: &MergeGateInputsV2<'_>,
    seat_keys: &[BoundPqcSeatKey],
    axis_count: usize,
) -> Result<String, OmpError> {
    let manifest = inputs.manifest;
    let cards = inputs.cwcards;
    let Some(final_card) = cards.last() else {
        return Err(OmpError::MissingCwcardHandoff);
    };
    if cards.len() > MAX_CWCARDS_PER_GATE {
        return Err(OmpError::CwcardSchemaInvalid(
            "too many handoffs for one gate",
        ));
    }
    let quorum_position = |actor: &str| {
        split_actor(actor).and_then(|(seat, _)| {
            manifest
                .selected_seats
                .iter()
                .position(|selected| selected == seat)
        })
    };
    for card in cards {
        card.validate()?;
        if card.task_id != manifest.task_id {
            return Err(OmpError::CwcardSchemaInvalid(
                "handoff belongs to another task",
            ));
        }
        let (Some(sender), Some(recipient)) = (
            quorum_position(&card.sender_actor),
            quorum_position(&card.recipient_actor),
        ) else {
            return Err(OmpError::CwcardSchemaInvalid(
                "handoff actor is outside the quorum",
            ));
        };
        if sender == recipient {
            return Err(OmpError::CwcardSchemaInvalid("handoff must cross seats"));
        }
        if card
            .defect_vectors
            .iter()
            .any(|defect| usize::from(defect.axis_index) >= axis_count)
        {
            return Err(OmpError::CwcardSchemaInvalid(
                "defect axis outside the dictionary",
            ));
        }
        if card
            .leased_scope_globs
            .iter()
            .any(|g| !inputs.expected_authorized_scope.contains(g))
        {
            return Err(OmpError::FileScopeViolation);
        }
        card.verify_signature(&seat_keys[sender].verifying_key)?;
    }
    if final_card.sandbox_test_exit_code != 0
        || !ct_eq(
            final_card.git_tree_oid.as_bytes(),
            manifest.git_tree_oid.as_bytes(),
        )
    {
        return Err(OmpError::SandboxTestOrTreeOidMismatch);
    }
    Ok(final_card.sandbox_test_digest_blake3.clone())
}

/// Fail-closed `ML-DSA-65` explicit `k`-of-`n` quorum merge gate.
pub fn verify_omp_quorum_merge_gate_v2(
    inputs: &MergeGateInputsV2<'_>,
) -> Result<OmpQuorumReceiptV2, OmpError> {
    let MergeGateInputsV2 {
        dictionary,
        keys_mirror,
        manifest,
        policy,
        ..
    } = inputs;

    ensure_no_dot_quorum_file(inputs.repo_root)?;
    if keys_mirror.owner_freeze_active {
        return Err(OmpError::OwnerFreezeActive);
    }
    keys_mirror.validate()?;
    let enforced_floor =
        keys_mirror.enforced_floor(inputs.owner_local_floor, inputs.artifacts_verified_head);
    if keys_mirror.policy_revision < enforced_floor {
        return Err(OmpError::KeyFloorRollback);
    }
    if !policy.required_tier_eps_policy.is_finite()
        || policy.required_tier_eps_policy <= 0.0
        || policy.required_tier_eps_policy >= 1.0
        || !policy.sigma_max.is_finite()
        || policy.sigma_max < 0.0
    {
        return Err(OmpError::InvalidInput("merge gate policy out of range"));
    }

    dictionary.verify_signature(inputs.controller_verifying_key)?;
    if keys_mirror.is_pubkey_bytes_tombstoned(inputs.controller_pubkey_bytes) {
        return Err(OmpError::TombstonedSeatKey);
    }

    manifest.validate()?;
    // Enforce signed approval authorization context against trusted policy inputs (Codex H-03):
    if manifest.approved_action != inputs.expected_action {
        return Err(OmpError::ApprovalContextMismatch(
            "approved_action does not match expected_action",
        ));
    }
    if manifest.authorized_scope_globs.as_slice() != inputs.expected_authorized_scope {
        return Err(OmpError::ApprovalContextMismatch(
            "authorized_scope_globs does not match expected_authorized_scope",
        ));
    }
    if manifest.governance_epoch != inputs.expected_governance_epoch
        || keys_mirror.governance_epoch != inputs.expected_governance_epoch
    {
        return Err(OmpError::ApprovalContextMismatch(
            "governance_epoch mismatch between manifest, keys mirror, and expected policy",
        ));
    }
    if inputs.now_unix < manifest.approval_not_before_unix
        || inputs.now_unix > manifest.approval_expires_at_unix
    {
        return Err(OmpError::ApprovalExpiredOrNotYetValid);
    }
    let k = usize::from(manifest.quorum_cardinality_k);
    if k < usize::from(keys_mirror.threshold_k) {
        return Err(OmpError::InvalidQuorumCardinality);
    }

    let dict_geom = dictionary.to_v1_geometry();
    let f = &manifest.task_risk_vector_f;
    if f.len() != dict_geom.axis_count() {
        return Err(OmpError::ManifestInvalid(
            "task risk vector does not match the dictionary axes",
        ));
    }
    let seat_indices = manifest
        .selected_seats
        .iter()
        .map(|seat| dict_geom.seat_index(seat).ok_or(OmpError::UnknownSeat))
        .collect::<Result<Vec<usize>, OmpError>>()?;

    let seat_keys = bind_pqc_seat_keys(inputs, k)?;
    let test_receipt_blake3 = verify_cwcard_lineage_v2(inputs, &seat_keys, dict_geom.axis_count())?;

    // Claim 22: strictly forbid collinear model families across any co-signing pair.
    for (position, earlier) in seat_indices.iter().enumerate() {
        let family = &dict_geom.model_families[*earlier];
        if seat_indices[position + 1..]
            .iter()
            .any(|later| dict_geom.model_families[*later].eq_ignore_ascii_case(family))
        {
            return Err(OmpError::CollinearModelFamilyRejected);
        }
    }

    if manifest.eps_policy_threshold > policy.required_tier_eps_policy {
        return Err(OmpError::EpsPolicyTooLoose {
            manifest_eps: manifest.eps_policy_threshold,
            required_eps: policy.required_tier_eps_policy,
        });
    }

    let mut basis: Vec<Vec<f64>> = Vec::with_capacity(k);
    for seat in &seat_indices {
        let unit = orthonormalize_against(&dict_geom.basis_columns[*seat], &basis)
            .ok_or(OmpError::DegenerateCollinearBasis)?;
        basis.push(unit);
    }
    let residual = project_out(f, &basis);
    let residual_norm = l2_norm(&residual);
    if !residual_norm.is_finite() || residual_norm > manifest.eps_policy_threshold {
        return Err(OmpError::QuorumResidualExceeded {
            residual_norm,
            eps_policy: manifest.eps_policy_threshold,
        });
    }

    let mut max_sycophancy = 0.0_f64;
    for (position, earlier) in seat_indices.iter().enumerate() {
        for later in &seat_indices[position + 1..] {
            max_sycophancy = max_sycophancy.max(weighted_sycophancy_unchecked(
                &dict_geom, *earlier, *later, f,
            ));
        }
    }
    if !max_sycophancy.is_finite() || max_sycophancy > policy.sigma_max {
        return Err(OmpError::SycophancyCeilingExceeded {
            max_sycophancy,
            sigma_max: policy.sigma_max,
        });
    }

    let close = |claimed: &[f64], recomputed: &[f64]| {
        claimed
            .iter()
            .zip(recomputed)
            .all(|(a, b)| (a - b).abs() <= CLAIMED_PROJECTION_TOLERANCE)
    };
    let claims_hold = manifest
        .orthonormal_basis_q
        .iter()
        .zip(&basis)
        .all(|(claimed, recomputed)| close(claimed, recomputed))
        && close(&manifest.residual_vector_rk_f, &residual)
        && (manifest.residual_norm_l2 - residual_norm).abs() <= CLAIMED_PROJECTION_TOLERANCE;
    if !claims_hold {
        return Err(OmpError::ManifestInvalid(
            "claimed projection does not match the recomputation",
        ));
    }

    let message = manifest.seat_signing_bytes(&test_receipt_blake3)?;
    let mut all_valid = true;
    for (seat, signature) in seat_keys.iter().zip(&manifest.seat_signatures_mldsa65_b64u) {
        all_valid &= verify_mldsa65_b64u(
            &seat.verifying_key,
            QUORUM_SEAT_SIG_DOMAIN_V2,
            &message,
            signature,
        );
    }
    if !all_valid {
        return Err(OmpError::QuorumSignatureInvalid);
    }

    Ok(OmpQuorumReceiptV2 {
        schema: OMP_QUORUM_RECEIPT_SCHEMA_V2.to_owned(),
        task_id: manifest.task_id.clone(),
        commit_sha: manifest.commit_sha.clone(),
        git_tree_oid: manifest.git_tree_oid.clone(),
        omp_manifest_blake3: manifest.manifest_blake3()?,
        test_receipt_blake3,
        dictionary_blake3: dictionary.content_blake3()?,
        dictionary_epoch: dictionary.epoch,
        keys_policy_revision: keys_mirror.policy_revision,
        enforced_floor,
        quorum_cardinality_k: manifest.quorum_cardinality_k,
        selected_seats: manifest.selected_seats.clone(),
        selected_pubkeys_mldsa65_b64u: manifest.selected_pubkeys_mldsa65_b64u.clone(),
        seat_key_ids: seat_keys.iter().map(|s| s.key_id.clone()).collect(),
        cwcard_inner_commitments_sha256: inputs
            .cwcards
            .iter()
            .map(|c| c.inner_commitment_sha256().map(hex::encode))
            .collect::<Result<Vec<String>, OmpError>>()?,
        recomputed_residual_norm_l2: residual_norm,
        eps_policy_threshold: manifest.eps_policy_threshold,
        required_tier_eps_policy: policy.required_tier_eps_policy,
        max_pairwise_sycophancy: max_sycophancy,
        sigma_max: policy.sigma_max,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dictionary::{
        DEFAULT_SIGMA_SAME_CHECKPOINT, DEFAULT_SIGMA_SAME_VENDOR, SeatRegistrationV1,
    };
    use crate::merge_gate::OmpQuorumManifestV1;
    use crate::solver::{CpOmpConfig, CpOmpRequest, solve_cp_omp};

    fn test_kp(tag: u8) -> MlDsa65QuorumKeypair {
        MlDsa65QuorumKeypair::from_seed([tag; 32]).unwrap()
    }

    fn make_descriptor(seat: &str, kp: &MlDsa65QuorumKeypair, nonce: &str) -> CwKeyDescriptorV1 {
        CwKeyDescriptorV1 {
            org_id: "org-emun".to_owned(),
            repo_id: "repo-chinwag".to_owned(),
            owner_id: seat.to_owned(),
            purpose: KeyPurposeV1::SeatAuthorSign,
            suite_id: MLDSA65_SUITE_ID.to_owned(),
            pubkey_b64u: kp.public_key_b64u(),
            nonce_hex: nonce.to_owned(),
        }
    }

    fn make_dictionary(controller: &MlDsa65QuorumKeypair) -> OmpDictionaryStateV2 {
        let seats = vec![
            SeatRegistrationV1 {
                seat_id: "RUST".to_owned(),
                model_family: "openai".to_owned(),
                checkpoint: "gpt-6.3-astra".to_owned(),
                capability_prior: vec![0.9, 0.7, 0.2, 0.2, 0.2, 0.5, 0.1, 0.4],
            },
            SeatRegistrationV1 {
                seat_id: "ALISTAIR".to_owned(),
                model_family: "anthropic".to_owned(),
                checkpoint: "claude-opus-5.5".to_owned(),
                capability_prior: vec![0.2, 0.2, 0.95, 0.3, 0.85, 0.3, 0.1, 0.2],
            },
            SeatRegistrationV1 {
                seat_id: "QA".to_owned(),
                model_family: "google".to_owned(),
                checkpoint: "gemini-4-neon".to_owned(),
                capability_prior: vec![0.3, 0.8, 0.3, 0.85, 0.2, 0.7, 0.6, 0.3],
            },
            SeatRegistrationV1 {
                seat_id: "ARCHITECT".to_owned(),
                model_family: "openai".to_owned(),
                checkpoint: "gpt-6.3-astra".to_owned(),
                capability_prior: vec![0.85, 0.75, 0.3, 0.25, 0.25, 0.45, 0.15, 0.35],
            },
        ];
        let v1 = OmpDictionaryStateV1::seed_baseline(
            &"a".repeat(64),
            &seats,
            DEFAULT_SIGMA_SAME_CHECKPOINT,
            DEFAULT_SIGMA_SAME_VENDOR,
        )
        .unwrap();
        let mut v2 = OmpDictionaryStateV2::from_v1_unsigned(&v1);
        v2.sign(controller).unwrap();
        v2
    }

    fn make_cwcard(
        sender_seat: &str,
        recipient_seat: &str,
        tree_oid: &str,
        signer: &MlDsa65QuorumKeypair,
    ) -> ZeroSmalltalkCwCardPacketV2 {
        let mut card = ZeroSmalltalkCwCardPacketV2 {
            schema: ZERO_SMALLTALK_CWCARD_SCHEMA_V2.to_owned(),
            task_id: "CHWG-PQC-14".to_owned(),
            round_index: 1,
            sender_actor: format!("{sender_seat}#01a2b3c4d5e6f708192a3b4c5d6e7f80"),
            recipient_actor: format!("{recipient_seat}#99a2b3c4d5e6f708192a3b4c5d6e7f81"),
            git_tree_oid: tree_oid.to_owned(),
            jj_change_id: None,
            leased_scope_globs: vec!["crates/chinwag-omp/src/pqc_quorum.rs".to_owned()],
            unified_diff_patch: "--- a/crates/chinwag-omp/src/pqc_quorum.rs\n+++ b/crates/chinwag-omp/src/pqc_quorum.rs\n@@ -1,1 +1,1 @@\n-old\n+new\n".to_owned(),
            defect_vectors: vec![],
            sandbox_test_exit_code: 0,
            sandbox_test_digest_blake3: "b".repeat(64),
            claimed_token_count: 120,
            sender_sig_mldsa65_b64u: String::new(),
        };
        card.sign(signer).unwrap();
        card
    }

    #[test]
    fn check_14_explicit_k_of_n_mldsa65_quorum_rotation_collinearity_and_frozen_schemes() {
        let controller = test_kp(0x10);
        let rust_kp = test_kp(0x21);
        let alistair_kp = test_kp(0x22);
        let qa_kp = test_kp(0x23);
        let arch_kp = test_kp(0x24);
        let rust_rotated_kp = test_kp(0x25);

        let dict = make_dictionary(&controller);
        let dict_v1 = dict.to_v1_geometry();
        let f = vec![0.6, 0.3, 0.7, 0.1, 0.2, 0.1, 0.0, 0.1];
        let norm_f = l2_norm(&f);
        let f_unit: Vec<f64> = f.into_iter().map(|x| x / norm_f).collect();

        let sol = solve_cp_omp(
            &CpOmpRequest {
                dictionary: &dict_v1,
                risk_vector: &f_unit,
                pinned_driver: None,
                ineligible_seats: &[],
                waterfall: None,
            },
            &CpOmpConfig::pat10_baseline(0.45),
        )
        .unwrap();
        assert!(sol.quorum_cardinality_k >= 2);

        let key_for = |seat: &str| match seat {
            "RUST" => &rust_kp,
            "ALISTAIR" => &alistair_kp,
            "QA" => &qa_kp,
            "ARCHITECT" => &arch_kp,
            _ => unreachable!(),
        };

        let commit_sha = "1".repeat(40);
        let tree_oid = "2".repeat(40);
        let scope_globs = vec!["crates/chinwag-omp/src/pqc_quorum.rs".to_owned()];
        let test_now: u64 = 1_798_000_500;
        let pks: Vec<String> = sol
            .selected_seats
            .iter()
            .map(|s| key_for(s).public_key_b64u())
            .collect();
        let mut manifest = OmpQuorumManifestV2::from_solution(
            &sol,
            "CHWG-PQC-14",
            "merge_gate",
            scope_globs.clone(),
            2,
            1_798_000_000,
            1_798_001_000,
            &commit_sha,
            &tree_oid,
            pks,
        )
        .unwrap();

        let card = make_cwcard(
            &sol.selected_seats[0],
            &sol.selected_seats[1],
            &tree_oid,
            key_for(&sol.selected_seats[0]),
        );
        for (idx, seat) in sol.selected_seats.iter().enumerate() {
            manifest
                .sign_seat(idx, &card.sandbox_test_digest_blake3, key_for(seat))
                .unwrap();
        }

        let mut signers = AllowedSignersPqcV2::new();
        for seat in &sol.selected_seats {
            signers
                .register_seat_pubkey(seat, &key_for(seat).public_key_b64u())
                .unwrap();
        }
        let descriptors: Vec<CwKeyDescriptorV1> = sol
            .selected_seats
            .iter()
            .enumerate()
            .map(|(i, s)| make_descriptor(s, key_for(s), &format!("0011220{i}")))
            .collect();

        let repo = tempfile::tempdir().unwrap();
        let mirror = VerifiedRepoKeysMirrorV1 {
            policy_revision: 10,
            revocation_floor_revision: 8,
            governance_epoch: 2,
            threshold_k: sol.quorum_cardinality_k,
            prev_manifest_sha256: [0u8; 32],
            seen_and_revoked_key_ids: vec![],
            seen_and_revoked_pubkey_sha256: vec![],
            owner_freeze_active: false,
        };
        let policy = MergeGatePolicy {
            required_tier_eps_policy: 0.45,
            sigma_max: 5.0,
        };

        // 1. Valid explicit k-of-n ML-DSA-65 approval passes!
        let receipt = verify_omp_quorum_merge_gate_v2(&MergeGateInputsV2 {
            repo_root: repo.path(),
            dictionary: &dict,
            controller_pubkey_bytes: controller.public_key_bytes(),
            controller_verifying_key: controller.verifying_key(),
            keys_mirror: &mirror,
            owner_local_floor: 9,
            artifacts_verified_head: 10,
            allowed_signers: &signers,
            seat_keys: &descriptors,
            manifest: &manifest,
            cwcards: std::slice::from_ref(&card),
            policy: policy.clone(),
            expected_action: "merge_gate",
            expected_authorized_scope: &scope_globs,
            expected_governance_epoch: 2,
            now_unix: test_now,
        })
        .unwrap();
        assert_eq!(receipt.schema, OMP_QUORUM_RECEIPT_SCHEMA_V2);
        assert_eq!(receipt.quorum_cardinality_k, sol.quorum_cardinality_k);

        // 1b. Codex H-03 negative gates: action mismatch, scope mismatch, governance epoch mismatch,
        // approval expiry / not-yet-valid, AND duplicate canonical principal_id across distinct seats!
        assert!(matches!(
            verify_omp_quorum_merge_gate_v2(&MergeGateInputsV2 {
                repo_root: repo.path(),
                dictionary: &dict,
                controller_pubkey_bytes: controller.public_key_bytes(),
                controller_verifying_key: controller.verifying_key(),
                keys_mirror: &mirror,
                owner_local_floor: 9,
                artifacts_verified_head: 10,
                allowed_signers: &signers,
                seat_keys: &descriptors,
                manifest: &manifest,
                cwcards: std::slice::from_ref(&card),
                policy: policy.clone(),
                expected_action: "release_promote",
                expected_authorized_scope: &scope_globs,
                expected_governance_epoch: 2,
                now_unix: test_now,
            }),
            Err(OmpError::ApprovalContextMismatch(_))
        ));
        let other_scope = vec!["crates/other/src/lib.rs".to_owned()];
        assert!(matches!(
            verify_omp_quorum_merge_gate_v2(&MergeGateInputsV2 {
                repo_root: repo.path(),
                dictionary: &dict,
                controller_pubkey_bytes: controller.public_key_bytes(),
                controller_verifying_key: controller.verifying_key(),
                keys_mirror: &mirror,
                owner_local_floor: 9,
                artifacts_verified_head: 10,
                allowed_signers: &signers,
                seat_keys: &descriptors,
                manifest: &manifest,
                cwcards: std::slice::from_ref(&card),
                policy: policy.clone(),
                expected_action: "merge_gate",
                expected_authorized_scope: &other_scope,
                expected_governance_epoch: 2,
                now_unix: test_now,
            }),
            Err(OmpError::ApprovalContextMismatch(_))
        ));
        assert!(matches!(
            verify_omp_quorum_merge_gate_v2(&MergeGateInputsV2 {
                repo_root: repo.path(),
                dictionary: &dict,
                controller_pubkey_bytes: controller.public_key_bytes(),
                controller_verifying_key: controller.verifying_key(),
                keys_mirror: &mirror,
                owner_local_floor: 9,
                artifacts_verified_head: 10,
                allowed_signers: &signers,
                seat_keys: &descriptors,
                manifest: &manifest,
                cwcards: std::slice::from_ref(&card),
                policy: policy.clone(),
                expected_action: "merge_gate",
                expected_authorized_scope: &scope_globs,
                expected_governance_epoch: 3,
                now_unix: test_now,
            }),
            Err(OmpError::ApprovalContextMismatch(_))
        ));
        assert_eq!(
            verify_omp_quorum_merge_gate_v2(&MergeGateInputsV2 {
                repo_root: repo.path(),
                dictionary: &dict,
                controller_pubkey_bytes: controller.public_key_bytes(),
                controller_verifying_key: controller.verifying_key(),
                keys_mirror: &mirror,
                owner_local_floor: 9,
                artifacts_verified_head: 10,
                allowed_signers: &signers,
                seat_keys: &descriptors,
                manifest: &manifest,
                cwcards: std::slice::from_ref(&card),
                policy: policy.clone(),
                expected_action: "merge_gate",
                expected_authorized_scope: &scope_globs,
                expected_governance_epoch: 2,
                now_unix: 1_798_001_001,
            }),
            Err(OmpError::ApprovalExpiredOrNotYetValid)
        );
        assert_eq!(
            verify_omp_quorum_merge_gate_v2(&MergeGateInputsV2 {
                repo_root: repo.path(),
                dictionary: &dict,
                controller_pubkey_bytes: controller.public_key_bytes(),
                controller_verifying_key: controller.verifying_key(),
                keys_mirror: &mirror,
                owner_local_floor: 9,
                artifacts_verified_head: 10,
                allowed_signers: &signers,
                seat_keys: &descriptors,
                manifest: &manifest,
                cwcards: std::slice::from_ref(&card),
                policy: policy.clone(),
                expected_action: "merge_gate",
                expected_authorized_scope: &scope_globs,
                expected_governance_epoch: 2,
                now_unix: 1_797_999_999,
            }),
            Err(OmpError::ApprovalExpiredOrNotYetValid)
        );
        let mut shared_principal_signers = AllowedSignersPqcV2::new();
        for seat in &sol.selected_seats {
            shared_principal_signers
                .register_seat_principal_pubkey(
                    seat,
                    "principal:same-human",
                    &key_for(seat).public_key_b64u(),
                )
                .unwrap();
        }
        assert_eq!(
            verify_omp_quorum_merge_gate_v2(&MergeGateInputsV2 {
                repo_root: repo.path(),
                dictionary: &dict,
                controller_pubkey_bytes: controller.public_key_bytes(),
                controller_verifying_key: controller.verifying_key(),
                keys_mirror: &mirror,
                owner_local_floor: 9,
                artifacts_verified_head: 10,
                allowed_signers: &shared_principal_signers,
                seat_keys: &descriptors,
                manifest: &manifest,
                cwcards: std::slice::from_ref(&card),
                policy: policy.clone(),
                expected_action: "merge_gate",
                expected_authorized_scope: &scope_globs,
                expected_governance_epoch: 2,
                now_unix: test_now,
            }),
            Err(OmpError::DuplicatePrincipalViolation)
        );

        // 2. bls12_381_aggregate_sig is DELETED and rejected on BOTH complete valid V1 and V2 JSON (Codex L-01)!
        let mut v2_val = serde_json::to_value(&manifest).unwrap();
        v2_val.as_object_mut().unwrap().insert(
            "bls12_381_aggregate_sig".into(),
            serde_json::json!("deadbeef"),
        );
        assert!(serde_json::from_value::<OmpQuorumManifestV2>(v2_val).is_err());

        let complete_valid_v1 = OmpQuorumManifestV1 {
            schema: crate::merge_gate::OMP_QUORUM_MANIFEST_SCHEMA_V1.to_owned(),
            task_id: "CHWG-PQC-14".to_owned(),
            commit_sha: commit_sha.clone(),
            git_tree_oid: tree_oid.clone(),
            task_risk_vector_f: f_unit.clone(),
            quorum_cardinality_k: 2,
            selected_seats: vec!["RUST".into(), "ALISTAIR".into()],
            selected_pubkeys_ed25519: vec![
                URL_SAFE_NO_PAD.encode([0x11u8; 32]),
                URL_SAFE_NO_PAD.encode([0x22u8; 32]),
            ],
            orthonormal_basis_q: vec![f_unit.clone(), f_unit.clone()],
            residual_vector_rk_f: vec![0.0; f_unit.len()],
            residual_norm_l2: 0.0,
            eps_policy_threshold: 0.45,
            seat_signatures_ed25519: vec![
                URL_SAFE_NO_PAD.encode([0x33u8; 64]),
                URL_SAFE_NO_PAD.encode([0x44u8; 64]),
            ],
        };
        let mut v1_val = serde_json::to_value(&complete_valid_v1).unwrap();
        assert!(serde_json::from_value::<OmpQuorumManifestV1>(v1_val.clone()).is_ok());
        v1_val.as_object_mut().unwrap().insert(
            "bls12_381_aggregate_sig".into(),
            serde_json::json!("deadbeef"),
        );
        assert!(serde_json::from_value::<OmpQuorumManifestV1>(v1_val).is_err());

        // 3. Frozen schemes (tBLS, FROST, BBS+, ECVRF, Ed25519) fail closed!
        for frozen in [
            "tBLS-12-381",
            "FROST-ed25519",
            "BBS+-bls12-381",
            "ECVRF-p256",
            "ed25519",
        ] {
            let mut bad_descs = descriptors.clone();
            bad_descs[0].suite_id = frozen.to_owned();
            let err = verify_omp_quorum_merge_gate_v2(&MergeGateInputsV2 {
                repo_root: repo.path(),
                dictionary: &dict,
                controller_pubkey_bytes: controller.public_key_bytes(),
                controller_verifying_key: controller.verifying_key(),
                keys_mirror: &mirror,
                owner_local_floor: 9,
                artifacts_verified_head: 10,
                allowed_signers: &signers,
                seat_keys: &bad_descs,
                manifest: &manifest,
                cwcards: std::slice::from_ref(&card),
                policy: policy.clone(),
                expected_action: "merge_gate",
                expected_authorized_scope: &scope_globs,
                expected_governance_epoch: 2,
                now_unix: test_now,
            })
            .unwrap_err();
            assert!(
                matches!(err, OmpError::FrozenClassicalSchemeRejected(_)),
                "expected FrozenClassicalSchemeRejected for {frozen}, got {err:?}"
            );
        }

        // 4. Collinear model family (`RUST` openai + `ARCHITECT` openai) rejected (Claim 22)!
        let col_basis = {
            let mut b = Vec::new();
            let u0 = orthonormalize_against(&dict_v1.basis_columns[0], &b).unwrap();
            b.push(u0);
            let u1 = orthonormalize_against(&dict_v1.basis_columns[3], &b).unwrap();
            b.push(u1);
            b
        };
        let col_res = project_out(&f_unit, &col_basis);
        let mut col_manifest = OmpQuorumManifestV2 {
            schema: OMP_QUORUM_MANIFEST_SCHEMA_V2.to_owned(),
            task_id: "CHWG-PQC-14".to_owned(),
            approved_action: "merge_gate".to_owned(),
            authorized_scope_globs: scope_globs.clone(),
            governance_epoch: 2,
            approval_not_before_unix: 1_798_000_000,
            approval_expires_at_unix: 1_798_001_000,
            commit_sha: commit_sha.clone(),
            git_tree_oid: tree_oid.clone(),
            task_risk_vector_f: f_unit.clone(),
            quorum_cardinality_k: 2,
            selected_seats: vec!["RUST".into(), "ARCHITECT".into()],
            selected_pubkeys_mldsa65_b64u: vec![
                rust_kp.public_key_b64u(),
                arch_kp.public_key_b64u(),
            ],
            orthonormal_basis_q: col_basis,
            residual_norm_l2: l2_norm(&col_res),
            residual_vector_rk_f: col_res,
            eps_policy_threshold: 0.99,
            seat_signatures_mldsa65_b64u: vec![String::new(); 2],
        };
        let col_card = make_cwcard("RUST", "ARCHITECT", &tree_oid, &rust_kp);
        col_manifest
            .sign_seat(0, &col_card.sandbox_test_digest_blake3, &rust_kp)
            .unwrap();
        col_manifest
            .sign_seat(1, &col_card.sandbox_test_digest_blake3, &arch_kp)
            .unwrap();
        let mut col_signers = AllowedSignersPqcV2::new();
        col_signers
            .register_seat_pubkey("RUST", &rust_kp.public_key_b64u())
            .unwrap();
        col_signers
            .register_seat_pubkey("ARCHITECT", &arch_kp.public_key_b64u())
            .unwrap();
        let col_descs = vec![
            make_descriptor("RUST", &rust_kp, "aabb0001"),
            make_descriptor("ARCHITECT", &arch_kp, "aabb0002"),
        ];
        assert_eq!(
            verify_omp_quorum_merge_gate_v2(&MergeGateInputsV2 {
                repo_root: repo.path(),
                dictionary: &dict,
                controller_pubkey_bytes: controller.public_key_bytes(),
                controller_verifying_key: controller.verifying_key(),
                keys_mirror: &VerifiedRepoKeysMirrorV1 {
                    threshold_k: 2,
                    ..mirror.clone()
                },
                owner_local_floor: 9,
                artifacts_verified_head: 10,
                allowed_signers: &col_signers,
                seat_keys: &col_descs,
                manifest: &col_manifest,
                cwcards: &[col_card],
                policy: MergeGatePolicy {
                    required_tier_eps_policy: 0.99,
                    sigma_max: 20.0,
                },
                expected_action: "merge_gate",
                expected_authorized_scope: &scope_globs,
                expected_governance_epoch: 2,
                now_unix: test_now,
            })
            .unwrap_err(),
            OmpError::CollinearModelFamilyRejected
        );

        // 5. Key rotation + old key tombstoning: rotate seat[0] to `rust_rotated_kp`,
        // tombstone old pubkey + key_id, prove old manifest fails & rotated passes!
        let old_seat = &sol.selected_seats[0];
        let old_pk = key_for(old_seat).public_key_bytes();
        let old_key_id = derive_cwkey1_id(&descriptors[0]).unwrap();
        let rotated_mirror = VerifiedRepoKeysMirrorV1 {
            policy_revision: 11,
            seen_and_revoked_key_ids: vec![old_key_id],
            seen_and_revoked_pubkey_sha256: vec![sha256(&[old_pk])],
            ..mirror.clone()
        };
        assert_eq!(
            verify_omp_quorum_merge_gate_v2(&MergeGateInputsV2 {
                repo_root: repo.path(),
                dictionary: &dict,
                controller_pubkey_bytes: controller.public_key_bytes(),
                controller_verifying_key: controller.verifying_key(),
                keys_mirror: &rotated_mirror,
                owner_local_floor: 9,
                artifacts_verified_head: 10,
                allowed_signers: &signers,
                seat_keys: &descriptors,
                manifest: &manifest,
                cwcards: std::slice::from_ref(&card),
                policy: policy.clone(),
                expected_action: "merge_gate",
                expected_authorized_scope: &scope_globs,
                expected_governance_epoch: 2,
                now_unix: test_now,
            })
            .unwrap_err(),
            OmpError::TombstonedSeatKey
        );

        let mut rot_signers = AllowedSignersPqcV2::new();
        rot_signers
            .register_seat_pubkey(old_seat, &rust_rotated_kp.public_key_b64u())
            .unwrap();
        for seat in &sol.selected_seats[1..] {
            rot_signers
                .register_seat_pubkey(seat, &key_for(seat).public_key_b64u())
                .unwrap();
        }
        let mut rot_descs = descriptors.clone();
        rot_descs[0] = make_descriptor(old_seat, &rust_rotated_kp, "ff112200");
        let mut rot_manifest = manifest.clone();
        rot_manifest.selected_pubkeys_mldsa65_b64u[0] = rust_rotated_kp.public_key_b64u();
        let rot_card = make_cwcard(
            old_seat,
            &sol.selected_seats[1],
            &tree_oid,
            &rust_rotated_kp,
        );
        rot_manifest
            .sign_seat(0, &rot_card.sandbox_test_digest_blake3, &rust_rotated_kp)
            .unwrap();
        for (idx, seat) in sol.selected_seats.iter().enumerate().skip(1) {
            rot_manifest
                .sign_seat(idx, &rot_card.sandbox_test_digest_blake3, key_for(seat))
                .unwrap();
        }
        let rot_receipt = verify_omp_quorum_merge_gate_v2(&MergeGateInputsV2 {
            repo_root: repo.path(),
            dictionary: &dict,
            controller_pubkey_bytes: controller.public_key_bytes(),
            controller_verifying_key: controller.verifying_key(),
            keys_mirror: &rotated_mirror,
            owner_local_floor: 9,
            artifacts_verified_head: 10,
            allowed_signers: &rot_signers,
            seat_keys: &rot_descs,
            manifest: &rot_manifest,
            cwcards: &[rot_card],
            policy,
            expected_action: "merge_gate",
            expected_authorized_scope: &scope_globs,
            expected_governance_epoch: 2,
            now_unix: test_now,
        })
        .unwrap();
        assert_eq!(rot_receipt.keys_policy_revision, 11);

        eprintln!(
            "CHECK_14_OMP_PQC_OK k={} residual={:.6} max_syc={:.6} bls_deleted=true rotated_rev=11",
            rot_receipt.quorum_cardinality_k,
            rot_receipt.recomputed_residual_norm_l2,
            rot_receipt.max_pairwise_sycophancy
        );
    }

    #[test]
    fn principal_id_normalization_blocks_case_and_whitespace_aliases() {
        let kp_a = MlDsa65QuorumKeypair::from_seed([0x71; 32]).unwrap();
        let kp_b = MlDsa65QuorumKeypair::from_seed([0x72; 32]).unwrap();
        let mut signers = AllowedSignersPqcV2::new();
        signers
            .register_seat_principal_pubkey("RUST", "  Principal:Alice ", &kp_a.public_key_b64u())
            .unwrap();
        signers
            .register_seat_principal_pubkey("TYPE", "principal:alice", &kp_b.public_key_b64u())
            .unwrap();
        assert_eq!(
            signers.principal_for_seat("RUST").unwrap(),
            "principal:alice"
        );
        assert_eq!(
            signers.principal_for_seat("RUST").unwrap(),
            signers.principal_for_seat("TYPE").unwrap()
        );
        // Re-registering same seat with equivalent mixed-case/padded principal succeeds idempotently,
        // while a distinct principal on the same seat fails closed with SoleKeypairPerSeatViolation.
        signers
            .register_seat_principal_pubkey("RUST", "PRINCIPAL:ALICE", &kp_a.public_key_b64u())
            .unwrap();
        assert_eq!(
            signers
                .register_seat_principal_pubkey("RUST", "principal:bob", &kp_a.public_key_b64u())
                .unwrap_err(),
            OmpError::SoleKeypairPerSeatViolation
        );
        // Reject internal whitespace & oversized pre-trim padded principal IDs using distinct keys
        // asserting exact AllowedSignersInvalid, plus Unicode case-folding equivalence (ALISTAIR R3)
        let kp_c = MlDsa65QuorumKeypair::from_seed([0x73; 32]).unwrap();
        let kp_d = MlDsa65QuorumKeypair::from_seed([0x74; 32]).unwrap();
        let kp_e = MlDsa65QuorumKeypair::from_seed([0x75; 32]).unwrap();
        let kp_f = MlDsa65QuorumKeypair::from_seed([0x76; 32]).unwrap();
        assert_eq!(
            signers
                .register_seat_principal_pubkey(
                    "QA",
                    "principal:alice smith",
                    &kp_c.public_key_b64u()
                )
                .unwrap_err(),
            OmpError::AllowedSignersInvalid { line: 1 }
        );
        let padded = format!("{}principal:alice", " ".repeat(120));
        assert_eq!(
            signers
                .register_seat_principal_pubkey("QA", &padded, &kp_d.public_key_b64u())
                .unwrap_err(),
            OmpError::AllowedSignersInvalid { line: 1 }
        );
        signers
            .register_seat_principal_pubkey("QA", "Principal:Älice", &kp_e.public_key_b64u())
            .unwrap();
        signers
            .register_seat_principal_pubkey("ARCHITECT", "principal:älice", &kp_f.public_key_b64u())
            .unwrap();
        assert_eq!(
            signers.principal_for_seat("QA").unwrap(),
            signers.principal_for_seat("ARCHITECT").unwrap()
        );
    }
}
