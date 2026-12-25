// Copyright (c) 2026 Emun Labs, Inc. (1401 Lavaca St STE 81335, Austin, TX 78701)
// SPDX-License-Identifier: Apache-2.0

//! Fail-closed Git/Jujutsu reference-update gate (CHWG-PAT-10 §6.5, §6.7, Claims 21, 22, 25).
//!
//! The gate trusts four inputs the caller must have authenticated out of band: the pinned
//! controller public key, the `.keys` mirror, the two floor revisions, and the
//! `.chinwag/allowed_signers` content. Everything else is verified here.

#![forbid(unsafe_code)]

use std::io::ErrorKind;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey;
#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
use crate::cwcard::{
    ZeroSmalltalkCwCardPacketV1, cwcard_inner_commitment_sha256, validate_zero_smalltalk_cwcard,
    verify_cwcard_signature,
};
#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
use crate::dictionary::OmpDictionaryStateV1;
use crate::dictionary::UNIT_NORM_TOLERANCE;
use crate::encoding::{
    ct_contains, ct_eq, decode_hex_array, domain_separated, is_git_oid, is_lower_hex,
    is_valid_seat_id, is_valid_task_id, sha256, sign_hex,
};
#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
use crate::encoding::{parse_verifying_key_hex, split_actor, verify_strict_hex};
use crate::error::OmpError;
use crate::jcs;
use crate::linalg::{all_finite, l2_norm};
#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
use crate::linalg::{orthonormalize_against, project_out};
#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
use crate::solver::weighted_sycophancy_unchecked;
use crate::solver::{CpOmpSolution, MAX_QUORUM_CARDINALITY, MIN_QUORUM_CARDINALITY};

pub const OMP_QUORUM_MANIFEST_SCHEMA_V1: &str = "chinwag-omp-quorum-manifest/v1";
pub const OMP_QUORUM_RECEIPT_SCHEMA_V1: &str = "chinwag-omp-quorum-receipt/v1";
pub const CWKEY1_PREFIX: &str = "cwkey1_";
pub const FORBIDDEN_QUORUM_FILE_NAME: &str = ".quorum";
pub const MAX_CWCARDS_PER_GATE: usize = 64;
/// Largest accepted gap between a manifest's claimed projection and the gate's recomputation.
pub const CLAIMED_PROJECTION_TOLERANCE: f64 = 1e-9;

const QUORUM_SEAT_SIG_DOMAIN: &[u8] = b"chinwag-omp-quorum-seat-sig-v1\0";
const MANIFEST_DIGEST_DOMAIN: &[u8] = b"chinwag-omp-quorum-manifest-blake3-v1\0";
const RECEIPT_DIGEST_DOMAIN: &[u8] = b"chinwag-omp-quorum-receipt-blake3-v1\0";
const KEY_ID_DOMAIN: &[u8] = b"chinwag.key-id.v1\0";
const SSH_ED25519: &str = "ssh-ed25519";
const SSH_ED25519_BLOB_PREFIX: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";
const MAX_ALLOWED_SIGNERS_BYTES: usize = 4 * 1024 * 1024;

/// The ten disjoint single-use Key Lifecycle V1.2 purposes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyPurposeV1 {
    RecipientPayloadEncrypt,
    ArchiveEncrypt,
    AcuGateEncrypt,
    SeatAuthorSign,
    TransportWakeSign,
    ReceiptSign,
    AcuPolicySign,
    QuorumGovernorSign,
    EmergencyRevokeSign,
    OrgRecoveryRootSign,
}

impl KeyPurposeV1 {
    pub const ALL: [Self; 10] = [
        Self::RecipientPayloadEncrypt,
        Self::ArchiveEncrypt,
        Self::AcuGateEncrypt,
        Self::SeatAuthorSign,
        Self::TransportWakeSign,
        Self::ReceiptSign,
        Self::AcuPolicySign,
        Self::QuorumGovernorSign,
        Self::EmergencyRevokeSign,
        Self::OrgRecoveryRootSign,
    ];

    /// The three KEM purposes. A key of these purposes never signs.
    #[must_use]
    pub const fn is_kem_encrypt_only(self) -> bool {
        matches!(
            self,
            Self::RecipientPayloadEncrypt | Self::ArchiveEncrypt | Self::AcuGateEncrypt
        )
    }

    /// The seven Ed25519 purposes. A key of these purposes never encrypts.
    #[must_use]
    pub const fn is_sign_only(self) -> bool {
        !self.is_kem_encrypt_only()
    }
}

/// The fields a `cwkey1_` identifier commits to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CwKeyDescriptorV1 {
    pub org_id: String,
    pub repo_id: String,
    pub owner_id: String,
    pub purpose: KeyPurposeV1,
    pub suite_id: String,
    /// Public key bytes, base64url without padding.
    pub pubkey_b64u: String,
    pub nonce_hex: String,
}

impl CwKeyDescriptorV1 {
    fn public_key_bytes(&self) -> Result<Vec<u8>, OmpError> {
        const INVALID: OmpError =
            OmpError::SeatKeyBindingInvalid("pubkey_b64u is not canonical base64url");
        let bytes = URL_SAFE_NO_PAD
            .decode(&self.pubkey_b64u)
            .map_err(|_| INVALID)?;
        if bytes.is_empty() || URL_SAFE_NO_PAD.encode(&bytes) != self.pubkey_b64u {
            return Err(INVALID);
        }
        Ok(bytes)
    }
}

/// `"cwkey1_" || hex(SHA-256("chinwag.key-id.v1\0" || JCS(descriptor)))`.
pub fn derive_cwkey1_id(descriptor: &CwKeyDescriptorV1) -> Result<String, OmpError> {
    let label_ok = |label: &str| {
        !label.is_empty() && label.len() <= 128 && label.chars().all(|c| c.is_ascii_graphic())
    };
    if ![
        &descriptor.org_id,
        &descriptor.repo_id,
        &descriptor.owner_id,
        &descriptor.suite_id,
    ]
    .into_iter()
    .all(|label| label_ok(label))
    {
        return Err(OmpError::SeatKeyBindingInvalid("key descriptor label"));
    }
    let nonce = &descriptor.nonce_hex;
    if nonce.is_empty() || nonce.len() > 128 || !is_lower_hex(nonce, nonce.len() / 2) {
        return Err(OmpError::SeatKeyBindingInvalid("nonce_hex"));
    }
    descriptor.public_key_bytes()?;
    let canonical = jcs::to_canonical_bytes(descriptor)?;
    Ok(format!(
        "{CWKEY1_PREFIX}{}",
        hex::encode(sha256(&[KEY_ID_DOMAIN, &canonical]))
    ))
}

/// The single canonical repository `.keys` mirror. A separate `.quorum` file is forbidden.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedRepoKeysMirrorV1 {
    pub policy_revision: u64,
    pub revocation_floor_revision: u64,
    pub governance_epoch: u64,
    pub threshold_k: u8,
    pub prev_manifest_sha256: [u8; 32],
    pub seen_and_revoked_key_ids: Vec<String>,
    pub seen_and_revoked_pubkey_sha256: Vec<[u8; 32]>,
    pub owner_freeze_active: bool,
}

impl VerifiedRepoKeysMirrorV1 {
    pub fn validate(&self) -> Result<(), OmpError> {
        if self.threshold_k == 0 {
            return Err(OmpError::KeysMirrorInvalid(
                "threshold_k must be at least 1",
            ));
        }
        if !self
            .seen_and_revoked_key_ids
            .iter()
            .all(|key_id| is_cwkey1_id(key_id))
        {
            return Err(OmpError::KeysMirrorInvalid(
                "revoked key id is not a cwkey1 id",
            ));
        }
        Ok(())
    }

    /// `max(owner_local_floor, artifacts_verified_head, revocation_floor_revision)`.
    #[must_use]
    pub fn enforced_floor(&self, owner_local_floor: u64, artifacts_verified_head: u64) -> u64 {
        owner_local_floor
            .max(artifacts_verified_head)
            .max(self.revocation_floor_revision)
    }

    /// True when the key matches the public-key tombstone set.
    ///
    /// Two preimages are checked so neither reading of the specification lets a revoked key
    /// through: SHA-256 of the raw 32 bytes, and SHA-256 of the lowercase hex text that the
    /// §6.7 pseudocode hashes.
    #[must_use]
    pub fn is_pubkey_tombstoned(&self, public_key: &[u8; 32]) -> bool {
        self.is_pubkey_bytes_tombstoned(public_key)
    }

    /// True when any variable-length public key (e.g., 32 B Ed25519 or 1,952 B ML-DSA-65)
    /// matches the public-key tombstone set by raw bytes, lowercase hex, or base64url no-pad.
    #[must_use]
    pub fn is_pubkey_bytes_tombstoned(&self, public_key: &[u8]) -> bool {
        let raw = sha256(&[public_key]);
        let hex_text = sha256(&[hex::encode(public_key).as_bytes()]);
        let b64_text = sha256(&[URL_SAFE_NO_PAD.encode(public_key).as_bytes()]);
        ct_contains(&self.seen_and_revoked_pubkey_sha256, &raw)
            | ct_contains(&self.seen_and_revoked_pubkey_sha256, &hex_text)
            | ct_contains(&self.seen_and_revoked_pubkey_sha256, &b64_text)
    }

    #[must_use]
    pub fn is_key_id_tombstoned(&self, key_id: &str) -> bool {
        ct_contains(&self.seen_and_revoked_key_ids, key_id.as_bytes())
    }
}

fn is_cwkey1_id(value: &str) -> bool {
    value
        .strip_prefix(CWKEY1_PREFIX)
        .is_some_and(|digest| is_lower_hex(digest, 32))
}

/// Rejects a repository that carries a `.quorum` entry of any kind at its root or under
/// `.chinwag/`. Any filesystem error other than absence also fails.
pub fn ensure_no_dot_quorum_file(repo_root: &Path) -> Result<(), OmpError> {
    let io = |error: std::io::Error| OmpError::Persistence(error.kind());
    if !std::fs::metadata(repo_root).map_err(io)?.is_dir() {
        return Err(OmpError::Persistence(ErrorKind::NotADirectory));
    }
    for candidate in [
        repo_root.join(FORBIDDEN_QUORUM_FILE_NAME),
        repo_root.join(".chinwag").join(FORBIDDEN_QUORUM_FILE_NAME),
    ] {
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) => return Err(OmpError::ForbiddenDotQuorumFile),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            // A missing `.chinwag` directory reports the parent as not a directory on some
            // platforms only when the parent is a file, which is itself a malformed repository.
            Err(error) => return Err(io(error)),
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedSignerEntry {
    /// Upper-case seat label, when the line carries one.
    pub seat: Option<String>,
    pub public_key: [u8; 32],
}

/// Parsed `.chinwag/allowed_signers`.
///
/// Seat labels follow the two conventions `chinwag-swarm` reads: a `chinwag <SEAT>` comment
/// after the key, or a `<seat>-agent@chinwag.sh` principal. Unlike that parser this one is
/// strict: a malformed Ed25519 line or any signer option fails the whole file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllowedSigners {
    entries: Vec<AllowedSignerEntry>,
}

impl AllowedSigners {
    pub fn parse(content: &str) -> Result<Self, OmpError> {
        if content.len() > MAX_ALLOWED_SIGNERS_BYTES {
            return Err(OmpError::AllowedSignersInvalid { line: 0 });
        }
        let mut entries = Vec::new();
        for (index, raw) in content.lines().enumerate() {
            let invalid = OmpError::AllowedSignersInvalid { line: index + 1 };
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let Some(algorithm) = tokens.iter().position(|token| *token == SSH_ED25519) else {
                let other_key_type = tokens.iter().skip(1).any(|token| {
                    ["ssh-", "ecdsa-", "sk-"]
                        .iter()
                        .any(|prefix| token.starts_with(prefix))
                });
                if other_key_type {
                    continue;
                }
                return Err(invalid);
            };
            // Options sit between the principals and the key type. None is supported: a
            // validity window or certificate authority entry must not pass as a plain seat key.
            if algorithm != 1 {
                return Err(invalid);
            }
            let blob = tokens
                .get(2)
                .and_then(|encoded| STANDARD.decode(encoded).ok())
                .ok_or(invalid.clone())?;
            let public_key: [u8; 32] = blob
                .strip_prefix(SSH_ED25519_BLOB_PREFIX)
                .and_then(|key| key.try_into().ok())
                .ok_or(invalid)?;
            let label = match (tokens.get(3), tokens.get(4)) {
                (Some(tag), Some(seat)) if tag.eq_ignore_ascii_case("chinwag") => Some(*seat),
                _ => tokens[0].strip_suffix("-agent@chinwag.sh"),
            };
            let seat = label
                .map(str::to_ascii_uppercase)
                .filter(|seat| is_valid_seat_id(seat));
            entries.push(AllowedSignerEntry { seat, public_key });
        }
        Ok(Self { entries })
    }

    #[must_use]
    pub fn entries(&self) -> &[AllowedSignerEntry] {
        &self.entries
    }

    /// The one key registered to `seat`, provided no other seat or unlabeled line shares it
    /// (INV-SOLE-KEYPAIR-PER-SEAT-01).
    pub fn sole_key_for_seat(&self, seat: &str) -> Result<[u8; 32], OmpError> {
        let mut keys = self
            .entries
            .iter()
            .filter(|entry| entry.seat.as_deref() == Some(seat))
            .map(|entry| entry.public_key);
        let key = keys.next().ok_or(OmpError::SeatKeyNotAllowed)?;
        if keys.any(|other| !ct_eq(&other, &key)) {
            return Err(OmpError::SoleKeypairPerSeatViolation);
        }
        let shared = self
            .entries
            .iter()
            .any(|entry| entry.seat.as_deref() != Some(seat) && ct_eq(&entry.public_key, &key));
        if shared {
            return Err(OmpError::SoleKeypairPerSeatViolation);
        }
        Ok(key)
    }
}

/// Certified CP-OMP quorum assignment and subspace residual proof.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmpQuorumManifestV1 {
    pub schema: String,
    pub task_id: String,
    pub commit_sha: String,
    pub git_tree_oid: String,
    pub task_risk_vector_f: Vec<f64>,
    pub quorum_cardinality_k: u8,
    pub selected_seats: Vec<String>,
    pub selected_pubkeys_ed25519: Vec<String>,
    /// `Q_K` as `K` orthonormal vectors of length `d_t`.
    pub orthonormal_basis_q: Vec<Vec<f64>>,
    pub residual_vector_rk_f: Vec<f64>,
    pub residual_norm_l2: f64,
    pub eps_policy_threshold: f64,
    pub seat_signatures_ed25519: Vec<String>,
}

/// The tuple every quorum seat signs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct QuorumSeatSigningTupleV1<'a> {
    commit_sha: &'a str,
    git_tree_oid: &'a str,
    omp_manifest_blake3: &'a str,
    test_receipt_blake3: &'a str,
}

impl OmpQuorumManifestV1 {
    /// An unsigned manifest for a solved quorum. `selected_pubkeys_ed25519[i]` is the lowercase
    /// hex key of `solution.selected_seats[i]`.
    pub fn from_solution(
        solution: &CpOmpSolution,
        task_id: &str,
        commit_sha: &str,
        git_tree_oid: &str,
        selected_pubkeys_ed25519: Vec<String>,
    ) -> Result<Self, OmpError> {
        let manifest = Self {
            schema: OMP_QUORUM_MANIFEST_SCHEMA_V1.to_owned(),
            task_id: task_id.to_owned(),
            commit_sha: commit_sha.to_owned(),
            git_tree_oid: git_tree_oid.to_owned(),
            task_risk_vector_f: solution.risk_vector.clone(),
            quorum_cardinality_k: solution.quorum_cardinality_k,
            selected_seats: solution.selected_seats.clone(),
            selected_pubkeys_ed25519,
            orthonormal_basis_q: solution.orthonormal_basis_q.clone(),
            residual_vector_rk_f: solution.residual_vector.clone(),
            residual_norm_l2: solution.residual_norm_l2,
            eps_policy_threshold: solution.eps_policy,
            seat_signatures_ed25519: vec![
                String::new();
                usize::from(solution.quorum_cardinality_k)
            ],
        };
        manifest.validate_content()?;
        Ok(manifest)
    }

    /// Checks everything the seats sign. Signature fields are checked by [`Self::validate`].
    pub fn validate_content(&self) -> Result<(), OmpError> {
        let invalid = |reason| Err(OmpError::ManifestInvalid(reason));
        if self.schema != OMP_QUORUM_MANIFEST_SCHEMA_V1 {
            return invalid("unexpected schema");
        }
        if !is_valid_task_id(&self.task_id) {
            return invalid("task_id");
        }
        if !is_git_oid(&self.commit_sha) || !is_git_oid(&self.git_tree_oid) {
            return invalid("commit_sha and git_tree_oid must be lowercase hex object ids");
        }
        let k = usize::from(self.quorum_cardinality_k);
        let distinct_seats = self
            .selected_seats
            .iter()
            .enumerate()
            .all(|(index, seat)| !self.selected_seats[..index].contains(seat));
        if !(MIN_QUORUM_CARDINALITY..=MAX_QUORUM_CARDINALITY).contains(&self.quorum_cardinality_k)
            || self.selected_seats.len() != k
            || self.selected_pubkeys_ed25519.len() != k
            || self.seat_signatures_ed25519.len() != k
            || !distinct_seats
        {
            return Err(OmpError::InvalidQuorumCardinality);
        }
        if !self
            .selected_seats
            .iter()
            .all(|seat| is_valid_seat_id(seat))
        {
            return invalid("selected seat identifier");
        }
        if !self
            .selected_pubkeys_ed25519
            .iter()
            .all(|key| is_lower_hex(key, 32))
        {
            return invalid("public keys must be 64 lowercase hex characters");
        }
        let f = &self.task_risk_vector_f;
        if f.is_empty() || !all_finite(f) || (l2_norm(f) - 1.0).abs() > UNIT_NORM_TOLERANCE {
            return invalid("task risk vector must be a finite unit vector");
        }
        if self.orthonormal_basis_q.len() != k
            || self
                .orthonormal_basis_q
                .iter()
                .any(|column| column.len() != f.len() || !all_finite(column))
            || self.residual_vector_rk_f.len() != f.len()
            || !all_finite(&self.residual_vector_rk_f)
            || !(self.residual_norm_l2.is_finite() && self.residual_norm_l2 >= 0.0)
        {
            return invalid("projection fields have the wrong shape or a non-finite entry");
        }
        if !(self.eps_policy_threshold.is_finite()
            && self.eps_policy_threshold > 0.0
            && self.eps_policy_threshold < 1.0)
        {
            return invalid("eps_policy_threshold must lie in (0, 1)");
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), OmpError> {
        self.validate_content()?;
        if !self
            .seat_signatures_ed25519
            .iter()
            .all(|signature| is_lower_hex(signature, 64))
        {
            return Err(OmpError::ManifestInvalid(
                "seat signatures must be 128 lowercase hex characters",
            ));
        }
        Ok(())
    }

    /// `omp_manifest_blake3`: BLAKE3 over the canonical manifest without its signature fields.
    pub fn manifest_blake3(&self) -> Result<String, OmpError> {
        self.validate_content()?;
        let canonical = jcs::to_canonical_bytes_without(self, &["seat_signatures_ed25519"])?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(MANIFEST_DIGEST_DOMAIN);
        hasher.update(&canonical);
        Ok(hasher.finalize().to_hex().to_string())
    }

    /// `"chinwag-omp-quorum-seat-sig-v1\0" || JCS({commit_sha, git_tree_oid,
    /// omp_manifest_blake3, test_receipt_blake3})`.
    pub fn seat_signing_bytes(&self, test_receipt_blake3: &str) -> Result<Vec<u8>, OmpError> {
        if !is_lower_hex(test_receipt_blake3, 32) {
            return Err(OmpError::ManifestInvalid(
                "test receipt digest must be 64 lowercase hex characters",
            ));
        }
        let manifest_digest = self.manifest_blake3()?;
        let canonical = jcs::to_canonical_bytes(&QuorumSeatSigningTupleV1 {
            commit_sha: &self.commit_sha,
            git_tree_oid: &self.git_tree_oid,
            omp_manifest_blake3: &manifest_digest,
            test_receipt_blake3,
        })?;
        Ok(domain_separated(QUORUM_SEAT_SIG_DOMAIN, &canonical))
    }

    /// Signs as the seat at `seat_position`. The key must be the one the manifest pins there.
    pub fn sign_seat(
        &mut self,
        seat_position: usize,
        seat_key: &SigningKey,
        test_receipt_blake3: &str,
    ) -> Result<(), OmpError> {
        let message = self.seat_signing_bytes(test_receipt_blake3)?;
        let pinned = self
            .selected_pubkeys_ed25519
            .get(seat_position)
            .and_then(|key| decode_hex_array::<32>(key))
            .ok_or(OmpError::SeatKeyBindingInvalid(
                "no pinned key at this position",
            ))?;
        if !ct_eq(&pinned, seat_key.verifying_key().as_bytes()) {
            return Err(OmpError::SeatKeyBindingInvalid(
                "signing key is not the key pinned for this seat",
            ));
        }
        self.seat_signatures_ed25519[seat_position] = sign_hex(seat_key, &message);
        Ok(())
    }
}

/// Deterministic record of a passed gate, ready to seal into a `CHWGCE02` or `CHWGACU2` capsule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmpQuorumReceiptV1 {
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
    pub selected_pubkeys_ed25519: Vec<String>,
    pub seat_key_ids: Vec<String>,
    pub cwcard_inner_commitments_sha256: Vec<String>,
    pub recomputed_residual_norm_l2: f64,
    pub eps_policy_threshold: f64,
    pub required_tier_eps_policy: f64,
    pub max_pairwise_sycophancy: f64,
    pub sigma_max: f64,
}

impl OmpQuorumReceiptV1 {
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, OmpError> {
        let floats = [
            self.recomputed_residual_norm_l2,
            self.eps_policy_threshold,
            self.required_tier_eps_policy,
            self.max_pairwise_sycophancy,
            self.sigma_max,
        ];
        if !all_finite(&floats) {
            return Err(OmpError::Canonicalization("non-finite number"));
        }
        jcs::to_canonical_bytes(self)
    }

    pub fn receipt_blake3(&self) -> Result<String, OmpError> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(RECEIPT_DIGEST_DOMAIN);
        hasher.update(&self.to_canonical_json()?);
        Ok(hasher.finalize().to_hex().to_string())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MergeGatePolicy {
    /// The threshold the diff's risk tier demands. The manifest may be stricter, never looser.
    pub required_tier_eps_policy: f64,
    /// Ceiling on the risk-weighted pairwise sycophancy between any two quorum seats.
    pub sigma_max: f64,
}

#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
#[derive(Clone, Debug)]
pub struct MergeGateInputs<'a> {
    pub repo_root: &'a Path,
    pub dictionary: &'a OmpDictionaryStateV1,
    /// Pinned key that must have signed `dictionary`.
    pub controller_pubkey: &'a VerifyingKey,
    pub keys_mirror: &'a VerifiedRepoKeysMirrorV1,
    pub owner_local_floor: u64,
    pub artifacts_verified_head: u64,
    /// Review handoffs in order. The last one carries the final sandbox test receipt.
    pub cwcards: &'a [ZeroSmalltalkCwCardPacketV1],
    pub manifest: &'a OmpQuorumManifestV1,
    /// `SeatAuthorSign` descriptor of each quorum seat, in manifest order.
    pub seat_keys: &'a [CwKeyDescriptorV1],
    pub allowed_signers: &'a AllowedSigners,
    pub policy: &'a MergeGatePolicy,
}

/// Verifies every condition for advancing a protected reference and returns the receipt.
///
/// Any failure aborts. The checks are, in order: key lifecycle (forbidden `.quorum`, freeze,
/// floor), dictionary signature, manifest shape and cardinality, seat keys (distinct, not
/// tombstoned, pinned in `allowed_signers`), `.cwcard` lineage and sandbox receipt, model-family
/// non-collinearity, the recomputed subspace residual and sycophancy ceiling, and the seat
/// signatures.
#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
pub fn verify_omp_quorum_merge_gate(
    inputs: &MergeGateInputs<'_>,
) -> Result<OmpQuorumReceiptV1, OmpError> {
    let MergeGateInputs {
        dictionary,
        keys_mirror,
        manifest,
        policy,
        ..
    } = *inputs;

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
    let policy_ok = policy.required_tier_eps_policy.is_finite()
        && policy.required_tier_eps_policy > 0.0
        && policy.required_tier_eps_policy < 1.0
        && policy.sigma_max.is_finite()
        && policy.sigma_max >= 0.0;
    if !policy_ok {
        return Err(OmpError::InvalidInput("merge gate policy out of range"));
    }

    dictionary.verify_signature(inputs.controller_pubkey)?;
    if keys_mirror.is_pubkey_tombstoned(inputs.controller_pubkey.as_bytes()) {
        return Err(OmpError::TombstonedSeatKey);
    }

    manifest.validate()?;
    let k = usize::from(manifest.quorum_cardinality_k);
    let f = &manifest.task_risk_vector_f;
    if f.len() != dictionary.axis_count() {
        return Err(OmpError::ManifestInvalid(
            "task risk vector does not match the dictionary axes",
        ));
    }
    let seat_indices = manifest
        .selected_seats
        .iter()
        .map(|seat| dictionary.seat_index(seat).ok_or(OmpError::UnknownSeat))
        .collect::<Result<Vec<usize>, OmpError>>()?;

    let seat_keys = bind_seat_keys(inputs, k)?;

    let test_receipt_blake3 = verify_cwcard_lineage(inputs, &seat_keys)?;

    // Claim 22: no two co-signing seats may share a model family, whichever positions they
    // hold. The signed dictionary holds lowercase labels only (`validate` ran inside
    // `verify_signature`); the case fold keeps this check sound on its own.
    for (position, earlier) in seat_indices.iter().enumerate() {
        let family = &dictionary.model_families[*earlier];
        if seat_indices[position + 1..]
            .iter()
            .any(|later| dictionary.model_families[*later].eq_ignore_ascii_case(family))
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
        let unit = orthonormalize_against(&dictionary.basis_columns[*seat], &basis)
            .ok_or(OmpError::DegenerateCollinearBasis)?;
        basis.push(unit);
    }
    let residual = project_out(f, &basis);
    let residual_norm = l2_norm(&residual);
    // Written so a NaN residual fails closed.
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
                dictionary, *earlier, *later, f,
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
    for (seat, signature) in seat_keys.iter().zip(&manifest.seat_signatures_ed25519) {
        all_valid &= verify_strict_hex(&seat.verifying_key, &message, signature);
    }
    if !all_valid {
        return Err(OmpError::QuorumSignatureInvalid);
    }

    Ok(OmpQuorumReceiptV1 {
        schema: OMP_QUORUM_RECEIPT_SCHEMA_V1.to_owned(),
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
        selected_pubkeys_ed25519: manifest.selected_pubkeys_ed25519.clone(),
        seat_key_ids: seat_keys.iter().map(|seat| seat.key_id.clone()).collect(),
        cwcard_inner_commitments_sha256: inputs
            .cwcards
            .iter()
            .map(|card| cwcard_inner_commitment_sha256(card).map(hex::encode))
            .collect::<Result<Vec<String>, OmpError>>()?,
        recomputed_residual_norm_l2: residual_norm,
        eps_policy_threshold: manifest.eps_policy_threshold,
        required_tier_eps_policy: policy.required_tier_eps_policy,
        max_pairwise_sycophancy: max_sycophancy,
        sigma_max: policy.sigma_max,
    })
}

#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
struct BoundSeatKey {
    verifying_key: VerifyingKey,
    key_id: String,
}

/// Establishes each seat's key: distinct across the quorum, not tombstoned by key or by
/// identifier, a `SeatAuthorSign` key, and the sole key `allowed_signers` pins to that seat.
#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
fn bind_seat_keys(inputs: &MergeGateInputs<'_>, k: usize) -> Result<Vec<BoundSeatKey>, OmpError> {
    let manifest = inputs.manifest;
    let mirror = inputs.keys_mirror;
    if inputs.seat_keys.len() != k {
        return Err(OmpError::SeatKeyBindingInvalid(
            "one key descriptor is required per quorum seat",
        ));
    }
    let mut raw_keys: Vec<[u8; 32]> = Vec::with_capacity(k);
    for encoded in &manifest.selected_pubkeys_ed25519 {
        let key = decode_hex_array::<32>(encoded)
            .ok_or(OmpError::ManifestInvalid("public key encoding"))?;
        if raw_keys.iter().any(|earlier| ct_eq(earlier, &key)) {
            return Err(OmpError::SoleKeypairPerSeatViolation);
        }
        raw_keys.push(key);
    }

    let mut bound = Vec::with_capacity(k);
    for ((seat, raw_key), descriptor) in manifest
        .selected_seats
        .iter()
        .zip(&raw_keys)
        .zip(inputs.seat_keys)
    {
        if mirror.is_pubkey_tombstoned(raw_key) {
            return Err(OmpError::TombstonedSeatKey);
        }
        if descriptor.purpose != KeyPurposeV1::SeatAuthorSign {
            return Err(OmpError::SeatKeyBindingInvalid(
                "quorum seats sign with SeatAuthorSign keys only",
            ));
        }
        if !ct_eq(&descriptor.public_key_bytes()?, raw_key) {
            return Err(OmpError::SeatKeyBindingInvalid(
                "key descriptor does not describe the manifest key",
            ));
        }
        let key_id = derive_cwkey1_id(descriptor)?;
        if mirror.is_key_id_tombstoned(&key_id) {
            return Err(OmpError::TombstonedSeatKey);
        }
        let pinned = inputs.allowed_signers.sole_key_for_seat(seat)?;
        if !ct_eq(&pinned, raw_key) {
            return Err(OmpError::SeatKeyNotAllowed);
        }
        let verifying_key = parse_verifying_key_hex(&hex::encode(raw_key))
            .ok_or(OmpError::QuorumSignatureInvalid)?;
        bound.push(BoundSeatKey {
            verifying_key,
            key_id,
        });
    }
    Ok(bound)
}

/// Check 1/3: every handoff passed the zero-smalltalk gate, was signed by a quorum seat for
/// another quorum seat, and the final one carries a passing sandbox receipt for the manifest's
/// tree. Returns the final test receipt digest.
#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
fn verify_cwcard_lineage(
    inputs: &MergeGateInputs<'_>,
    seat_keys: &[BoundSeatKey],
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
        validate_zero_smalltalk_cwcard(card)?;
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
            .any(|defect| usize::from(defect.axis_index) >= inputs.dictionary.axis_count())
        {
            return Err(OmpError::CwcardSchemaInvalid(
                "defect axis outside the dictionary",
            ));
        }
        verify_cwcard_signature(card, &seat_keys[sender].verifying_key)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(purpose: KeyPurposeV1) -> CwKeyDescriptorV1 {
        CwKeyDescriptorV1 {
            org_id: "org-1".to_owned(),
            repo_id: "repo-1".to_owned(),
            owner_id: "RUST".to_owned(),
            purpose,
            suite_id: "ed25519".to_owned(),
            pubkey_b64u: URL_SAFE_NO_PAD.encode([7_u8; 32]),
            nonce_hex: "00112233".to_owned(),
        }
    }

    fn openssh_line(principal: &str, key: &[u8; 32], comment: &str) -> String {
        let mut blob = SSH_ED25519_BLOB_PREFIX.to_vec();
        blob.extend_from_slice(key);
        format!(
            "{principal} ssh-ed25519 {} {comment}",
            STANDARD.encode(blob)
        )
    }

    #[test]
    fn key_purposes_split_three_kem_and_seven_signing() {
        let kem = KeyPurposeV1::ALL
            .iter()
            .filter(|p| p.is_kem_encrypt_only())
            .count();
        let signing = KeyPurposeV1::ALL
            .iter()
            .filter(|p| p.is_sign_only())
            .count();
        assert_eq!((kem, signing), (3, 7));
        assert!(
            KeyPurposeV1::ALL
                .iter()
                .all(|p| p.is_kem_encrypt_only() != p.is_sign_only())
        );
        assert_eq!(
            serde_json::to_string(&KeyPurposeV1::SeatAuthorSign).unwrap(),
            "\"SeatAuthorSign\""
        );
    }

    #[test]
    fn cwkey1_id_is_the_domain_separated_hash_of_the_canonical_descriptor() {
        let descriptor = descriptor(KeyPurposeV1::SeatAuthorSign);
        let canonical = format!(
            "{{\"nonce_hex\":\"00112233\",\"org_id\":\"org-1\",\"owner_id\":\"RUST\",\
\"pubkey_b64u\":\"{}\",\"purpose\":\"SeatAuthorSign\",\"repo_id\":\"repo-1\",\"suite_id\":\"ed25519\"}}",
            descriptor.pubkey_b64u
        );
        let expected = format!(
            "cwkey1_{}",
            hex::encode(sha256(&[b"chinwag.key-id.v1\0", canonical.as_bytes()]))
        );
        let key_id = derive_cwkey1_id(&descriptor).unwrap();
        assert_eq!(key_id, expected);
        assert!(is_cwkey1_id(&key_id));
    }

    #[test]
    fn cwkey1_id_separates_every_descriptor_field() {
        let base = descriptor(KeyPurposeV1::SeatAuthorSign);
        let base_id = derive_cwkey1_id(&base).unwrap();
        let variants = [
            CwKeyDescriptorV1 {
                org_id: "org-2".to_owned(),
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                repo_id: "repo-2".to_owned(),
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                owner_id: "QA".to_owned(),
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                purpose: KeyPurposeV1::ReceiptSign,
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                suite_id: "ed25519-v2".to_owned(),
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                pubkey_b64u: URL_SAFE_NO_PAD.encode([8_u8; 32]),
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                nonce_hex: "00112234".to_owned(),
                ..base.clone()
            },
        ];
        for variant in variants {
            assert_ne!(derive_cwkey1_id(&variant).unwrap(), base_id, "{variant:?}");
        }
    }

    #[test]
    fn cwkey1_id_rejects_non_canonical_encodings() {
        let base = descriptor(KeyPurposeV1::SeatAuthorSign);
        let padded = format!("{}=", base.pubkey_b64u);
        let standard_alphabet = STANDARD.encode([0xfb_u8; 32]);
        for broken in [
            CwKeyDescriptorV1 {
                pubkey_b64u: padded,
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                pubkey_b64u: standard_alphabet,
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                pubkey_b64u: String::new(),
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                nonce_hex: "ABCD".to_owned(),
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                nonce_hex: "abc".to_owned(),
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                nonce_hex: String::new(),
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                org_id: "org 1".to_owned(),
                ..base.clone()
            },
            CwKeyDescriptorV1 {
                owner_id: String::new(),
                ..base.clone()
            },
        ] {
            assert!(
                matches!(
                    derive_cwkey1_id(&broken),
                    Err(OmpError::SeatKeyBindingInvalid(_))
                ),
                "{broken:?}"
            );
        }
    }

    #[test]
    fn tombstones_match_raw_and_hex_text_preimages() {
        let key = [9_u8; 32];
        let mut mirror = VerifiedRepoKeysMirrorV1 {
            policy_revision: 5,
            revocation_floor_revision: 3,
            governance_epoch: 1,
            threshold_k: 2,
            prev_manifest_sha256: [0; 32],
            seen_and_revoked_key_ids: vec![],
            seen_and_revoked_pubkey_sha256: vec![[1; 32]],
            owner_freeze_active: false,
        };
        assert!(!mirror.is_pubkey_tombstoned(&key));
        mirror.seen_and_revoked_pubkey_sha256.push(sha256(&[&key]));
        assert!(mirror.is_pubkey_tombstoned(&key));
        mirror.seen_and_revoked_pubkey_sha256 = vec![sha256(&[hex::encode(key).as_bytes()])];
        assert!(mirror.is_pubkey_tombstoned(&key));
        assert!(!mirror.is_pubkey_tombstoned(&[8_u8; 32]));

        assert_eq!(mirror.enforced_floor(4, 2), 4);
        assert_eq!(mirror.enforced_floor(1, 9), 9);
        assert_eq!(mirror.enforced_floor(1, 2), 3);

        mirror.seen_and_revoked_key_ids = vec!["cwkey1_short".to_owned()];
        assert!(matches!(
            mirror.validate(),
            Err(OmpError::KeysMirrorInvalid(_))
        ));
        mirror.seen_and_revoked_key_ids.clear();
        mirror.threshold_k = 0;
        assert!(matches!(
            mirror.validate(),
            Err(OmpError::KeysMirrorInvalid(_))
        ));
    }

    #[test]
    fn keys_mirror_schema_is_closed() {
        let value = serde_json::json!({
            "policy_revision": 1, "revocation_floor_revision": 1, "governance_epoch": 1,
            "threshold_k": 2, "prev_manifest_sha256": vec![0_u8; 32],
            "seen_and_revoked_key_ids": [], "seen_and_revoked_pubkey_sha256": [],
            "owner_freeze_active": false, "quorum_policy": {"k": 1}
        });
        assert!(serde_json::from_value::<VerifiedRepoKeysMirrorV1>(value).is_err());
    }

    #[test]
    fn dot_quorum_is_forbidden_at_the_root_and_under_dot_chinwag() {
        let repo = tempfile::tempdir().unwrap();
        ensure_no_dot_quorum_file(repo.path()).unwrap();
        std::fs::create_dir(repo.path().join(".chinwag")).unwrap();
        ensure_no_dot_quorum_file(repo.path()).unwrap();

        std::fs::write(repo.path().join(".chinwag/.quorum"), b"k=1").unwrap();
        assert_eq!(
            ensure_no_dot_quorum_file(repo.path()),
            Err(OmpError::ForbiddenDotQuorumFile)
        );
        std::fs::remove_file(repo.path().join(".chinwag/.quorum")).unwrap();

        std::fs::create_dir(repo.path().join(".quorum")).unwrap();
        assert_eq!(
            ensure_no_dot_quorum_file(repo.path()),
            Err(OmpError::ForbiddenDotQuorumFile)
        );
        assert!(matches!(
            ensure_no_dot_quorum_file(&repo.path().join("missing")),
            Err(OmpError::Persistence(ErrorKind::NotFound))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn dangling_dot_quorum_symlink_is_still_forbidden() {
        let repo = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("nowhere", repo.path().join(".quorum")).unwrap();
        assert_eq!(
            ensure_no_dot_quorum_file(repo.path()),
            Err(OmpError::ForbiddenDotQuorumFile)
        );
    }

    #[test]
    fn allowed_signers_reads_both_seat_conventions_and_skips_other_key_types() {
        let content = format!(
            "# registry\n\n{}\n{}\nsomeone@example.com ssh-rsa AAAAB3Nza comment\n{}\n",
            openssh_line("owner@example.com", &[1; 32], "chinwag RUST signing"),
            openssh_line("builder-agent@chinwag.sh", &[2; 32], ""),
            openssh_line("owner@example.com", &[3; 32], "unlabeled"),
        );
        let signers = AllowedSigners::parse(&content).unwrap();
        assert_eq!(signers.entries().len(), 3);
        assert_eq!(signers.sole_key_for_seat("RUST").unwrap(), [1; 32]);
        assert_eq!(signers.sole_key_for_seat("BUILDER").unwrap(), [2; 32]);
        assert_eq!(
            signers.sole_key_for_seat("QA"),
            Err(OmpError::SeatKeyNotAllowed)
        );
        assert_eq!(signers.entries()[2].seat, None);
    }

    #[test]
    fn allowed_signers_rejects_malformed_keys_and_options() {
        let truncated = {
            let mut blob = SSH_ED25519_BLOB_PREFIX.to_vec();
            blob.extend_from_slice(&[1; 31]);
            format!("a@b ssh-ed25519 {} chinwag RUST", STANDARD.encode(blob))
        };
        let wrong_type = {
            let mut blob = b"\0\0\0\x07ssh-rsa\0\0\0\x20".to_vec();
            blob.extend_from_slice(&[1; 32]);
            format!("a@b ssh-ed25519 {} chinwag RUST", STANDARD.encode(blob))
        };
        let with_option = openssh_line("a@b valid-before=\"20270101\"", &[1; 32], "chinwag RUST");
        let authority = openssh_line("a@b cert-authority", &[1; 32], "chinwag RUST");
        for (line, content) in [
            (1, "a@b ssh-ed25519 not-base64!! chinwag RUST".to_owned()),
            (1, "a@b ssh-ed25519".to_owned()),
            (1, truncated),
            (1, wrong_type),
            (1, with_option),
            (1, authority),
            (2, "# ok\njust some words".to_owned()),
        ] {
            assert_eq!(
                AllowedSigners::parse(&content),
                Err(OmpError::AllowedSignersInvalid { line }),
                "{content}"
            );
        }
    }

    #[test]
    fn sole_keypair_per_seat_rejects_shared_and_duplicated_registrations() {
        let shared = format!(
            "{}\n{}\n",
            openssh_line("a@b", &[1; 32], "chinwag RUST signing"),
            openssh_line("a@b", &[1; 32], "chinwag QA signing"),
        );
        let signers = AllowedSigners::parse(&shared).unwrap();
        assert_eq!(
            signers.sole_key_for_seat("RUST"),
            Err(OmpError::SoleKeypairPerSeatViolation)
        );

        let two_keys = format!(
            "{}\n{}\n",
            openssh_line("a@b", &[1; 32], "chinwag RUST signing"),
            openssh_line("a@b", &[2; 32], "chinwag rust signing"),
        );
        let signers = AllowedSigners::parse(&two_keys).unwrap();
        assert_eq!(
            signers.sole_key_for_seat("RUST"),
            Err(OmpError::SoleKeypairPerSeatViolation)
        );

        let unlabeled_twin = format!(
            "{}\n{}\n",
            openssh_line("a@b", &[1; 32], "chinwag RUST signing"),
            openssh_line("a@b", &[1; 32], ""),
        );
        let signers = AllowedSigners::parse(&unlabeled_twin).unwrap();
        assert_eq!(
            signers.sole_key_for_seat("RUST"),
            Err(OmpError::SoleKeypairPerSeatViolation)
        );

        let repeated_line = format!(
            "{0}\n{0}\n",
            openssh_line("a@b", &[1; 32], "chinwag RUST signing"),
        );
        let signers = AllowedSigners::parse(&repeated_line).unwrap();
        assert_eq!(signers.sole_key_for_seat("RUST").unwrap(), [1; 32]);
    }
}
