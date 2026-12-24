// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Detached `ML-DSA-65` Git Commit & Release Tree Attestation (`CHWG-PQC-01` Check #18).
//!
//! Keeps existing `ssh-ed25519` OpenSSH Git signing fenced purely for GitHub Verified-badge
//! compatibility while binding commit OID, tree OID, ordered parent OIDs, repository ID,
//! author seat, timestamp, and optional Ed25519 SSH key fingerprint under a root-verified
//! `ML-DSA-65` signature (`VerifiedOfflineRoster` + `now_unix`).

#![forbid(unsafe_code)]

use chinwag_pqc::mldsa::{MlDsa65Seed, MlDsa65Signature};
use chinwag_pqc::trust::VerifiedOfflineRoster;
use serde::{Deserialize, Serialize};

pub const GIT_ATTESTATION_SCHEMA_V2: &str = "chinwag.git.attestation.v2";
pub const GIT_ATTESTATION_DOMAIN_V2: &[u8] = b"chinwag-git-attestation-v2/mldsa65\0";
pub const GIT_ATTESTATION_ROLE: &str = "git_attestation";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitAttestationError {
    Malformed,
    RosterExpired,
    KeyExpiredOrNotYetValid,
    UnpinnedAuthor,
    InvalidSignature,
}

impl std::fmt::Display for GitAttestationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed git attestation v2",
            Self::RosterExpired => "verified offline roster expired",
            Self::KeyExpiredOrNotYetValid => "author ML-DSA-65 key outside validity window",
            Self::UnpinnedAuthor => "author ML-DSA-65 key_id not authorized for git_attestation",
            Self::InvalidSignature => "ML-DSA-65 git attestation signature invalid",
        })
    }
}

impl std::error::Error for GitAttestationError {}

fn is_valid_git_oid(oid: &str) -> bool {
    (oid.len() == 40 || oid.len() == 64)
        && oid
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn is_valid_token(val: &str, max_len: usize) -> bool {
    !val.trim().is_empty() && val.len() <= max_len && !val.chars().any(char::is_control)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitCommitAttestationV2 {
    pub schema: String,
    pub repo_id: String,
    pub commit_oid: String,
    pub tree_oid: String,
    pub parent_oids: Vec<String>,
    pub author_seat_id: String,
    pub author_key_id_mldsa65_hex: String,
    pub committed_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_ssh_ed25519_sha256_hex: Option<String>,
    pub signature_mldsa65_b64url: String,
}

impl GitCommitAttestationV2 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        repo_id: impl Into<String>,
        commit_oid: impl Into<String>,
        tree_oid: impl Into<String>,
        parent_oids: Vec<String>,
        author_seat_id: impl Into<String>,
        committed_at_unix: u64,
        legacy_ssh_ed25519_sha256_hex: Option<String>,
        author_seed: &MlDsa65Seed,
    ) -> Result<Self, GitAttestationError> {
        let repo_id = repo_id.into();
        let commit_oid = commit_oid.into();
        let tree_oid = tree_oid.into();
        let author_seat_id = author_seat_id.into().trim().to_ascii_uppercase();
        if !is_valid_token(&repo_id, 256)
            || !is_valid_git_oid(&commit_oid)
            || !is_valid_git_oid(&tree_oid)
            || parent_oids.len() > 16
            || !parent_oids.iter().all(|p| is_valid_git_oid(p))
            || !is_valid_token(&author_seat_id, 128)
            || committed_at_unix == 0
        {
            return Err(GitAttestationError::Malformed);
        }
        if let Some(ref ssh_fp) = legacy_ssh_ed25519_sha256_hex
            && (ssh_fp.len() != 64
                || !ssh_fp
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
        {
            return Err(GitAttestationError::Malformed);
        }
        let author_key_id_mldsa65_hex = hex::encode(author_seed.verifying_key().key_id());
        let preimage = Self::canonical_preimage(
            &repo_id,
            &commit_oid,
            &tree_oid,
            &parent_oids,
            &author_seat_id,
            &author_key_id_mldsa65_hex,
            committed_at_unix,
            legacy_ssh_ed25519_sha256_hex.as_deref(),
        );
        let sig = author_seed
            .sign_raw(&preimage)
            .map_err(|_| GitAttestationError::InvalidSignature)?;
        Ok(Self {
            schema: GIT_ATTESTATION_SCHEMA_V2.to_owned(),
            repo_id,
            commit_oid,
            tree_oid,
            parent_oids,
            author_seat_id,
            author_key_id_mldsa65_hex,
            committed_at_unix,
            legacy_ssh_ed25519_sha256_hex,
            signature_mldsa65_b64url: sig.to_b64url(),
        })
    }

    pub fn verify(
        &self,
        roster: &VerifiedOfflineRoster,
        now_unix: u64,
    ) -> Result<(), GitAttestationError> {
        if self.schema != GIT_ATTESTATION_SCHEMA_V2
            || !is_valid_token(&self.repo_id, 256)
            || !is_valid_git_oid(&self.commit_oid)
            || !is_valid_git_oid(&self.tree_oid)
            || self.parent_oids.len() > 16
            || !self.parent_oids.iter().all(|p| is_valid_git_oid(p))
            || !is_valid_token(&self.author_seat_id, 128)
            || self.committed_at_unix == 0
        {
            return Err(GitAttestationError::Malformed);
        }
        if now_unix > roster.expires_at_unix {
            return Err(GitAttestationError::RosterExpired);
        }
        let kid_bytes = hex::decode(&self.author_key_id_mldsa65_hex)
            .map_err(|_| GitAttestationError::Malformed)?;
        let key_id: [u8; 32] = kid_bytes
            .try_into()
            .map_err(|_| GitAttestationError::Malformed)?;

        let entry = roster
            .get_by_key_id(&key_id)
            .filter(|e| e.seat == self.author_seat_id && e.role == GIT_ATTESTATION_ROLE)
            .ok_or(GitAttestationError::UnpinnedAuthor)?;
        if now_unix < entry.not_before_unix || now_unix > entry.not_after_unix {
            return Err(GitAttestationError::KeyExpiredOrNotYetValid);
        }
        let sig = MlDsa65Signature::from_b64url(&self.signature_mldsa65_b64url)
            .map_err(|_| GitAttestationError::InvalidSignature)?;
        let preimage = Self::canonical_preimage(
            &self.repo_id,
            &self.commit_oid,
            &self.tree_oid,
            &self.parent_oids,
            &self.author_seat_id,
            &self.author_key_id_mldsa65_hex,
            self.committed_at_unix,
            self.legacy_ssh_ed25519_sha256_hex.as_deref(),
        );
        entry
            .pubkey
            .verify_raw(&preimage, &sig)
            .map_err(|_| GitAttestationError::InvalidSignature)
    }

    #[allow(clippy::too_many_arguments)]
    fn canonical_preimage(
        repo_id: &str,
        commit_oid: &str,
        tree_oid: &str,
        parent_oids: &[String],
        author_seat_id: &str,
        author_key_id_hex: &str,
        committed_at_unix: u64,
        legacy_ssh_fp: Option<&str>,
    ) -> Vec<u8> {
        fn push_lp(out: &mut Vec<u8>, s: &str) {
            out.extend_from_slice(&(s.len() as u32).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(GIT_ATTESTATION_DOMAIN_V2);
        push_lp(&mut out, GIT_ATTESTATION_SCHEMA_V2);
        push_lp(&mut out, repo_id);
        push_lp(&mut out, commit_oid);
        push_lp(&mut out, tree_oid);
        out.extend_from_slice(&(parent_oids.len() as u32).to_be_bytes());
        for p in parent_oids {
            push_lp(&mut out, p);
        }
        push_lp(&mut out, author_seat_id);
        push_lp(&mut out, author_key_id_hex);
        out.extend_from_slice(&committed_at_unix.to_be_bytes());
        match legacy_ssh_fp {
            Some(fp) => {
                out.push(1);
                push_lp(&mut out, fp);
            }
            None => out.push(0),
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chinwag_pqc::slhdsa::SlhDsa192sSigningKey;
    use chinwag_pqc::trust::{OfflineRosterBundleV2, RosterEntryV2};

    const NOW: u64 = 1_798_000_500;

    fn test_roster(seed: &MlDsa65Seed, role: &str, not_after: u64) -> VerifiedOfflineRoster {
        let root = SlhDsa192sSigningKey::kat_keygen_internal(&[0x11; 24], &[0x22; 24], &[0x33; 24])
            .unwrap();
        let entry = RosterEntryV2::new(
            "GEMINI-PM",
            role,
            1,
            &seed.verifying_key(),
            1_798_000_000,
            not_after,
        )
        .unwrap();
        let (_b, bytes) = OfflineRosterBundleV2::sign_new(
            &root,
            1,
            1,
            1_798_000_000,
            1_798_010_000,
            None,
            None,
            vec![entry],
            vec![],
        )
        .unwrap();
        OfflineRosterBundleV2::verify_bytes(&bytes, &root.verifying_key(), 1, None, NOW).unwrap()
    }

    #[test]
    fn check_18_detached_mldsa65_git_commit_attestation_and_negative_gates() {
        let seed = MlDsa65Seed::from_bytes([0x42; 32]).unwrap();
        let roster = test_roster(&seed, GIT_ATTESTATION_ROLE, 1_798_005_000);
        let att = GitCommitAttestationV2::sign(
            "emunlabs/chinwag",
            "3020a812bfac1a8dbd1b076b0d4cf620a5172033",
            "4f45b4adb163a57d53821ec4c9aa5116137e37ec",
            vec!["1111111111111111111111111111111111111111".into()],
            "GEMINI-PM",
            NOW,
            Some("a".repeat(64)),
            &seed,
        )
        .unwrap();
        let json = serde_json::to_vec(&att).unwrap();
        let decoded: GitCommitAttestationV2 = serde_json::from_slice(&json).unwrap();
        decoded.verify(&roster, NOW).unwrap();

        // Tampered tree OID fails signature verification!
        let mut bad_tree = decoded.clone();
        bad_tree.tree_oid = "f".repeat(40);
        assert_eq!(
            bad_tree.verify(&roster, NOW),
            Err(GitAttestationError::InvalidSignature)
        );

        // Wrong role (`bus_signing` instead of `git_attestation`) fails closed!
        let wrong_role_roster = test_roster(&seed, "bus_signing", 1_798_005_000);
        assert_eq!(
            decoded.verify(&wrong_role_roster, NOW),
            Err(GitAttestationError::UnpinnedAuthor)
        );

        // Expired key fails closed!
        assert_eq!(
            decoded.verify(&roster, 1_798_005_001),
            Err(GitAttestationError::KeyExpiredOrNotYetValid)
        );
        // Expired roster fails closed!
        assert_eq!(
            decoded.verify(&roster, 1_798_010_001),
            Err(GitAttestationError::RosterExpired)
        );
    }
}
