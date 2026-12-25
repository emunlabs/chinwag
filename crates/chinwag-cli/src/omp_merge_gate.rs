// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! `chinwag omp-merge-gate verify`: explicit k-of-n `ML-DSA-65` merge approval (`CHWG-PQC-01`
//! Check #14).
//!
//! The two input files have different trust. The policy file is operator-installed and names the
//! controller key, the pinned seats, their principals, and the expected approval context. The
//! evidence file comes from whoever wants the merge and is believed only where a signature
//! verifies against the policy.
//!
//! `chinwag-omp` proves that the quorum approved the commit and tree named in the manifest. It
//! cannot know what is being merged, so this caller resolves the candidate commit from Git and
//! requires the manifest to name exactly that commit and tree.

use crate::trust_file::read_operator_trust_file;
use chinwag_omp::error::OmpError;
use chinwag_omp::merge_gate::{CwKeyDescriptorV1, MergeGatePolicy, VerifiedRepoKeysMirrorV1};
use chinwag_omp::pqc_quorum::{
    AllowedSignersPqcV2, MergeGateInputsV2, OmpDictionaryStateV2, OmpQuorumManifestV2,
    OmpQuorumReceiptV2, ZeroSmalltalkCwCardPacketV2, decode_mldsa65_pubkey_b64u,
    verify_omp_quorum_merge_gate_v2,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MERGE_GATE_POLICY_SCHEMA_V1: &str = "chinwag.omp-merge-gate-policy.v1";
pub const MERGE_GATE_EVIDENCE_SCHEMA_V1: &str = "chinwag.omp-merge-gate-evidence.v1";
const MAX_POLICY_BYTES: usize = 1024 * 1024;
const MAX_EVIDENCE_BYTES: usize = 8 * 1024 * 1024;

/// One pinned seat. The principal is mandatory so that two seats held by one principal cannot
/// both count toward `k`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedSeatV1 {
    pub seat: String,
    pub principal: String,
    pub pubkey_mldsa65_b64u: String,
}

/// Operator-installed trust and expected approval context.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeGateTrustPolicyV1 {
    pub schema: String,
    pub controller_pubkey_mldsa65_b64u: String,
    pub pinned_seats: Vec<PinnedSeatV1>,
    pub keys_mirror: VerifiedRepoKeysMirrorV1,
    pub owner_local_floor: u64,
    pub artifacts_verified_head: u64,
    pub required_tier_eps_policy: f64,
    pub sigma_max: f64,
    pub expected_action: String,
    pub expected_authorized_scope: Vec<String>,
    pub expected_governance_epoch: u64,
}

/// Untrusted approval evidence.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeGateEvidenceV1 {
    pub schema: String,
    pub dictionary: OmpDictionaryStateV2,
    pub manifest: OmpQuorumManifestV2,
    pub seat_keys: Vec<CwKeyDescriptorV1>,
    pub cwcards: Vec<ZeroSmalltalkCwCardPacketV2>,
}

#[derive(Debug, PartialEq, thiserror::Error)]
pub enum MergeGateRefusal {
    #[error("{0}")]
    Input(&'static str),
    #[error("candidate commit could not be resolved in the repository")]
    CandidateUnresolved,
    #[error("the approved commit or tree is not the merge candidate")]
    CandidateMismatch,
    #[error(transparent)]
    Quorum(#[from] OmpError),
}

impl MergeGateRefusal {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Input(code) => code,
            Self::CandidateUnresolved => "ERR_CHWG_MERGE_CANDIDATE_UNRESOLVED",
            Self::CandidateMismatch => "ERR_CHWG_MERGE_CANDIDATE_MISMATCH",
            Self::Quorum(error) => error.code(),
        }
    }
}

fn is_sha1_hex(value: &str) -> bool {
    value.len() == 40
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Replacement refs and inherited Git environment are disabled because either could make Git
/// report a different object for the same id.
fn git_object_id(repo: &Path, revision: &str) -> Result<String, MergeGateRefusal> {
    let output = Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .args(["--no-replace-objects", "-C"])
        .arg(repo)
        .args(["rev-parse", "--verify", "--quiet", revision])
        .output()
        .map_err(|_| MergeGateRefusal::CandidateUnresolved)?;
    let id = String::from_utf8_lossy(&output.stdout)
        .trim_end()
        .to_owned();
    if !output.status.success() || !is_sha1_hex(&id) {
        return Err(MergeGateRefusal::CandidateUnresolved);
    }
    Ok(id)
}

/// Resolves the tree of an exact commit id. Branch names and tag objects are refused.
fn resolve_candidate_tree(repo: &Path, commit: &str) -> Result<String, MergeGateRefusal> {
    if !is_sha1_hex(commit) || git_object_id(repo, &format!("{commit}^{{commit}}"))? != commit {
        return Err(MergeGateRefusal::CandidateUnresolved);
    }
    git_object_id(repo, &format!("{commit}^{{tree}}"))
}

/// Verifies that the pinned quorum approved merging exactly `candidate_commit`.
pub fn verify_merge_approval(
    repo: &Path,
    candidate_commit: &str,
    trust: &MergeGateTrustPolicyV1,
    evidence: &MergeGateEvidenceV1,
    now_unix: u64,
) -> Result<OmpQuorumReceiptV2, MergeGateRefusal> {
    if trust.schema != MERGE_GATE_POLICY_SCHEMA_V1 {
        return Err(MergeGateRefusal::Input("ERR_CHWG_MERGE_POLICY_SCHEMA"));
    }
    if evidence.schema != MERGE_GATE_EVIDENCE_SCHEMA_V1 {
        return Err(MergeGateRefusal::Input("ERR_CHWG_MERGE_EVIDENCE_SCHEMA"));
    }
    let candidate_tree = resolve_candidate_tree(repo, candidate_commit)?;
    if evidence.manifest.commit_sha != candidate_commit
        || evidence.manifest.git_tree_oid != candidate_tree
    {
        return Err(MergeGateRefusal::CandidateMismatch);
    }

    let (controller_bytes, controller_key) =
        decode_mldsa65_pubkey_b64u(&trust.controller_pubkey_mldsa65_b64u)?;
    let mut allowed_signers = AllowedSignersPqcV2::new();
    for pinned in &trust.pinned_seats {
        allowed_signers.register_seat_principal_pubkey(
            &pinned.seat,
            &pinned.principal,
            &pinned.pubkey_mldsa65_b64u,
        )?;
    }
    Ok(verify_omp_quorum_merge_gate_v2(&MergeGateInputsV2 {
        repo_root: repo,
        dictionary: &evidence.dictionary,
        controller_pubkey_bytes: &controller_bytes,
        controller_verifying_key: &controller_key,
        keys_mirror: &trust.keys_mirror,
        owner_local_floor: trust.owner_local_floor,
        artifacts_verified_head: trust.artifacts_verified_head,
        allowed_signers: &allowed_signers,
        seat_keys: &evidence.seat_keys,
        manifest: &evidence.manifest,
        cwcards: &evidence.cwcards,
        policy: MergeGatePolicy {
            required_tier_eps_policy: trust.required_tier_eps_policy,
            sigma_max: trust.sigma_max,
        },
        expected_action: &trust.expected_action,
        expected_authorized_scope: &trust.expected_authorized_scope,
        expected_governance_epoch: trust.expected_governance_epoch,
        now_unix,
    })?)
}

fn read_evidence(path: &Path) -> Result<MergeGateEvidenceV1, MergeGateRefusal> {
    let refused = MergeGateRefusal::Input("ERR_CHWG_MERGE_EVIDENCE_UNREADABLE");
    let Ok(file) = std::fs::File::open(path) else {
        return Err(refused);
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_EVIDENCE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > MAX_EVIDENCE_BYTES
    {
        return Err(refused);
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| MergeGateRefusal::Input("ERR_CHWG_MERGE_EVIDENCE_MALFORMED"))
}

fn verify_from_files(
    repo: &Path,
    commit: &str,
    policy: &Path,
    evidence: &Path,
) -> Result<OmpQuorumReceiptV2, MergeGateRefusal> {
    let policy = read_operator_trust_file(policy, MAX_POLICY_BYTES)
        .map_err(|_| MergeGateRefusal::Input("ERR_CHWG_MERGE_POLICY_UNREADABLE"))?;
    let trust: MergeGateTrustPolicyV1 = serde_json::from_slice(&policy)
        .map_err(|_| MergeGateRefusal::Input("ERR_CHWG_MERGE_POLICY_MALFORMED"))?;
    let evidence = read_evidence(evidence)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| MergeGateRefusal::Input("ERR_CHWG_CLOCK_UNAVAILABLE"))?
        .as_secs();
    verify_merge_approval(repo, commit, &trust, &evidence, now_unix)
}

const USAGE: &str = "Usage: chinwag omp-merge-gate verify --repo <PATH> --commit <40-HEX> \
--policy <TRUSTED_POLICY_JSON> --evidence <EVIDENCE_JSON>";

/// Exit `0` only when the quorum approved this commit, `1` when refused, `2` on bad arguments.
pub fn run_omp_merge_gate_cli(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let mut values = std::collections::BTreeMap::<&str, &str>::new();
    let well_formed = args.first().map(String::as_str) == Some("verify")
        && args.len() == 9
        && args[1..].chunks_exact(2).all(|pair| {
            matches!(
                pair[0].as_str(),
                "--repo" | "--commit" | "--policy" | "--evidence"
            ) && values.insert(&pair[0], &pair[1]).is_none()
        });
    if !well_formed {
        let _ = writeln!(stderr, "{USAGE}");
        return 2;
    }
    let path = |flag: &str| PathBuf::from(values[flag]);
    let verdict = verify_from_files(
        &path("--repo"),
        values["--commit"],
        &path("--policy"),
        &path("--evidence"),
    )
    .and_then(|receipt| {
        let digest = receipt.receipt_blake3()?;
        Ok((receipt, digest))
    });
    match verdict {
        Ok((receipt, digest)) => {
            let report = json!({"ok": true, "receipt_blake3": digest, "receipt": receipt});
            if writeln!(stdout, "{report}").is_err() {
                return 1;
            }
            0
        }
        Err(refusal) => {
            let report = json!({"ok": false, "code": refusal.code(), "error": refusal.to_string()});
            let _ = writeln!(stderr, "{report}");
            1
        }
    }
}

#[cfg(test)]
#[path = "omp_merge_gate_tests.rs"]
mod tests;
