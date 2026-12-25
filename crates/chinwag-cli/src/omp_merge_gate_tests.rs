// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

use super::*;
use chinwag_omp::dictionary::{
    DEFAULT_SIGMA_SAME_CHECKPOINT, DEFAULT_SIGMA_SAME_VENDOR, OmpDictionaryStateV1,
    SeatRegistrationV1,
};
use chinwag_omp::merge_gate::KeyPurposeV1;
use chinwag_omp::pqc_quorum::{
    MLDSA65_SUITE_ID, MlDsa65QuorumKeypair, ZERO_SMALLTALK_CWCARD_SCHEMA_V2,
};
use chinwag_omp::solver::{CpOmpConfig, CpOmpRequest, solve_cp_omp};

const SCOPE: &str = "crates/chinwag-omp/src/pqc_quorum.rs";

struct Fixture {
    repo: tempfile::TempDir,
    commit: String,
    now: u64,
    trust: MergeGateTrustPolicyV1,
    evidence: MergeGateEvidenceV1,
}

impl Fixture {
    fn verify(&self) -> Result<OmpQuorumReceiptV2, MergeGateRefusal> {
        verify_merge_approval(
            self.repo.path(),
            &self.commit,
            &self.trust,
            &self.evidence,
            self.now,
        )
    }

    fn refusal(&self) -> &'static str {
        self.verify().unwrap_err().code()
    }
}

fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "git {args:?} failed");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn commit_file(repo: &Path, body: &str) -> String {
    std::fs::write(repo.join("file.txt"), body).unwrap();
    git(repo, &["add", "file.txt"]);
    git(repo, &["commit", "-q", "-m", body]);
    git(repo, &["rev-parse", "HEAD"])
}

fn key_for(seat: &str) -> MlDsa65QuorumKeypair {
    let tag = match seat {
        "RUST" => 0x21,
        "ALISTAIR" => 0x22,
        "QA" => 0x23,
        _ => unreachable!(),
    };
    MlDsa65QuorumKeypair::from_seed([tag; 32]).unwrap()
}

fn seat(id: &str, family: &str, checkpoint: &str, prior: [f64; 8]) -> SeatRegistrationV1 {
    SeatRegistrationV1 {
        seat_id: id.to_owned(),
        model_family: family.to_owned(),
        checkpoint: checkpoint.to_owned(),
        capability_prior: prior.to_vec(),
    }
}

fn fixture() -> Fixture {
    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "-q"]);
    let commit = commit_file(repo.path(), "candidate");
    let tree = git(repo.path(), &["rev-parse", "HEAD^{tree}"]);

    let controller = MlDsa65QuorumKeypair::from_seed([0x10; 32]).unwrap();
    let geometry = OmpDictionaryStateV1::seed_baseline(
        &"a".repeat(64),
        &[
            seat(
                "RUST",
                "openai",
                "fixture-a",
                [0.9, 0.7, 0.2, 0.2, 0.2, 0.5, 0.1, 0.4],
            ),
            seat(
                "ALISTAIR",
                "anthropic",
                "fixture-b",
                [0.2, 0.2, 0.95, 0.3, 0.85, 0.3, 0.1, 0.2],
            ),
            seat(
                "QA",
                "google",
                "fixture-c",
                [0.3, 0.8, 0.3, 0.85, 0.2, 0.7, 0.6, 0.3],
            ),
        ],
        DEFAULT_SIGMA_SAME_CHECKPOINT,
        DEFAULT_SIGMA_SAME_VENDOR,
    )
    .unwrap();
    let mut dictionary = OmpDictionaryStateV2::from_v1_unsigned(&geometry);
    dictionary.sign(&controller).unwrap();

    let raw = [0.6, 0.3, 0.7, 0.1, 0.2, 0.1, 0.0, 0.1_f64];
    let norm = raw.iter().map(|x| x * x).sum::<f64>().sqrt();
    let risk: Vec<f64> = raw.iter().map(|x| x / norm).collect();
    let solution = solve_cp_omp(
        &CpOmpRequest {
            dictionary: &geometry,
            risk_vector: &risk,
            pinned_driver: None,
            ineligible_seats: &[],
            waterfall: None,
        },
        &CpOmpConfig::pat10_baseline(0.45),
    )
    .unwrap();
    let seats = solution.selected_seats.clone();
    assert!(seats.len() >= 2);

    // The CLI test runs against the real clock, so the approval window has to contain it.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let scope = vec![SCOPE.to_owned()];
    let mut manifest = OmpQuorumManifestV2::from_solution(
        &solution,
        "CHWG-PQC-14",
        "merge_gate",
        scope.clone(),
        2,
        now - 500,
        now + 500,
        &commit,
        &tree,
        seats.iter().map(|s| key_for(s).public_key_b64u()).collect(),
    )
    .unwrap();
    let mut card = ZeroSmalltalkCwCardPacketV2 {
        schema: ZERO_SMALLTALK_CWCARD_SCHEMA_V2.to_owned(),
        task_id: "CHWG-PQC-14".to_owned(),
        round_index: 1,
        sender_actor: format!("{}#01a2b3c4d5e6f708192a3b4c5d6e7f80", seats[0]),
        recipient_actor: format!("{}#99a2b3c4d5e6f708192a3b4c5d6e7f81", seats[1]),
        git_tree_oid: tree,
        jj_change_id: None,
        leased_scope_globs: scope.clone(),
        unified_diff_patch: format!("--- a/{SCOPE}\n+++ b/{SCOPE}\n@@ -1,1 +1,1 @@\n-old\n+new\n"),
        defect_vectors: vec![],
        sandbox_test_exit_code: 0,
        sandbox_test_digest_blake3: "b".repeat(64),
        claimed_token_count: 120,
        sender_sig_mldsa65_b64u: String::new(),
    };
    card.sign(&key_for(&seats[0])).unwrap();
    for (index, seat) in seats.iter().enumerate() {
        manifest
            .sign_seat(index, &card.sandbox_test_digest_blake3, &key_for(seat))
            .unwrap();
    }

    Fixture {
        commit,
        now,
        trust: MergeGateTrustPolicyV1 {
            schema: MERGE_GATE_POLICY_SCHEMA_V1.to_owned(),
            controller_pubkey_mldsa65_b64u: controller.public_key_b64u(),
            pinned_seats: seats
                .iter()
                .map(|s| PinnedSeatV1 {
                    seat: s.clone(),
                    principal: format!("principal:{s}"),
                    pubkey_mldsa65_b64u: key_for(s).public_key_b64u(),
                })
                .collect(),
            keys_mirror: VerifiedRepoKeysMirrorV1 {
                policy_revision: 10,
                revocation_floor_revision: 8,
                governance_epoch: 2,
                threshold_k: solution.quorum_cardinality_k,
                prev_manifest_sha256: [0; 32],
                seen_and_revoked_key_ids: vec![],
                seen_and_revoked_pubkey_sha256: vec![],
                owner_freeze_active: false,
            },
            owner_local_floor: 9,
            artifacts_verified_head: 10,
            required_tier_eps_policy: 0.45,
            sigma_max: 5.0,
            expected_action: "merge_gate".to_owned(),
            expected_authorized_scope: scope,
            expected_governance_epoch: 2,
        },
        evidence: MergeGateEvidenceV1 {
            schema: MERGE_GATE_EVIDENCE_SCHEMA_V1.to_owned(),
            dictionary,
            manifest,
            seat_keys: seats
                .iter()
                .enumerate()
                .map(|(index, s)| CwKeyDescriptorV1 {
                    org_id: "org-emun".to_owned(),
                    repo_id: "repo-chinwag".to_owned(),
                    owner_id: s.clone(),
                    purpose: KeyPurposeV1::SeatAuthorSign,
                    suite_id: MLDSA65_SUITE_ID.to_owned(),
                    pubkey_b64u: key_for(s).public_key_b64u(),
                    nonce_hex: format!("0011220{index}"),
                })
                .collect(),
            cwcards: vec![card],
        },
        repo,
    }
}

#[test]
fn approved_candidate_passes_and_another_commit_is_refused() {
    let mut fx = fixture();
    let receipt = fx.verify().unwrap();
    assert_eq!(receipt.commit_sha, fx.commit);
    assert_eq!(
        receipt.quorum_cardinality_k,
        fx.trust.keys_mirror.threshold_k
    );

    // Valid approvals for one commit must not authorize a different one, including a commit that
    // has the same tree.
    let approved = fx.commit.clone();
    git(
        fx.repo.path(),
        &["commit", "-q", "--allow-empty", "-m", "same tree"],
    );
    fx.commit = git(fx.repo.path(), &["rev-parse", "HEAD"]);
    assert_eq!(fx.refusal(), "ERR_CHWG_MERGE_CANDIDATE_MISMATCH");
    fx.commit = commit_file(fx.repo.path(), "unapproved");
    assert_eq!(fx.refusal(), "ERR_CHWG_MERGE_CANDIDATE_MISMATCH");
    for unresolvable in ["HEAD", "", &"f".repeat(40), &approved.to_uppercase()] {
        fx.commit = unresolvable.to_owned();
        assert_eq!(fx.refusal(), "ERR_CHWG_MERGE_CANDIDATE_UNRESOLVED");
    }
}

#[test]
fn replacement_ref_cannot_substitute_the_candidate_tree() {
    let fx = fixture();
    let other = commit_file(fx.repo.path(), "substitute");
    git(fx.repo.path(), &["replace", &fx.commit, &other]);
    fx.verify().unwrap();
}

#[test]
fn forged_missing_or_double_counted_approvals_are_refused() {
    let base = fixture();
    let with = |edit: &dyn Fn(&mut Fixture)| {
        let mut fx = fixture();
        edit(&mut fx);
        fx.refusal()
    };
    let last = base.evidence.manifest.selected_seats.len() - 1;

    // One seat signs in place of another.
    assert_eq!(
        with(&|fx| {
            let sigs = &mut fx.evidence.manifest.seat_signatures_mldsa65_b64u;
            sigs[last] = sigs[0].clone();
        }),
        "ERR_CHWG_QUORUM_SIGNATURE_INVALID"
    );
    // A signature is dropped.
    assert_eq!(
        with(&|fx| {
            fx.evidence.manifest.seat_signatures_mldsa65_b64u.pop();
        }),
        "ERR_CHWG_MANIFEST_INVALID"
    );
    // Two seats held by one principal count once.
    assert_eq!(
        with(&|fx| {
            for pinned in &mut fx.trust.pinned_seats {
                pinned.principal = "principal:alice".to_owned();
            }
        }),
        "ERR_CHWG_DUPLICATE_PRINCIPAL_VIOLATION"
    );
    // The policy demands more approvals than were given.
    assert_eq!(
        with(&|fx| fx.trust.keys_mirror.threshold_k += 1),
        "ERR_CHWG_INVALID_QUORUM_CARDINALITY"
    );
    // A seat the operator never pinned.
    assert_eq!(
        with(&|fx| {
            fx.trust.pinned_seats.pop();
        }),
        "ERR_CHWG_SEAT_KEY_NOT_ALLOWED"
    );
    // A classical signature suite.
    assert_eq!(
        with(&|fx| fx.evidence.seat_keys[0].suite_id = "ed25519".to_owned()),
        "ERR_CHWG_FROZEN_CLASSICAL_SCHEME_REJECTED"
    );
    // An expired approval.
    assert_eq!(
        with(&|fx| fx.now += 10_000),
        "ERR_CHWG_APPROVAL_EXPIRED_OR_NOT_YET_VALID"
    );
    // Approval for another action.
    assert_eq!(
        with(&|fx| fx.trust.expected_action = "release".to_owned()),
        "ERR_CHWG_APPROVAL_CONTEXT_MISMATCH"
    );
}

#[test]
fn cli_reports_refusal_and_rejects_deleted_aggregate_signature_field() {
    let fx = fixture();
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.json");
    let evidence = dir.path().join("evidence.json");
    std::fs::write(&policy, serde_json::to_vec(&fx.trust).unwrap()).unwrap();
    let args = |commit: &str| -> Vec<String> {
        [
            "verify",
            "--repo",
            fx.repo.path().to_str().unwrap(),
            "--commit",
            commit,
            "--policy",
            policy.to_str().unwrap(),
            "--evidence",
            evidence.to_str().unwrap(),
        ]
        .map(str::to_owned)
        .to_vec()
    };
    let run = |args: &[String]| {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_omp_merge_gate_cli(args, &mut out, &mut err);
        assert!(
            code == 0 || out.is_empty(),
            "a refusal must not emit a receipt"
        );
        (code, String::from_utf8(err).unwrap())
    };

    std::fs::write(&evidence, serde_json::to_vec(&fx.evidence).unwrap()).unwrap();
    let (code, err) = run(&args(&fx.commit));
    assert_eq!(code, 0, "{err}");

    let (code, err) = run(&args(&"e".repeat(40)));
    assert_eq!(code, 1);
    assert!(err.contains("ERR_CHWG_MERGE_CANDIDATE_UNRESOLVED"));

    let mut value = serde_json::to_value(&fx.evidence).unwrap();
    value["manifest"]["bls12_381_aggregate_sig"] = json!("deadbeef");
    std::fs::write(&evidence, serde_json::to_vec(&value).unwrap()).unwrap();
    let (code, err) = run(&args(&fx.commit));
    assert_eq!(code, 1);
    assert!(err.contains("ERR_CHWG_MERGE_EVIDENCE_MALFORMED"));

    assert_eq!(run(&args(&fx.commit)[..7]).0, 2);
}
