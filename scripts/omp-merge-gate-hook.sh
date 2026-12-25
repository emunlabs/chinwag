#!/usr/bin/env bash
# Copyright 2026 Emun Labs, Inc.
# 1401 Lavaca St STE 81335, Austin, TX 78701
# SPDX-License-Identifier: Apache-2.0
# Check #14: fail closed unless `chinwag omp-merge-gate verify` accepts the quorum.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

fail() {
  echo "omp-merge-gate-hook: $*" >&2
  exit 1
}

chinwag_bin() {
  if [[ -n "${CHINWAG_BIN:-}" ]]; then
    [[ -x "${CHINWAG_BIN}" ]] || fail "CHINWAG_BIN is not executable"
    printf '%s\n' "${CHINWAG_BIN}"
    return
  fi
  if command -v chinwag >/dev/null 2>&1; then
    command -v chinwag
    return
  fi
  local built="${CARGO_TARGET_DIR:-$ROOT/target}/debug/chinwag"
  [[ -x "$built" ]] || fail "chinwag binary not found"
  printf '%s\n' "$built"
}

verify() {
  local repo="" commit="" policy="" evidence=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --repo)
        [[ $# -ge 2 ]] || fail "missing --repo value"
        repo="$2"
        shift 2
        ;;
      --commit)
        [[ $# -ge 2 ]] || fail "missing --commit value"
        commit="$2"
        shift 2
        ;;
      --policy)
        [[ $# -ge 2 ]] || fail "missing --policy value"
        policy="$2"
        shift 2
        ;;
      --evidence)
        [[ $# -ge 2 ]] || fail "missing --evidence value"
        evidence="$2"
        shift 2
        ;;
      *)
        fail "unknown argument: $1"
        ;;
    esac
  done
  [[ -n "$repo" && -d "$repo" ]] || fail "missing or invalid repository"
  [[ -n "$commit" ]] || fail "missing commit"
  [[ -n "$policy" && -f "$policy" && -r "$policy" ]] || fail "missing or unreadable policy"
  [[ -n "$evidence" && -f "$evidence" && -r "$evidence" ]] || fail "missing or unreadable evidence"
  local bin
  bin="$(chinwag_bin)"
  exec "$bin" omp-merge-gate verify \
    --repo "$repo" \
    --commit "$commit" \
    --policy "$policy" \
    --evidence "$evidence"
}

expect_fail() {
  set +e
  "$0" "$@" >/dev/null 2>&1
  local code=$?
  set -e
  [[ "$code" -ne 0 ]] || fail "expected nonzero exit: $*"
}

write_fixture_generator() {
  local dir="$1"
  mkdir -p "$dir/src"
  cat >"$dir/Cargo.toml" <<EOF
[package]
name = "omp-merge-gate-fixture"
version = "0.0.0"
edition = "2021"
publish = false

[dependencies]
chinwag-omp = { path = "$ROOT/crates/chinwag-omp" }
serde_json = { version = "=1.0.157", features = ["float_roundtrip"] }
EOF
  cat >"$dir/src/main.rs" <<'EOF'
// Copyright 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
use chinwag_omp::dictionary::{
    DEFAULT_SIGMA_SAME_CHECKPOINT, DEFAULT_SIGMA_SAME_VENDOR, OmpDictionaryStateV1,
    SeatRegistrationV1,
};
use chinwag_omp::merge_gate::{CwKeyDescriptorV1, KeyPurposeV1, VerifiedRepoKeysMirrorV1};
use chinwag_omp::pqc_quorum::{
    MLDSA65_SUITE_ID, MlDsa65QuorumKeypair, ZERO_SMALLTALK_CWCARD_SCHEMA_V2,
    ZeroSmalltalkCwCardPacketV2,
};
use chinwag_omp::solver::{CpOmpConfig, CpOmpRequest, solve_cp_omp};
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const SCOPE: &str = "crates/chinwag-omp/src/pqc_quorum.rs";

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
        .expect("git");
    assert!(output.status.success(), "git {args:?} failed");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn key_for(seat: &str) -> MlDsa65QuorumKeypair {
    let tag = match seat {
        "BUILD-A" => 0x21,
        "REVIEW-B" => 0x22,
        "TEST-C" => 0x23,
        _ => panic!("unexpected seat {seat}"),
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

fn main() {
    let repo_arg = env::args().nth(1).expect("repo");
    let out_arg = env::args().nth(2).expect("out");
    let repo = Path::new(&repo_arg);
    let out_dir = Path::new(&out_arg);
    git(repo, &["init", "-q"]);
    fs::write(repo.join("file.txt"), "candidate").unwrap();
    git(repo, &["add", "file.txt"]);
    git(repo, &["commit", "-q", "-m", "candidate"]);
    let commit = git(repo, &["rev-parse", "HEAD"]);
    let tree = git(repo, &["rev-parse", "HEAD^{tree}"]);
    let controller = MlDsa65QuorumKeypair::from_seed([0x10; 32]).unwrap();
    let geometry = OmpDictionaryStateV1::seed_baseline(
        &"a".repeat(64),
        &[
            seat("BUILD-A", "openai", "fixture-a", [0.9, 0.7, 0.2, 0.2, 0.2, 0.5, 0.1, 0.4]),
            seat("REVIEW-B", "anthropic", "fixture-b", [0.2, 0.2, 0.95, 0.3, 0.85, 0.3, 0.1, 0.2]),
            seat("TEST-C", "google", "fixture-c", [0.3, 0.8, 0.3, 0.85, 0.2, 0.7, 0.6, 0.3]),
        ],
        DEFAULT_SIGMA_SAME_CHECKPOINT,
        DEFAULT_SIGMA_SAME_VENDOR,
    )
    .unwrap();
    let mut dictionary = chinwag_omp::pqc_quorum::OmpDictionaryStateV2::from_v1_unsigned(&geometry);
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
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let scope = vec![SCOPE.to_owned()];
    let mut manifest = chinwag_omp::pqc_quorum::OmpQuorumManifestV2::from_solution(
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
    let mirror = VerifiedRepoKeysMirrorV1 {
        policy_revision: 10,
        revocation_floor_revision: 8,
        governance_epoch: 2,
        threshold_k: solution.quorum_cardinality_k,
        prev_manifest_sha256: [0; 32],
        seen_and_revoked_key_ids: vec![],
        seen_and_revoked_pubkey_sha256: vec![],
        owner_freeze_active: false,
    };
    let policy = serde_json::json!({
        "schema": "chinwag.omp-merge-gate-policy.v1",
        "controller_pubkey_mldsa65_b64u": controller.public_key_b64u(),
        "pinned_seats": seats.iter().map(|s| serde_json::json!({
            "seat": s,
            "principal": format!("principal:{s}"),
            "pubkey_mldsa65_b64u": key_for(s).public_key_b64u(),
        })).collect::<Vec<_>>(),
        "keys_mirror": mirror,
        "owner_local_floor": 9,
        "artifacts_verified_head": 10,
        "required_tier_eps_policy": 0.45,
        "sigma_max": 5.0,
        "expected_action": "merge_gate",
        "expected_authorized_scope": scope,
        "expected_governance_epoch": 2,
    });
    let evidence = serde_json::json!({
        "schema": "chinwag.omp-merge-gate-evidence.v1",
        "dictionary": dictionary,
        "manifest": manifest,
        "seat_keys": seats.iter().enumerate().map(|(index, s)| CwKeyDescriptorV1 {
            org_id: "org-emun".to_owned(),
            repo_id: "repo-chinwag".to_owned(),
            owner_id: s.clone(),
            purpose: KeyPurposeV1::SeatAuthorSign,
            suite_id: MLDSA65_SUITE_ID.to_owned(),
            pubkey_b64u: key_for(s).public_key_b64u(),
            nonce_hex: format!("0011220{index}"),
        }).collect::<Vec<_>>(),
        "cwcards": [card],
    });
    let policy_path = out_dir.join("policy.json");
    let evidence_path = out_dir.join("evidence.json");
    fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    fs::write(&evidence_path, serde_json::to_vec(&evidence).unwrap()).unwrap();
    println!("{commit}");
}
EOF
}

self_test() {
  local tmp repo out gen commit bin
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/omp-merge-gate-hook.XXXXXX")"
  trap "rm -rf '$tmp'" EXIT
  repo="$tmp/repo"
  out="$tmp/out"
  gen="$tmp/gen"
  mkdir -p "$repo" "$out"
  write_fixture_generator "$gen"
  commit="$(cargo run --quiet --offline --manifest-path "$gen/Cargo.toml" -- "$repo" "$out")"
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "fixture generator did not print a commit"
  local built="${CARGO_TARGET_DIR:-$ROOT/target}/debug/chinwag"
  if [[ -z "${CHINWAG_BIN:-}" ]] && ! command -v chinwag >/dev/null 2>&1 && [[ ! -x "$built" ]]; then
    cargo build --offline --manifest-path "$ROOT/Cargo.toml" -p chinwag-cli --bin chinwag
  fi
  bin="$(chinwag_bin)"
  "$0" --repo "$repo" --commit "$commit" --policy "$out/policy.json" --evidence "$out/evidence.json" >/dev/null
  expect_fail --repo "$repo" --commit "$commit" --policy "$out/policy.json" --evidence "$out/missing.json"
  python3 - "$out/evidence.json" "$out/tampered.json" <<'PY'
import pathlib, sys
src, dst = sys.argv[1:]
text = pathlib.Path(src).read_text()
old = '"ml-dsa-65"'
if old not in text:
    raise SystemExit("fixture has no ml-dsa-65 suite id to tamper")
pathlib.Path(dst).write_text(text.replace(old, '"ml-dsa-44"', 1))
PY
  expect_fail --repo "$repo" --commit "$commit" --policy "$out/policy.json" --evidence "$out/tampered.json"
  echo "omp-merge-gate-hook self-test: valid exit 0; missing and tampered nonzero ($bin)"
}

if [[ "${1:-}" == "--self-test" ]]; then
  [[ $# -eq 1 ]] || fail "--self-test takes no other arguments"
  self_test
  exit 0
fi
if [[ $# -eq 0 ]]; then
  echo "Usage: omp-merge-gate-hook.sh --repo PATH --commit SHA --policy FILE --evidence FILE" >&2
  echo "       omp-merge-gate-hook.sh --self-test" >&2
  exit 2
fi
verify "$@"
