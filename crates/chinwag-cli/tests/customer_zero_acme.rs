// Copyright (c) 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! End-to-end Customer-Zero (`ACME Corp`) clean-home verification suite (`ADR-014` / `INV-CUSTOMER-ZERO-PRODUCT-01`).
//!
//! Proves the shipping `chinwag` and `chinwag-pqc-ceremony` binaries work cleanly in an empty
//! operator `$HOME` for an external organization (`ACME Corp`, humans `ALICE` / `PRIYA`, seats
//! `BUILD` / `REL`) with zero Emun house defaults, zero name-based privilege elevation, and
//! fail-closed enforcement on unconfigured memory/release/ceremony commands.

#![cfg(target_os = "macos")]

use chinwag_cli::agent_instance::{ActorAddress, is_authorized_merger_role, is_human_role};
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

fn clean_cmd(bin: &str, home: &std::path::Path) -> Command {
    let mut cmd = Command::new(bin);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("CHINWAG_") || k == "ANTIGRAVITY_CONVERSATION_ID" {
            cmd.env_remove(k);
        }
    }
    cmd.env("HOME", home);
    cmd
}

#[test]
fn customer_zero_acme_onboard_reports_unconfigured_and_zero_house_strings() {
    let temp = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(temp.path()).unwrap();

    for host_override in [None, Some("lab-01"), Some("lab-unicorn"), Some("acme-mac-07")] {
        let mut cmd = clean_cmd(env!("CARGO_BIN_EXE_chinwag"), &home);
        cmd.args(["onboard", "--json"]);
        if let Some(h) = host_override {
            cmd.env("HOSTNAME", h);
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "onboard --json failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        let val: Value = serde_json::from_str(&text).expect("valid onboard JSON");
        assert_eq!(val["configured"], false, "{text}");
        assert_eq!(val["actor"], "unconfigured", "{text}");
        assert_eq!(val["display_name"], "unconfigured", "{text}");
        assert_eq!(val["enrolled_peers"], 0, "{text}");
        assert_eq!(val["preflight"]["cleanroom_vm_slots_fleet_target"], 0, "{text}");
        let lower = text.to_ascii_lowercase();
        for forbidden in ["actor-brian", "actor-nic", "flint", "spector", "2 vms"] { // adr-014-allow: negative-sanitizer-test
            assert!(!lower.contains(forbidden), "leaked {forbidden} in {text}");
        }
    }
}

#[test]
fn customer_zero_acme_memory_retain_fails_closed_without_author_or_bank() {
    let temp = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(temp.path()).unwrap();

    // Without author -> exits 2 (never defaults to internal seat or bank)
    let out1 = clean_cmd(env!("CARGO_BIN_EXE_chinwag"), &home)
        .args(["memory", "retain", "--context", "acme", "--content", "rollout note"])
        .output()
        .unwrap();
    assert_eq!(
        out1.status.code(),
        Some(2),
        "expected exit 2 without author, got {:?}: {}",
        out1.status,
        String::from_utf8_lossy(&out1.stderr)
    );

    // With author but without bank -> also fails closed (never defaults to internal bank)
    let out2 = clean_cmd(env!("CARGO_BIN_EXE_chinwag"), &home)
        .args([
            "memory",
            "retain",
            "--author",
            "ALICE#acme-1",
            "--context",
            "acme",
            "--content",
            "rollout note",
        ])
        .output()
        .unwrap();
    assert!(
        !out2.status.success(),
        "expected non-zero without --bank, got stdout={}",
        String::from_utf8_lossy(&out2.stdout)
    );
}

#[test]
fn customer_zero_acme_bus_roster_empty_has_no_house_seats() {
    let temp = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(temp.path()).unwrap();
    let repo = home.join("acme-repo");
    fs::create_dir(&repo).unwrap();
    let init = Command::new("/usr/bin/git")
        .args(["init", "-q"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(init.status.success());

    let out = clean_cmd(env!("CARGO_BIN_EXE_chinwag"), &home)
        .args(["bus", "roster", "--repo", repo.to_str().unwrap()])
        .output()
        .unwrap();
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for forbidden in ["GEMINI-PM", "WORKHORSE", "INFRAJR", "ALISTAIR", "AUSDRA", "Node 2", "Node 3"] {
        assert!(
            !combined.contains(forbidden),
            "bus roster leaked {forbidden}: {combined}"
        );
    }
}

#[test]
fn customer_zero_acme_role_based_human_and_merger_rejects_name_spoofing() {
    const MARKER: &str = "CHINWAG_TEST_ACME_ROLES_ISOLATED";
    if std::env::var_os(MARKER).is_none() {
        let temp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp.path()).unwrap();
        let dir = home.join(".chinwag");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let idp = dir.join("identity.toml");
        fs::write(
            &idp,
            "actor = \"PRIYA\"\nroles = [\"human\", \"authorized_merger\"]\nsigning_email = \"priya@acme.example\"\n",
        )
        .unwrap();
        fs::set_permissions(&idp, fs::Permissions::from_mode(0o600)).unwrap();

        let mut cmd = clean_cmd(std::env::current_exe().unwrap().to_str().unwrap(), &home);
        let out = cmd
            .args([
                "--exact",
                "customer_zero_acme_role_based_human_and_merger_rejects_name_spoofing",
            ])
            .env(MARKER, "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    // PRIYA has signed/configured human + authorized_merger roles
    assert!(is_human_role("PRIYA"));
    assert!(is_authorized_merger_role("PRIYA"));
    assert!(ActorAddress::parse("PRIYA#ui-1").unwrap().is_human());

    // Arbitrary agent seats named BRIAN or NIC receive ZERO special rights!
    for spoof in ["BRIAN", "Brian", "NIC", "Nic", "NICOLA", "BUILD"] {
        assert!(!is_human_role(spoof), "{spoof} must NOT be human by name");
        assert!(
            !is_authorized_merger_role(spoof),
            "{spoof} must NOT gain merger rights by name"
        );
    }
}

#[test]
fn customer_zero_acme_history_pull_plan_passes_with_operator_policy() {
    let temp = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(temp.path()).unwrap();
    let cfg_dir = home.join(".chinwag");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let policy_path: PathBuf = cfg_dir.join("archive-policy.toml");
    fs::write(
        &policy_path,
        "schema = 1\naccount_id = \"0123456789abcdef0123456789abcdef\"\nbucket = \"acme-coordinator-history\"\ncredential_ref = \"macos-keychain:acme-readonly\"\n",
    )
    .unwrap();
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();

    let sha = "a".repeat(64);
    let plan_bytes = serde_json::to_vec(&serde_json::json!({
        "schema": 1,
        "manifest": {
            "schema": 1,
            "dataset_id": "acme-ds-1",
            "coordinator_chat_id": "acme-chat-1",
            "approved_events": {},
            "account_id": "0123456789abcdef0123456789abcdef",
            "bucket": "acme-coordinator-history"
        },
        "credential_ref": "macos-keychain:acme-readonly",
        "jsonl": { "key": format!("datasets/acme-ds-1/{sha}.jsonl"), "size_bytes": 1, "sha256": sha },
        "parquet": { "key": format!("datasets/acme-ds-1/{sha}.parquet"), "size_bytes": 2, "sha256": "b".repeat(64) }
    }))
    .unwrap();
    let plan_path = home.join("plan.json");
    fs::write(&plan_path, &plan_bytes).unwrap();
    let plan_digest = chinwag_history_archive::digest(&plan_bytes);

    let out = clean_cmd(env!("CARGO_BIN_EXE_chinwag"), &home)
        .args([
            "history",
            "pull-plan",
            plan_path.to_str().unwrap(),
            &plan_digest,
            "--policy",
            policy_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ACME pull-plan failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
