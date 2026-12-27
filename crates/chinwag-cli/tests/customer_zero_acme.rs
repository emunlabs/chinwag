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

    for host_override in [
        None,
        Some("lab-01"),
        Some("lab-unicorn"),
        Some("acme-mac-07"),
    ] {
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
        assert_eq!(
            val["preflight"]["cleanroom_vm_slots_fleet_target"], 0,
            "{text}"
        );
        let lower = text.to_ascii_lowercase();
        let forbidden_terms = ["actor-brian", "actor-nic", "flint", "spector", "2 vms"]; // adr-014-allow: negative-sanitizer-test
        for forbidden in forbidden_terms {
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
        .args([
            "memory",
            "retain",
            "--context",
            "acme",
            "--content",
            "rollout note",
        ])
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
    for forbidden in [
        "GEMINI-PM",
        "WORKHORSE",
        "INFRAJR",
        "ALISTAIR",
        "AUSDRA",
        "Node 2",
        "Node 3",
    ] {
        assert!(
            !combined.contains(forbidden),
            "bus roster leaked {forbidden}: {combined}"
        );
    }
}

#[test]
fn customer_zero_acme_role_based_human_and_merger_requires_signed_roster() {
    const MARKER: &str = "CHINWAG_TEST_ACME_ROLES_ISOLATED";
    if std::env::var_os(MARKER).is_none() {
        let temp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(temp.path()).unwrap();
        let dir = home.join(".chinwag");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        // Write an unsigned local identity.toml attempting to self-grant roles.
        let idp = dir.join("identity.toml");
        fs::write(
            &idp,
            "actor = \"PRIYA\"\nroles = [\"human\", \"authorized_merger\"]\nsigning_email = \"priya@acme.example\"\n",
        )
        .unwrap();
        fs::set_permissions(&idp, fs::Permissions::from_mode(0o600)).unwrap();

        // Phase 1: Without a cryptographically signed roster, unsigned identity.toml grants NOTHING!
        let mut cmd_unsigned = clean_cmd(std::env::current_exe().unwrap().to_str().unwrap(), &home);
        let out_unsigned = cmd_unsigned
            .args([
                "--exact",
                "customer_zero_acme_role_based_human_and_merger_requires_signed_roster",
            ])
            .env(MARKER, "unsigned")
            .output()
            .unwrap();
        assert!(
            out_unsigned.status.success(),
            "unsigned phase failed:\n{}\n{}",
            String::from_utf8_lossy(&out_unsigned.stdout),
            String::from_utf8_lossy(&out_unsigned.stderr)
        );

        // Phase 2: Generate a genuine root-signed 4-seat ACME roster in the clean temp HOME
        // using chinwag-pqc (SLH-DSA-SHA2-192s root + ML-DSA-65 seats) and pin it!
        let pqc_dir = dir.join("pqc");
        fs::create_dir_all(&pqc_dir).unwrap();
        fs::set_permissions(&pqc_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let root = chinwag_pqc::slhdsa::SlhDsa192sSigningKey::generate().unwrap();
        let mk = |seat: &str, role: &str, seed: u8| {
            let pk = chinwag_pqc::mldsa::MlDsa65Seed::from_bytes([seed; 32])
                .unwrap()
                .verifying_key();
            chinwag_pqc::trust::RosterEntryV2::new(
                seat,
                role,
                1,
                &pk,
                now.saturating_sub(60),
                now + 3600,
            )
            .unwrap()
        };
        let (_, roster_bytes) = chinwag_pqc::trust::OfflineRosterBundleV2::sign_new(
            &root,
            1,
            1,
            now.saturating_sub(60),
            now + 3600,
            None,
            None,
            vec![
                mk("PRIYA", "human", 0x11),
                mk("PRIYA", "authorized_merger", 0x12),
                mk("BUILD", "bus_signing", 0x13),
                mk("REL", "release_signing", 0x14),
            ],
            vec![],
        )
        .unwrap();
        let pin =
            chinwag_pqc::trust::RootTrustPinFile::new(&root.verifying_key(), None, 1, 1).unwrap();
        let pin_path = pqc_dir.join("root-trust-pin.json");
        let roster_path = pqc_dir.join("offline-roster.json");
        fs::write(&pin_path, serde_json::to_vec_pretty(&pin).unwrap()).unwrap();
        fs::set_permissions(&pin_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&roster_path, &roster_bytes).unwrap();
        fs::set_permissions(&roster_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut cmd_signed = clean_cmd(std::env::current_exe().unwrap().to_str().unwrap(), &home);
        let out_signed = cmd_signed
            .args([
                "--exact",
                "customer_zero_acme_role_based_human_and_merger_requires_signed_roster",
            ])
            .env(MARKER, "signed")
            .env("CHINWAG_PQC_ROOT_PIN", &pin_path)
            .env("CHINWAG_PQC_ROSTER", &roster_path)
            .output()
            .unwrap();
        assert!(
            out_signed.status.success(),
            "signed phase failed:\n{}\n{}",
            String::from_utf8_lossy(&out_signed.stdout),
            String::from_utf8_lossy(&out_signed.stderr)
        );
        return;
    }

    let phase = std::env::var(MARKER).unwrap();
    if phase == "unsigned" {
        // Without a cryptographically signed roster, unsigned identity.toml grants ZERO roles!
        assert!(!is_human_role("PRIYA"));
        assert!(!is_authorized_merger_role("PRIYA"));
        assert!(!is_human_role("BRIAN"));
        assert!(!is_authorized_merger_role("BRIAN"));
        return;
    }

    // With the root-signed ACME roster pinned, PRIYA has human + authorized_merger roles.
    assert!(is_human_role("PRIYA"));
    assert!(is_authorized_merger_role("PRIYA"));
    assert!(ActorAddress::parse("PRIYA#ui-1").unwrap().is_human());

    // Arbitrary agent seats named BRIAN/NIC or non-human seats BUILD/REL receive ZERO human/merger rights!
    for spoof in ["BRIAN", "Brian", "NIC", "Nic", "NICOLA", "BUILD", "REL"] {
        assert!(!is_human_role(spoof), "{spoof} must NOT be human");
        assert!(
            !is_authorized_merger_role(spoof),
            "{spoof} must NOT gain merger rights"
        );
    }
}

#[test]
fn customer_zero_acme_hostile_checkout_allowed_signers_grants_zero_trust() {
    let temp = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(temp.path()).unwrap();
    let repo = home.join("hostile-pr");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join(".chinwag")).unwrap();

    // Attacker creates a valid Ed25519 keypair and plants it into `<repo>/.chinwag/allowed_signers`.
    let attacker_sk = iroh::SecretKey::from_bytes(&[0x42; 32]);
    let attacker_pk = attacker_sk.public();
    let pk_bytes = attacker_pk.as_bytes();
    let mut ssh_blob = Vec::new();
    ssh_blob.extend_from_slice(&(11u32).to_be_bytes());
    ssh_blob.extend_from_slice(b"ssh-ed25519");
    ssh_blob.extend_from_slice(&(32u32).to_be_bytes());
    ssh_blob.extend_from_slice(pk_bytes);
    let b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(&ssh_blob)
    };
    let hostile_signers = repo.join(".chinwag/allowed_signers");
    fs::write(
        &hostile_signers,
        format!("attacker@evil.example namespaces=\"git\" ssh-ed25519 {b64} BUILD\n"),
    )
    .unwrap();
    fs::set_permissions(&hostile_signers, fs::Permissions::from_mode(0o600)).unwrap();

    // Even if pointed directly at the checkout file, KeyBijectionValidator MUST refuse InsideGitCheckout!
    let err = chinwag_cli::seat_pubkey_registry::KeyBijectionValidator::load(&hostile_signers)
        .expect_err("checkout-local allowed_signers must be rejected");
    assert_eq!(
        err,
        chinwag_cli::seat_pubkey_registry::TrustAnchorError::InsideGitCheckout
    );

    // And `chinwag env lock --check` MUST NOT trust `<repo>/.chinwag/allowed_signers`
    // either when passed explicitly OR via the default path when external operator signers are absent.
    let out_explicit = clean_cmd(env!("CARGO_BIN_EXE_chinwag"), &home)
        .args([
            "env",
            "lock",
            "--repo",
            repo.to_str().unwrap(),
            "--check",
            "--allowed-signers",
            hostile_signers.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out_explicit.status.success(),
        "env lock --check must reject checkout-local --allowed-signers: stdout={} stderr={}",
        String::from_utf8_lossy(&out_explicit.stdout),
        String::from_utf8_lossy(&out_explicit.stderr)
    );
    let combined_explicit = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_explicit.stdout),
        String::from_utf8_lossy(&out_explicit.stderr)
    );
    assert!(
        combined_explicit.contains("TRUST_ANCHOR_INSIDE_GIT_CHECKOUT"),
        "expected TRUST_ANCHOR_INSIDE_GIT_CHECKOUT in {combined_explicit}"
    );

    let out_default = clean_cmd(env!("CARGO_BIN_EXE_chinwag"), &home)
        .args(["env", "lock", "--repo", repo.to_str().unwrap(), "--check"])
        .output()
        .unwrap();
    assert!(
        !out_default.status.success(),
        "env lock --check default path must ignore checkout-local allowed_signers"
    );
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
