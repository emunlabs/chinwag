//! Exercise the public CLI with two signed reports for one simulated admission.
use ml_dsa::{MlDsa65, Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fs, path::Path, process::Command};
use zeroize::Zeroizing;

// Preserve the receiver's field order when signing the synthetic observation.
#[derive(Deserialize, Serialize)]
struct Report {
    device: String,
    request_sha256: String,
    recorded: u64,
    decision: String,
}

#[derive(Deserialize, Serialize)]
struct Receipt {
    data: Report,
    signature: String,
}

fn run(root: &Path, args: &[&str], code: i32) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_room-light"))
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?} {output:?}");
    assert!(output.stderr.is_empty(), "{args:?} {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    run(root, &["provision", "kit", "unit-a"], 0);
    run(root, &["pack", "kit/builder", "1", "package"], 0);
    run(
        root,
        &["approve", "kit/approver", "unit-a", "package", "request"],
        0,
    );
    run(root, &["apply", "kit/device", "request", "first"], 0);
    fs::copy(root.join("first"), root.join("copy")).unwrap();

    // Model a second positive report without dispatching the command again.
    let first = fs::read(root.join("first")).unwrap();
    let mut receipt: Receipt = serde_json::from_slice(&first).unwrap();
    receipt.data.recorded += 1;
    let seed = Zeroizing::new(fs::read(root.join("kit/device/secret.key")).unwrap());
    let key = SigningKey::<MlDsa65>::from_seed(seed.as_slice().try_into().unwrap());
    let signature: Signature<MlDsa65> = key
        .try_sign(&serde_json::to_vec(&receipt.data).unwrap())
        .unwrap();
    receipt.signature = hex::encode(signature.encode());
    fs::write(root.join("second"), serde_json::to_vec(&receipt).unwrap()).unwrap();
    for name in ["first", "second"] {
        let verified = run(root, &["verify", "kit/auditor", "request", name], 0);
        assert!(verified.starts_with("VERIFIED unit-a · SIMULATED LIGHT 1 · SHA256 "));
    }

    // Keep canonical bytes and a known decision, but invalidate the signature.
    receipt.data.recorded += 1;
    fs::write(root.join("invalid"), serde_json::to_vec(&receipt).unwrap()).unwrap();
    dir
}

fn inspect(root: &Path, reports: &[&str], code: i32) -> (Value, String) {
    let mut args = vec!["inspect-json", "kit/auditor", "request"];
    args.extend_from_slice(reports);
    let json: Value = serde_json::from_str(&run(root, &args, code)).unwrap();
    assert_eq!(json["retry_allowed"], false);
    assert_eq!(json["physical_outcome"], "UNKNOWN");
    args[0] = "inspect";
    let text = run(root, &args, code);
    assert!(text.contains("HOLD / do not retry"));
    assert!(text.contains("Physical outcome UNKNOWN"));
    assert!(text.lines().all(|line| line.len() <= 32));
    assert_eq!(
        fs::read_dir(root.join("kit/device/received"))
            .unwrap()
            .count(),
        1
    );
    (json, text)
}

#[test]
fn distinct_signed_positives_conflict_in_either_order() {
    let dir = fixture();
    let root = dir.path();
    let forward = inspect(root, &["first", "second"], 4);
    assert_eq!(forward, inspect(root, &["second", "first"], 4));
    let (json, text) = forward;
    assert_eq!(json["finding"], "CONFLICT");
    assert_eq!(json["reports"]["verified"], 2);
    assert_eq!(json["reports"]["simulated"], 2);
    assert_eq!(json["reports"]["duplicates"], 0);
    assert!(text.contains("Decision  CONFLICT"));
    assert!(text.contains("Preserve both reports"));
}

#[test]
fn exact_copies_neither_create_nor_hide_a_conflict() {
    let dir = fixture();
    let root = dir.path();
    let (json, text) = inspect(root, &["first", "copy"], 0);
    assert_eq!(json["finding"], "SIMULATED");
    assert_eq!(json["reports"]["verified"], 1);
    assert_eq!(json["reports"]["duplicates"], 1);
    assert!(text.contains("Decision  SIMULATED"));
    let (mixed, _) = inspect(root, &["copy", "second", "first"], 4);
    assert_eq!(mixed["finding"], "CONFLICT");
    assert_eq!(mixed["reports"]["verified"], 2);
    assert_eq!(mixed["reports"]["duplicates"], 1);
}

#[test]
fn invalid_evidence_suppresses_even_an_already_seen_conflict() {
    let dir = fixture();
    let root = dir.path();
    let result = inspect(root, &["first", "second", "invalid"], 4);
    assert_eq!(result, inspect(root, &["invalid", "second", "first"], 4));
    let (json, text) = result;
    assert_eq!(
        json,
        serde_json::json!({
            "finding": "INVALID", "physical_outcome": "UNKNOWN", "retry_allowed": false
        })
    );
    assert_eq!(
        text,
        "INVALID EVIDENCE\nPhysical outcome UNKNOWN\nHOLD / do not retry\n"
    );
}

#[test]
fn audit_withholds_inventory_when_signed_reports_conflict() {
    let dir = fixture();
    let root = dir.path();
    for name in ["builder.pub", "approver.pub"] {
        fs::copy(
            root.join("kit/pins").join(name),
            root.join("kit/auditor").join(name),
        )
        .unwrap();
    }
    for (a, b) in [("first", "second"), ("second", "first")] {
        let raw = run(root, &["audit-json", "kit/auditor", "request", a, b], 4);
        let out: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(out["provenance_verified"], true);
        assert_eq!(out["device_finding"], "CONFLICT");
        assert_eq!(out["physical_outcome"], "UNKNOWN");
        assert_eq!(out["retry_allowed"], false);
        assert!(out.get("evidence_inventory").is_none());
    }
}
