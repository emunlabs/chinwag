//! Exercise the public audit command with only exported evidence and public pins.
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn run(dir: &Path, args: &[&str], code: i32) -> Vec<u8> {
    let output = Command::new(env!("CARGO_BIN_EXE_room-light"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?} {output:?}");
    assert!(output.stderr.is_empty(), "{args:?} {output:?}");
    output.stdout
}

fn fixture() -> tempfile::TempDir {
    let source = tempfile::tempdir().unwrap();
    let d = source.path();
    run(d, &["provision", "kit", "unit-a"], 0);
    run(d, &["pack", "kit/builder", "1", "pkg"], 0);
    for (target, file) in [("unit-a", "request"), ("unit-b", "wrong")] {
        run(d, &["approve", "kit/approver", target, "pkg", file], 0);
    }
    let edit = |file, out, from: &str, to: &str| {
        let raw = fs::read_to_string(d.join(file)).unwrap();
        assert!(raw.contains(from));
        fs::write(d.join(out), raw.replacen(from, to, 1)).unwrap();
    };
    edit("request", "changed", "LIGHT 1", "LIGHT 2");
    for (input, report, code) in [
        ("changed", "tamper", 2),
        ("wrong", "refusal", 2),
        ("request", "first", 0),
        ("request", "replay", 3),
    ] {
        run(d, &["apply", "kit/device", input, report], code);
        run(d, &["verify", "kit/auditor", input, report], 0);
    }
    edit("first", "edited", "SIMULATED LIGHT 1", "SIMULATED LIGHT 2");

    let exported = tempfile::tempdir().unwrap();
    let trust = exported.path().join("trust");
    fs::create_dir(&trust).unwrap();
    for name in ["target", "builder.pub", "approver.pub"] {
        fs::copy(d.join("kit/pins").join(name), trust.join(name)).unwrap();
    }
    fs::copy(d.join("kit/auditor/device.pub"), trust.join("device.pub")).unwrap();
    for name in [
        "request", "first", "replay", "wrong", "refusal", "changed", "tamper", "edited",
    ] {
        fs::copy(d.join(name), exported.path().join(name)).unwrap();
    }
    exported // The source kit and ledger are dropped before any audit.
}

fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let bytes = if path.is_dir() {
            files.extend(snapshot(&path));
            Vec::new()
        } else {
            fs::read(&path).unwrap()
        };
        files.insert(path, bytes);
    }
    files
}

fn audit(dir: &Path, files: &[&str], finding: &str) {
    let mut args = vec!["audit-json", "trust"];
    args.extend_from_slice(files);
    let valid = finding != "INVALID";
    let before = snapshot(dir);
    let raw = run(dir, &args, if valid { 0 } else { 4 });
    assert_eq!(snapshot(dir), before);
    let actual: Value = serde_json::from_slice(&raw).unwrap();
    let expected = json!({
        "provenance_verified": valid, "device_finding": finding,
        "retry_allowed": false, "physical_outcome": "UNKNOWN",
        "freshness_asserted": false, "current_permission_asserted": false
    });
    for (key, value) in expected.as_object().unwrap() {
        assert_eq!(&actual[key], value, "{args:?} {key}");
    }
    if !valid {
        assert_eq!(actual, expected, "partial evidence leaked for {args:?}");
    }
}

#[test]
fn public_evidence_proves_provenance_without_granting_permission() {
    let tmp = fixture();
    let dir = tmp.path();
    audit(dir, &["request", "first"], "SIMULATED");
    audit(dir, &["request", "replay"], "CONSUMED");
    audit(dir, &["request", "replay", "first"], "SIMULATED");
}

#[test]
fn missing_mixed_or_invalid_evidence_hides_all_claims() {
    let tmp = fixture();
    for files in [
        &["request"][..],
        &["missing", "first"],
        &["request", "missing"],
        &["request", "refusal"],
        &["request", "first", "edited"],
        &["request", "edited", "first"],
        &["request", "first", "refusal"],
        &["wrong", "refusal"],
        &["changed", "tamper"],
    ] {
        audit(tmp.path(), files, "INVALID");
    }
}

#[test]
fn reject_substituted_and_aliased_role_pins() {
    let tmp = fixture();
    let dir = tmp.path();
    let trust = dir.join("trust");
    let other = tempfile::tempdir().unwrap();
    run(other.path(), &["prepare", "other", "unit-a"], 0);
    let foreign = fs::read(other.path().join("other/pins/builder.pub")).unwrap();
    drop(other);
    let pins = ["builder.pub", "approver.pub", "device.pub"];
    for (i, role) in pins.iter().enumerate() {
        let path = trust.join(role);
        let original = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        audit(dir, &["request", "first"], "INVALID");
        fs::write(&path, &foreign).unwrap();
        audit(dir, &["request", "first"], "INVALID");
        for alias in &pins[i + 1..] {
            fs::copy(trust.join(alias), &path).unwrap();
            audit(dir, &["request", "first"], "INVALID");
        }
        fs::write(path, original).unwrap();
    }
    audit(dir, &["request", "first"], "SIMULATED");
}

#[test]
fn reject_symlink_and_oversize_input() {
    let tmp = fixture();
    let dir = tmp.path();
    std::os::unix::fs::symlink("first", dir.join("link")).unwrap();
    fs::write(dir.join("oversize"), vec![0_u8; 65_537]).unwrap();
    audit(dir, &["request", "link"], "INVALID");
    audit(dir, &["request", "oversize"], "INVALID");
}

#[test]
fn undecodable_arguments_are_a_redacted_failure() {
    use std::os::unix::ffi::OsStrExt;
    let run = |path: &std::ffi::OsStr| {
        Command::new(env!("CARGO_BIN_EXE_room-light"))
            .args(["audit-json", "trust", "request"])
            .arg(path)
            .output()
            .unwrap()
    };
    let bad = run(std::ffi::OsStr::from_bytes(b"sensitive-\xff"));
    assert_eq!(bad.status.code(), Some(4));
    assert!(bad.stderr.is_empty());
    let invalid: Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(invalid["device_finding"], "INVALID");
    assert_eq!(invalid["provenance_verified"], false);
    assert_eq!(invalid["retry_allowed"], false);
    assert!(!bad.stdout.windows(9).any(|w| w == b"sensitive"));
}

#[test]
fn empty_trust_argument_cannot_fall_back_to_working_directory() {
    let tmp = fixture();
    let dir = tmp.path().join("trust");
    for (trust, status, valid) in [("", 4, false), (".", 0, true)] {
        let bytes = run(
            &dir,
            &["audit-json", trust, "../request", "../first"],
            status,
        );
        let out: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(out["provenance_verified"], valid);
    }
}
#[test]
fn inventory_identifies_exact_inputs_independent_of_order_and_copies() {
    use sha2::{Digest, Sha256};

    let tmp = fixture();
    let dir = tmp.path();
    fs::copy(dir.join("first"), dir.join("copy")).unwrap();
    let digest = |name: &str| hex::encode(Sha256::digest(fs::read(dir.join(name)).unwrap()));
    let mut reports = [digest("first"), digest("replay")];
    reports.sort_unstable();
    assert_ne!(reports[0], reports[1]);
    let mut expected = json!({
        "schema": "chinwag.field-evidence.v1",
        "target": "unit-a",
        "builder_sha256": digest("trust/builder.pub"),
        "approver_sha256": digest("trust/approver.pub"),
        "device_sha256": digest("trust/device.pub"),
        "request_sha256": digest("request"),
        "report_sha256": reports,
        "global_completeness_proved": false
    });
    let before = snapshot(dir);
    let check = |files: &[&str], code| -> Value {
        let mut args = vec!["audit-json", "trust", "request"];
        args.extend_from_slice(files);
        serde_json::from_slice(&run(dir, &args, code)).unwrap()
    };
    for files in [
        &["first", "replay"][..],
        &["replay", "first"],
        &["copy", "replay", "first", "replay"],
    ] {
        let out = check(files, 0);
        assert_eq!(out["evidence_inventory"], expected);
    }
    // The finding stays SIMULATED even though a verified receipt was omitted.
    let subset = check(&["first"], 0);
    assert_eq!(subset["device_finding"], "SIMULATED");
    assert_ne!(subset["evidence_inventory"], expected);
    expected["report_sha256"] = json!([digest("first")]);
    assert_eq!(subset["evidence_inventory"], expected);

    let mixed = check(&["first", "replay", "edited"], 4);
    assert_eq!(mixed["device_finding"], "INVALID");
    assert_eq!(mixed["provenance_verified"], false);
    assert!(mixed.get("evidence_inventory").is_none());
    assert_eq!(snapshot(dir), before);
}

#[test]
fn verified_hold_does_not_emit_an_inventory() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    run(dir, &["provision", "kit", "unit-a"], 0);
    run(dir, &["pack", "kit/builder", "1", "pkg"], 0);
    run(
        dir,
        &["approve", "kit/approver", "unit-a", "pkg", "request"],
        0,
    );
    for name in ["builder.pub", "approver.pub"] {
        fs::copy(
            dir.join("kit/pins").join(name),
            dir.join("kit/auditor").join(name),
        )
        .unwrap();
    }
    // Damage only this disposable receiver's checkpoint to obtain a signed hold.
    fs::write(dir.join("kit/device/head"), b"torn").unwrap();
    run(dir, &["apply", "kit/device", "request", "held"], 4);
    run(dir, &["verify", "kit/auditor", "request", "held"], 0);
    let raw = run(dir, &["audit-json", "kit/auditor", "request", "held"], 4);
    let out: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(out["provenance_verified"], true);
    assert_eq!(out["device_finding"], "HELD");
    assert_eq!(out["retry_allowed"], false);
    assert!(out.get("evidence_inventory").is_none());
}

#[test]
fn bound_report_count_before_collapsing_duplicate_copies() {
    let tmp = fixture();
    let mut args = vec!["audit-json", "trust", "request"];
    args.extend(["first"; 64]);
    let out: Value = serde_json::from_slice(&run(tmp.path(), &args, 0)).unwrap();
    assert_eq!(out["reports"]["duplicates"], 63);
    assert_eq!(out["reports"]["verified"], 1);
    args.push("first");
    let out: Value = serde_json::from_slice(&run(tmp.path(), &args, 4)).unwrap();
    assert_eq!(out["device_finding"], "INVALID");
    assert!(out.get("evidence_inventory").is_none());
}
