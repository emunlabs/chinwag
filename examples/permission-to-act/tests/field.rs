use std::{fs, path::Path, process::Command};
type Strs<'a> = &'a [&'a str];
fn invoke(path: &Path, args: Strs, code: i32) -> String {
    let run = Command::new(env!("CARGO_BIN_EXE_room-light"))
        .current_dir(path)
        .args(args)
        .output()
        .unwrap();
    let msg = format!(
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(run.status.code(), Some(code), "{args:?} {msg}");
    msg
}
fn kit(path: &Path) {
    invoke(path, &["provision", "lab", "unit-a"], 0);
    invoke(path, &["pack", "lab/builder", "2", "package"], 0);
    invoke(
        path,
        &["approve", "lab/approver", "unit-a", "package", "request"],
        0,
    );
}
#[test]
fn separate_processes_check_receipt_tamper_replay_and_journal_loss() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    kit(d);
    let apply =
        |file: &str, name: &str, code| invoke(d, &["apply", "lab/device", file, name], code);
    let check =
        |file: &str, name: &str, code| invoke(d, &["verify", "lab/auditor", file, name], code);
    let edit = |file: &str, out: &str, from: &str, to: &str| {
        let data = fs::read_to_string(d.join(file)).unwrap();
        assert!(data.contains(from));
        fs::write(d.join(out), data.replacen(from, to, 1)).unwrap()
    };
    edit("request", "altered", "LIGHT 2", "LIGHT 1");
    assert!(apply("altered", "tamper", 2).contains("REFUSED"));
    assert!(check("altered", "tamper", 0).contains("REFUSED"));
    check("request", "tamper", 4);
    assert!(apply("request", "good", 0).contains("SIMULATED LIGHT 2"));
    assert!(check("request", "good", 0).contains("SIMULATED LIGHT 2"));
    edit("good", "lie", "SIMULATED LIGHT 2", "SIMULATED LIGHT 1");
    check("request", "lie", 4);
    assert!(apply("request", "again", 3).contains("REPLAY"));
    check("request", "again", 0);
    fs::rename(d.join("lab/device/received"), d.join("old")).unwrap();
    fs::create_dir(d.join("lab/device/received")).unwrap();
    assert!(apply("request", "empty", 4).contains("HELD"));
    check("request", "empty", 0);
}
#[test]
fn reject_wrong_target_key_and_reused_output_path() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    kit(d);
    invoke(
        d,
        &["approve", "lab/approver", "unit-b", "package", "other"],
        0,
    );
    let a = invoke(d, &["apply", "lab/device", "other", "deny"], 2);
    assert!(a.contains("WRONG TARGET"));
    invoke(d, &["provision", "foreign", "unit-a"], 0);
    invoke(d, &["apply", "foreign/device", "request", "unknown"], 2);
    invoke(d, &["apply", "lab/device", "request", "deny"], 4);
    invoke(d, &["apply", "lab/device", "request", "ok"], 0);
    invoke(d, &["verify", "foreign/auditor", "request", "ok"], 4);
    invoke(d, &["pack", "lab/builder", "9", "invalid"], 4);
}
#[test]
fn a_changed_device_configuration_cannot_authorize_a_different_unit() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    kit(d);
    invoke(
        d,
        &["approve", "lab/approver", "unit-b", "package", "other"],
        0,
    );
    fs::write(d.join("lab/device/target"), "unit-b").unwrap();
    let held = invoke(d, &["apply", "lab/device", "other", "decision"], 4);
    assert!(held.contains("HELD"));
    assert_eq!(
        fs::read_dir(d.join("lab/device/received")).unwrap().count(),
        0
    );
}
#[test]
fn fixture_cannot_swap_in_an_unrelated_approver() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    kit(d);
    invoke(d, &["provision", "other", "unit-a"], 0);
    // Both operator pins and the request now agree with each other, but differ
    // from the original identity protected by the receiver checkpoint.
    for file in ["builder.pub", "approver.pub"] {
        fs::copy(
            d.join("other/device").join(file),
            d.join("lab/device").join(file),
        )
        .unwrap();
    }
    invoke(d, &["pack", "other/builder", "1", "test-package"], 0);
    invoke(
        d,
        &[
            "approve",
            "other/approver",
            "unit-a",
            "test-package",
            "other-request",
        ],
        0,
    );
    invoke(d, &["apply", "lab/device", "other-request", "blocked"], 4);
    assert_eq!(
        fs::read_dir(d.join("lab/device/received")).unwrap().count(),
        0
    );
}
#[test]
fn simulation_grant_is_never_a_hardware_grant() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    kit(d);
    invoke(d, &["pack", "lab/builder", "1", "one"], 0);
    invoke(d, &["approve", "lab/approver", "unit-a", "one", "sim"], 0);
    assert!(
        invoke(
            d,
            &[
                "apply-pico",
                "lab/device",
                "sim",
                "deny",
                "/dev/ttyACM9999999"
            ],
            2
        )
        .contains("WRONG OUTPUT")
    );
    invoke(d, &["apply", "lab/device", "sim", "allowed"], 0);
    invoke(
        d,
        &["approve-pico", "lab/approver", "unit-a", "one", "physical"],
        0,
    );
    assert!(invoke(d, &["apply", "lab/device", "physical", "reverse"], 2).contains("WRONG OUTPUT"));
}

#[test]
fn inspect_groups_verified_observations_without_reauthorizing() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    kit(d);
    let inspect = |files: Strs, code| {
        let mut args = vec!["inspect-json", "lab/auditor", "request"];
        args.extend_from_slice(files);
        let v: serde_json::Value = serde_json::from_str(&invoke(d, &args, code)).unwrap();
        assert_eq!(v["retry_allowed"], false);
        assert_eq!(v["physical_outcome"], "UNKNOWN");
        v
    };
    assert_eq!(inspect(&[], 4)["finding"], "MISSING");
    invoke(d, &["apply", "lab/device", "request", "first"], 0);
    invoke(d, &["apply", "lab/device", "request", "second"], 3);
    let replay = inspect(&["second"], 0);
    assert_eq!(replay["finding"], "CONSUMED");
    assert_eq!(replay["next_step"], "Seek independent evidence");
    assert_eq!(replay["reports"]["claimed_action"], "LIGHT 2");
    assert!(replay["reports"]["claimed_expiry_unix"].is_u64());
    let all = inspect(&["second", "first", "first"], 0);
    assert_eq!(all["finding"], "SIMULATED");
    assert_eq!(all["reports"]["duplicates"], 1);
    assert_eq!(all["reports"]["verified"], 2);
    assert_eq!(all["reports"]["replay"], 1);
    assert_eq!(all, inspect(&["first", "first", "second"], 0));
    let text = invoke(
        d,
        &["inspect", "lab/auditor", "request", "first", "second"],
        0,
    );
    assert!(text.lines().all(|l| l.len() <= 32));
    assert!(text.contains("HOLD / do not retry"));
    assert_eq!(
        fs::read_dir(d.join("lab/device/received")).unwrap().count(),
        1
    );
    assert_eq!(inspect(&["first"; 65], 4)["finding"], "INVALID");
}

#[test]
fn bad_evidence_hides_partial_summary_and_untrusted_terminal_text() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    kit(d);
    invoke(d, &["apply", "lab/device", "request", "first"], 0);
    let bad = |file| {
        let v = invoke(
            d,
            &["inspect-json", "lab/auditor", "request", "first", file],
            4,
        );
        assert!(!v.contains("SIMULATED") && !v.contains("reports") && !v.contains('\x1b'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&v).unwrap()["finding"],
            "INVALID"
        );
    };
    let original = fs::read_to_string(d.join("first")).unwrap();
    fs::write(d.join("tampered"), original.replace("LIGHT 2", "LIGHT 1")).unwrap();
    bad("tampered");
    fs::write(d.join("trailing"), format!("{original} ")).unwrap();
    bad("trailing");
    fs::write(d.join("long"), vec![42; 65537]).unwrap();
    bad("long");
    std::os::unix::fs::symlink("first", d.join("link")).unwrap();
    bad("link");
    invoke(
        d,
        &["approve", "lab/approver", "unit-a", "package", "other"],
        0,
    );
    invoke(d, &["apply", "lab/device", "other", "unrelated"], 0);
    bad("unrelated");
    fs::write(d.join("lab/auditor/target"), b"bad\x1b[2J").unwrap();
    bad("first");
}

#[test]
fn signed_refusal_does_not_imply_any_prior_action() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    kit(d);
    fs::write(d.join("changed"), b"malformed request").unwrap();
    invoke(d, &["apply", "lab/device", "changed", "refusal"], 2);
    let v = invoke(d, &["inspect", "lab/auditor", "changed", "refusal"], 0);
    assert!(v.contains("Decision  REFUSED"));
    assert!(v.contains("Physical outcome UNKNOWN"));
    assert_eq!(
        fs::read_dir(d.join("lab/device/received")).unwrap().count(),
        0
    );
}

#[test]
fn receiver_generates_its_own_key_and_only_exchanges_public_pins() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    invoke(d, &["prepare", "host", "unit-a"], 0);
    assert!(!d.join("host/device").exists());
    let pins = d.join("host/pins");
    assert_eq!(fs::read_dir(&pins).unwrap().count(), 3);
    assert!(!pins.join("secret.key").exists());
    let enroll = ["enroll", "receiver", "host/pins", "host/auditor/device.pub"];
    invoke(d, &enroll, 0);
    invoke(d, &enroll, 4);
    invoke(d, &["pack", "host/builder", "1", "pkg"], 0);
    invoke(d, &["approve", "host/approver", "unit-a", "pkg", "req"], 0);
    invoke(d, &["apply", "receiver", "req", "report"], 0);
    assert!(
        invoke(d, &["verify", "host/auditor", "req", "report"], 0).contains("SIMULATED LIGHT 1")
    );
    fs::copy(pins.join("builder.pub"), pins.join("approver.pub")).unwrap();
    invoke(d, &["enroll", "other", "host/pins", "other.pub"], 4);
    assert!(!d.join("other").exists());
}

#[test]
fn an_untrusted_action_cannot_become_terminal_instructions() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    kit(d);
    let mut packet: serde_json::Value =
        serde_json::from_slice(&fs::read(d.join("request")).unwrap()).unwrap();
    packet["package"]["data"]["action"] = "RETRY NOW\u{001b}[2J".into();
    packet["authorization"]["data"]["expires"] = u64::MAX.into();
    fs::write(d.join("changed"), serde_json::to_vec(&packet).unwrap()).unwrap();
    invoke(d, &["apply", "lab/device", "changed", "refusal"], 2);
    let text = invoke(d, &["inspect", "lab/auditor", "changed", "refusal"], 0);
    assert!(!text.contains("RETRY NOW") && !text.contains('\u{001b}'));
    assert!(text.contains("Claimed action  UNKNOWN"));
    assert!(text.contains("Expiry not checked"));
    assert!(text.lines().all(|l| l.len() <= 32));
}

#[test]
fn colliding_auditor_pin_cannot_activate_a_second_receiver() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    kit(d);
    let pin = d.join("lab/auditor/device.pub");
    let original = fs::read(&pin).unwrap();
    invoke(
        d,
        &["enroll", "other", "lab/pins", "lab/auditor/device.pub"],
        4,
    );
    assert_eq!(fs::read(pin).unwrap(), original);
    assert!(!d.join("other/secret.key").exists());
    assert!(!d.join("other/head").exists());
    invoke(d, &["apply", "other", "request", "bad"], 4);
    assert!(!d.join("bad").exists());
    invoke(d, &["apply", "lab/device", "request", "good"], 0);
    invoke(d, &["verify", "lab/auditor", "request", "good"], 0);
}

#[test]
fn alternate_hex_does_not_create_another_observation() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    kit(d);
    invoke(d, &["apply", "lab/device", "request", "good"], 0);
    let receipt = fs::read_to_string(d.join("good")).unwrap();
    let (prefix, tail) = receipt.rsplit_once("\"signature\":\"").unwrap();
    let alternate = format!("{prefix}\"signature\":\"{}", tail.to_ascii_uppercase());
    assert_ne!(alternate, receipt);
    fs::write(d.join("alternate"), alternate).unwrap();
    invoke(d, &["verify", "lab/auditor", "request", "alternate"], 4);
    let summary = invoke(
        d,
        &[
            "inspect-json",
            "lab/auditor",
            "request",
            "good",
            "alternate",
        ],
        4,
    );
    let v: serde_json::Value = serde_json::from_str(&summary).unwrap();
    assert_eq!(v["finding"], "INVALID");
    assert!(v.get("reports").is_none());
}
