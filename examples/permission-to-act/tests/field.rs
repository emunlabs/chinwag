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
