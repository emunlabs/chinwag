//! An approval message should describe a request that was actually written.
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run(root: &Path, args: &[&str], expected: i32) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_room-light"))
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    run(dir.path(), &["provision", "kit", "unit-a"], 0);
    run(dir.path(), &["pack", "kit/builder", "1", "package.json"], 0);
    dir
}

fn approve(root: &Path, dest: &str, expected: i32) -> Output {
    run(
        root,
        &["approve", "kit/approver", "unit-a", "package.json", dest],
        expected,
    )
}

fn assert_held(output: Output) {
    assert!(output.stderr.starts_with(b"HELD "));
    assert!(
        output.stdout.is_empty(),
        "failed approval printed {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn saved_request_reports_approval() {
    let dir = fixture();
    let result = approve(dir.path(), "request.json", 0);
    let data = fs::read(dir.path().join("request.json")).unwrap();
    let request: serde_json::Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(request["package"]["data"]["action"], "LIGHT 1");
    assert_eq!(request["authorization"]["data"]["target"], "unit-a");
    assert_eq!(request["authorization"]["data"]["output"], "approve");
    assert!(result.stderr.is_empty());
    assert_eq!(
        result.stdout,
        "Test approve for LIGHT 1 on unit-a · 10 minutes\n".as_bytes()
    );
}

#[test]
fn occupied_request_preserves_bytes_and_reports_no_approval() {
    let dir = fixture();
    let path = dir.path().join("request.json");
    let existing = b"preserve this file\n";
    fs::write(&path, existing).unwrap();
    let result = approve(dir.path(), "request.json", 4);
    assert_eq!(fs::read(&path).unwrap(), existing);
    assert_held(result);
}

#[test]
fn missing_destination_directory_reports_no_approval() {
    let dir = fixture();
    let result = approve(dir.path(), "missing/request.json", 4);
    assert!(!dir.path().join("missing").exists());
    assert_held(result);
}
