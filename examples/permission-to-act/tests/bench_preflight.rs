//! Run the operator script with no real SSH executable, identities or receiver.
use std::{env, fs, os::unix::fs::symlink, process::Command};

fn check(peer: &str, missing: Option<&str>, expected_exit: i32, expected_calls: usize) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    // The mock echoes its argument list, which is never a valid remote directory.
    symlink("/bin/echo", dir.join("ssh")).unwrap();
    symlink("/usr/bin/mktemp", dir.join("mktemp")).unwrap();
    symlink("/bin/rm", dir.join("rm")).unwrap();
    symlink("/bin/echo", dir.join("app")).unwrap();
    for name in ["pins", "identity", "arm"] {
        fs::write(dir.join(name), b"fixture").unwrap();
    }
    if let Some(name) = missing {
        fs::remove_file(dir.join(name)).unwrap();
    }
    let output = Command::new("/bin/bash")
        .env_clear()
        .env("PATH", env::join_paths([dir]).unwrap())
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .current_dir(dir)
        .arg("-x")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/pi-roundtrip.sh"
        ))
        .args([peer, "pins", "identity", "./app", "arm"])
        .output()
        .unwrap();
    let trace = String::from_utf8_lossy(&output.stderr);
    let calls = trace
        .lines()
        .filter(|line| line.trim_start_matches('+').starts_with(" ssh "))
        .count();
    assert_eq!(output.status.code(), Some(expected_exit), "{trace}");
    assert_eq!(calls, expected_calls, "{trace}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("Authenticated SSH"));
}

#[test]
fn invalid_peer_stops_before_ssh() {
    check("invalid peer", None, 64, 0);
}

#[test]
fn missing_input_stops_before_ssh() {
    for name in ["pins", "identity", "app", "arm"] {
        check("demo@fixture.invalid", Some(name), 64, 0);
    }
}

#[test]
fn invalid_remote_directory_stops_before_upload_or_remote_cleanup() {
    check("demo@fixture.invalid", None, 1, 1);
}
