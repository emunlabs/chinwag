// Copyright 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
use std::{fs, process::Command};

const APP: &str = env!("CARGO_BIN_EXE_field-receipts");
const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

#[test]
fn queues_without_git_node_or_credentials() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("source"), "abc")?;
    let result = Command::new(APP)
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", "")
        .args(["queue", "source", "box"])
        .output()?;
    assert!(result.status.success());
    assert_eq!(result.stdout, format!("{SHA}\n").as_bytes());
    assert!(result.stderr.is_empty());
    Ok(())
}

#[test]
fn bad_pin_or_changed_queue_blocks_the_transport() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join(format!("{SHA}.sha256")), "altered")?;
    for (args, reason) in [
        (
            vec!["publish", ".", SHA, "lab", "proofs"],
            "queued fingerprint",
        ),
        (
            vec!["readback", ".", SHA, "lab", "proofs", "main"],
            "invalid destination or commit",
        ),
    ] {
        let result = Command::new(APP)
            .current_dir(dir.path())
            .env_clear()
            .env("PATH", "")
            .args(args)
            .output()?;
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains(reason));
    }
    Ok(())
}
