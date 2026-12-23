// Copyright 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output, Stdio},
};

fn run(root: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_everyones-here"))
        .env_clear()
        .env("PATH", std::env::join_paths([root, root]).unwrap())
        .current_dir(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn consent_required_and_no_programs_launched() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let stub = dir.join("grok");
    fs::write(&stub, "#!/bin/sh\n: > invoked\n").unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(dir.join("gemini")).unwrap();
    fs::write(dir.join("codex"), "ordinary file").unwrap();
    let file = dir.join("everyone.html");
    for input in [b"".as_slice(), b"n\n", b"whatever\n"] {
        let out = run(dir, &["--pair", "--report"], input);
        assert!(out.status.success());
        assert!(!file.exists());
        assert!(!String::from_utf8_lossy(&out.stdout).contains("Grok Build"));
    }
    let out = run(dir, &["--report"], b"y\n");
    assert!(out.status.success());
    assert!(!dir.join("invoked").exists());
    let html = fs::read_to_string(&file).unwrap();
    let host = if cfg!(target_os = "macos") {
        "Mac"
    } else {
        "host"
    };
    assert!(String::from_utf8_lossy(&out.stdout).contains(&format!("This {host}  ·  1")));
    assert!(html.contains(&format!("<h2>This {host} · 1</h2>")));
    assert_eq!(html.matches("Grok Build").count(), 1);
    assert!(!html.contains("Gemini CLI"));
    assert!(!html.contains("Codex"));
    assert!(!html.contains("{{"));
    assert!(!html.contains(&dir.display().to_string()));
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o077, 0);
    assert!(!run(dir, &["--report"], b"y\n").status.success());
    assert_eq!(fs::read_to_string(&file).unwrap(), html);
}

#[test]
fn offline_is_default_and_missing_pair_config_fails() {
    let root = tempfile::tempdir().unwrap();
    let out = run(root.path(), &[], b"y\n");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("No matching commands"));
    assert!(!run(root.path(), &["--pair"], b"y\n").status.success());
    assert!(root.path().read_dir().unwrap().next().is_none());
}
