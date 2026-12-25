// Copyright (c) 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
use chinwag_history_archive::{digest, run_cli};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    process::Command,
};

#[test]
fn acme_offline_pull_plan() {
    if std::env::var_os("ARCHIVE_TEST_CHILD").is_some() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_cli(
            &[
                "pull-plan".into(),
                "plan.json".into(),
                digest(&fs::read("plan.json").unwrap()),
            ],
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["bucket"], "acme-archive");
        assert_eq!(value["network"], "disabled_without_explicit_flag");
        return;
    }
    let tmp = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("archive-acme-{}", std::process::id()));
    fs::create_dir(&tmp).unwrap();
    let dir = tmp.join(".chinwag");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("archive-policy.toml");
    let cfg = r#"schema = 1
account_id = "1234567890abcdef1234567890abcdef"
bucket = "acme-archive"
credential_ref = "macos-keychain:acme-readonly"
"#;
    let sha = "a".repeat(64);
    let bytes=serde_json::to_vec(&serde_json::json!({
        "schema":1,"manifest":{"schema":1,"dataset_id":"acme","coordinator_chat_id":"demo","approved_events":{},
        "account_id":"1234567890abcdef1234567890abcdef","bucket":"acme-archive"},
        "credential_ref":"macos-keychain:acme-readonly",
        "jsonl":{"key":format!("datasets/acme/{sha}.jsonl"),"size_bytes":1,"sha256":sha},
        "parquet":{"key":format!("datasets/acme/{sha}.parquet"),"size_bytes":2,"sha256":"b".repeat(64)}
    })).unwrap();
    let plan = tmp.join("plan.json");
    fs::write(&plan, &bytes).unwrap();
    let mut args = vec![
        "pull-plan".into(),
        plan.display().to_string(),
        digest(&bytes),
        "--policy".into(),
        path.display().to_string(),
    ];
    let run = |a: &[String]| run_cli(a, &mut Vec::new(), &mut Vec::new());
    assert_eq!(run(&args), 2);
    fs::write(&path, cfg).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(run(&args), 0);
    let child = Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .env("HOME", &tmp)
        .env("ARCHIVE_TEST_CHILD", "1")
        .current_dir(&tmp)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stdout)
    );
    let original = args[2].clone();
    args[2] = "c".repeat(64);
    assert_eq!(run(&args), 2);
    args[2] = original;
    for bad in [
        cfg.replace("acme-archive", "other-bucket"),
        cfg.replace("acme-readonly", "other-service"),
        cfg.replace("1234", "5678"),
        format!("{cfg}extra=1"),
    ] {
        fs::write(&path, bad).unwrap();
        assert_eq!(run(&args), 2);
    }
    fs::write(&path, cfg).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(run(&args), 2);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.join("link");
    symlink(&path, &link).unwrap();
    args[4] = link.display().to_string();
    assert_eq!(run(&args), 2);
    args[4] = path.display().to_string();
    fs::create_dir(tmp.join(".git")).unwrap();
    assert_eq!(run(&args), 2);
    fs::remove_dir_all(tmp).unwrap();
}
