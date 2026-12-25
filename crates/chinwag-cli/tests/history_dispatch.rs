#![cfg(target_os = "macos")]
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, process::Command};
fn run_in(home: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_chinwag"))
        .env("HOME", home)
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn actual_history_dispatch_is_bounded_approved_immutable_and_isolated() {
    // macOS may expose TMPDIR through /var -> /private/var. Use the real
    // parent for the positive fixture and test explicit aliases below.
    let parent = std::env::temp_dir().canonicalize().unwrap();
    let temp = tempfile::tempdir_in(parent).unwrap();
    let root = temp.path().join("dataset");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let source = temp.path().join("events.jsonl");
    let manifest = temp.path().join("manifest.json");
    let event = json!({"id":"e1","chat_id":"chat-1","timestamp_utc":"2026-11-10T23:00:00Z","role":"assistant","channel":"final","text":"signed probe remains UNKNOWN","evidence":["public-receipt:1"],"supersedes":null});
    fs::write(&source, format!("{event}\n")).unwrap();
    let policy_home = temp.path().join("policy-home");
    let policy_dir = policy_home.join(".chinwag");
    fs::create_dir_all(&policy_dir).unwrap();
    fs::set_permissions(&policy_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let policy_file = policy_dir.join("archive-policy.toml");
    fs::write(
        &policy_file,
        "schema = 1\naccount_id = \"0123456789abcdef0123456789abcdef\"\nbucket = \"acme-coordinator-history\"\ncredential_ref = \"macos-keychain:acme-readonly\"\n",
    )
    .unwrap();
    fs::set_permissions(&policy_file, fs::Permissions::from_mode(0o600)).unwrap();
    let run = |args: &[&str]| run_in(&policy_home, args);
    let inspected = run(&["history", "inspect", source.to_str().unwrap()]);
    assert!(
        inspected.status.success(),
        "{}",
        String::from_utf8_lossy(&inspected.stderr)
    );
    let inspect: Value = serde_json::from_slice(&inspected.stdout).unwrap();
    let hash = inspect["events"][0]["sha256"].as_str().unwrap();
    let mut m = json!({"schema":1,"dataset_id":"dataset-1","bucket":"acme-coordinator-history","account_id":"0123456789abcdef0123456789abcdef","coordinator_chat_id":"chat-1","approved_events":{"e1":hash}});
    let save = |m: &Value| fs::write(&manifest, m.to_string()).unwrap();
    save(&m);
    let call = || {
        run(&[
            "history",
            "ingest",
            manifest.to_str().unwrap(),
            source.to_str().unwrap(),
            root.to_str().unwrap(),
        ])
    };
    m["bucket"] = json!("acme-other-bucket");
    save(&m);
    assert!(!call().status.success());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    m["bucket"] = json!("acme-coordinator-history");
    m["coordinator_chat_id"] = json!("other-seat");
    save(&m);
    assert!(!call().status.success());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    m["coordinator_chat_id"] = json!("chat-1");
    save(&m);
    let ingest = call();
    assert!(
        ingest.status.success(),
        "{}",
        String::from_utf8_lossy(&ingest.stderr)
    );
    assert!(!call().status.success());
    let search = run(&["history", "search", root.to_str().unwrap(), "UNKNOWN", "1"]);
    assert!(
        search.status.success(),
        "{}",
        String::from_utf8_lossy(&search.stderr)
    );
    assert!(String::from_utf8_lossy(&search.stdout).contains("e1"));
    assert!(
        !run(&["history", "search", root.to_str().unwrap(), "UNKNOWN", "21"])
            .status
            .success()
    );
    let injection = run(&[
        "history",
        "search",
        root.to_str().unwrap(),
        "');ATTACH 'elsewhere';--",
        "1",
    ]);
    assert!(injection.status.success());
    assert!(!String::from_utf8_lossy(&injection.stdout).contains("e1"));
    let read = run(&["history", "read-event", root.to_str().unwrap(), "e1"]);
    assert!(read.status.success());
    assert!(String::from_utf8_lossy(&read.stdout).contains("UNKNOWN"));
    let evidence = run(&["history", "get-evidence", root.to_str().unwrap(), "e1"]);
    assert!(evidence.status.success());
    assert!(String::from_utf8_lossy(&evidence.stdout).contains("public-receipt:1"));
    for role in ["system", "developer", "tool"] {
        let mut bad = event.clone();
        bad["role"] = json!(role);
        fs::write(&source, bad.to_string()).unwrap();
        assert!(
            !run(&["history", "inspect", source.to_str().unwrap()])
                .status
                .success()
        );
    }
    let mut bad = event.clone();
    bad["channel"] = json!("analysis");
    fs::write(&source, bad.to_string()).unwrap();
    assert!(
        !run(&["history", "inspect", source.to_str().unwrap()])
            .status
            .success()
    );
    // A rejection must be attributable to the symlink, not the invalid event.
    fs::write(&source, format!("{event}\n")).unwrap();
    assert!(
        run(&["history", "inspect", source.to_str().unwrap()])
            .status
            .success()
    );
    let linked = temp.path().join("linked.jsonl");
    std::os::unix::fs::symlink(&source, &linked).unwrap();
    let refused = run(&["history", "inspect", linked.to_str().unwrap()]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("namespace leaf"));
    fs::write(&source, format!("{event}\n{event}\n")).unwrap();
    assert!(
        !run(&["history", "inspect", source.to_str().unwrap()])
            .status
            .success()
    );
    fs::write(&source, format!("{event}\n")).unwrap();
    assert!(
        run(&["history", "inspect", source.to_str().unwrap()])
            .status
            .success()
    );
    let ancestor = temp.path().join("redirect-parent");
    std::os::unix::fs::symlink(temp.path(), &ancestor).unwrap();
    let alias = ancestor.join("events.jsonl");
    let refused = run(&["history", "inspect", alias.to_str().unwrap()]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("ancestor"));
    let alias = ancestor.join("dataset");
    let refused = run(&["history", "read-event", alias.to_str().unwrap(), "e1"]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("ancestor"));
    let fifo = temp.path().join("input-fifo");
    assert!(
        Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_chinwag"))
        .args(["history", "inspect", fifo.to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("FIFO inspection blocked");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let object = fs::read_dir(root.join("objects"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().unwrap() == "parquet")
        .unwrap();
    fs::write(object, b"tampered").unwrap();
    assert!(
        !run(&["history", "read-event", root.to_str().unwrap(), "e1"])
            .status
            .success()
    );
}
