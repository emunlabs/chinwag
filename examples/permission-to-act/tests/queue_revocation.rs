//! Independent process race in the simulated profile. The observer directory
//! verifies only the test marker. Bundle verification is a separate operation.
use std::{path::Path, process::Command};

fn run(status: i32, dir: &Path, args: &[&str]) {
    let out = Command::new(env!("CARGO_BIN_EXE_room-light"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(status), "{args:?}: {out:?}");
}

#[test]
fn disconnected_grant_then_eight_successor_deliveries() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let exec = |code, argv: &[&str]| run(code, dir, argv);
    exec(0, &["v2-provision", "k", "unit-a"]);
    exec(0, &["pack", "k/builder", "1", "pkg"]);
    exec(0, &["v2-begin", "k/device", "c1"]);
    exec(0, &["v2-issue", "k/authority", "c1", "p1"]);
    exec(0, &["v2-sync", "k/device", "p1"]);
    exec(0, &["v2-disconnect", "k/device"]);
    exec(0, &["v2-queue", "k/approver", "unit-a", "pkg", "queued"]);
    exec(0, &["v2-revoke", "k/authority"]);
    exec(4, &["v2-drain", "k/device", "queued", "offline"]);
    exec(0, &["v2-begin", "k/device", "c2"]);
    exec(4, &["v2-sync", "k/device", "p1"]);
    exec(4, &["v2-drain", "k/device", "queued", "pending"]);
    exec(0, &["v2-issue", "k/authority", "c2", "p2"]);
    exec(0, &["v2-sync", "k/device", "p2"]);
    for name in ["old", "restarted"] {
        exec(2, &["v2-drain", "k/device", "queued", name]);
    }
    let trust = dir.join("k/trust");
    let old = chinwag_audit::authority::audit(&trust, &[&dir.join("old"), &dir.join("restarted")]);
    assert_eq!(old.json()["device_finding"], "REFUSED");
    for sub in ["received", "effects"] {
        assert_eq!(
            std::fs::read_dir(dir.join("k/device").join(sub))
                .unwrap()
                .count(),
            0
        );
    }
    exec(
        0,
        &["v2-approve", "k/successor", "unit-a", "pkg", "p2", "fresh"],
    );
    race(
        Path::new(env!("CARGO_BIN_EXE_room-light")),
        &dir.join("k/device"),
        &dir.join("fresh"),
        dir,
    );
    let paths: Vec<_> = (0..8).map(|i| dir.join(format!("report-{i}"))).collect();
    let reports: Vec<_> = paths.iter().map(|p| p.as_path()).collect();
    let result = chinwag_audit::authority::audit(&trust, &reports);
    assert_eq!(result.json()["device_finding"], "SIMULATED");
    assert_eq!(result.json()["retry_allowed"], false);
    assert_eq!(result.json()["physical_outcome"], "UNKNOWN");
    assert_eq!(result.json()["reports"]["simulated"], 1);
    // Byte-identical signed replays can collapse in the offline inventory.
    for report in reports {
        assert!(chinwag_audit::authority::audit(&trust, &[report]).provenance_verified());
    }
    // Verify room-light audit-json --authority matches chinwag_audit::authority::audit
    // byte for byte across REFUSED, SIMULATED, CONSUMED, and INVALID (mixed requests).
    let audit_cli = |expected_code: i32, files: &[&str], expected_json: &serde_json::Value| {
        let mut argv = vec!["audit-json", "--authority", "k/trust"];
        argv.extend_from_slice(files);
        let out = Command::new(env!("CARGO_BIN_EXE_room-light"))
            .current_dir(dir)
            .args(&argv)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(expected_code), "{argv:?}: {out:?}");
        assert!(out.stderr.is_empty(), "{argv:?}: {out:?}");
        assert_eq!(
            out.stdout,
            format!("{expected_json}\n").as_bytes(),
            "audit-json --authority diverged for {argv:?}"
        );
    };
    audit_cli(0, &["old", "restarted"], old.json());
    let report_names: Vec<String> = (0..8).map(|i| format!("report-{i}")).collect();
    let report_refs: Vec<&str> = report_names.iter().map(String::as_str).collect();
    audit_cli(0, &report_refs, result.json());
    let (replay_name, replay_only) = report_names
        .iter()
        .find_map(|name| {
            let audited = chinwag_audit::authority::audit(&trust, &[&dir.join(name)]);
            (audited.json()["device_finding"] == "CONSUMED").then_some((name.as_str(), audited))
        })
        .expect("7 of 8 race reports must be replay/CONSUMED");
    audit_cli(0, &[replay_name], replay_only.json());
    let mixed =
        chinwag_audit::authority::audit(&trust, &[&dir.join("old"), &dir.join(replay_name)]);
    assert_eq!(mixed.json()["device_finding"], "INVALID");
    audit_cli(4, &["old", replay_name], mixed.json());
}

fn race(
    bin: &std::path::Path,
    device: &std::path::Path,
    grant: &std::path::Path,
    temp: &std::path::Path,
) {
    use std::{fs, process::Command, sync::Barrier, thread};
    let gate = Barrier::new(8);
    let gate = &gate;
    let runs: Vec<_> = thread::scope(|s| {
        let mut hs = Vec::with_capacity(8);
        for i in 0..8u8 {
            hs.push(s.spawn(move || {
                let signed = temp.join(format!("report-{i}"));
                gate.wait();
                let out = Command::new(bin)
                    .arg("v2-drain")
                    .arg(device)
                    .arg(grant)
                    .arg(&signed)
                    .output()
                    .unwrap_or_else(|e| panic!("race spawn {i}: {e}"));
                (i, out.status.code(), out.stdout, out.stderr, signed)
            }));
        }
        hs.into_iter()
            .map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    });
    let (mut light, mut replay, mut bad) = (0usize, 0usize, 0usize);
    let mut diag = String::new();
    for (i, code, stdout, stderr, signed) in &runs {
        let text = String::from_utf8_lossy(stdout);
        let line = text.trim_end_matches(['\r', '\n']);
        let err = String::from_utf8_lossy(stderr);
        let len = fs::metadata(signed)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len());
        if len.unwrap_or(0) == 0 {
            bad += 1
        }
        match (*code, line) {
            (Some(0), "SIMULATED LIGHT 1") => light += 1,
            (Some(3), "REPLAY") => replay += 1,
            _ => {}
        }
        diag.push_str(&format!(
            "#{i} status={code:?} stdout={line:?} signed_len={len:?} stderr={err:?}\n"
        ));
    }
    let entries = |name: &str| {
        let p = device.join(name);
        fs::read_dir(&p)
            .unwrap_or_else(|e| panic!("race read {}: {e}\n{diag}", p.display()))
            .try_fold(0_usize, |count, entry| entry.map(|_| count + 1))
            .unwrap_or_else(|e| panic!("race entry {name}: {e}\n{diag}"))
    };
    let received = entries("received");
    let effects = entries("effects");
    if light != 1 || replay != 7 || bad != 0 || received != 1 || effects != 1 {
        panic!(
            "race fail light={light} replay={replay} signed_bad={bad} received={received} effects={effects}\n{diag}"
        );
    }
}
