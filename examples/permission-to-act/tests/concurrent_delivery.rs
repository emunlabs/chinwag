use std::path::Path;
use std::process::Command;
use std::sync::Barrier;
use std::thread;

fn run(root: &Path, args: &[&str]) -> (i32, String) {
    let result = Command::new(env!("CARGO_BIN_EXE_room-light"))
        .current_dir(root)
        .args(args)
        .output()
        .expect("start receiver");
    let code = result
        .status
        .code()
        .expect("process terminated unexpectedly");
    assert!(matches!(code, 0 | 3), "{args:?}: {result:?}");
    (
        code,
        String::from_utf8(result.stdout).unwrap().trim().into(),
    )
}

#[test]
fn concurrent_delivery_consumes_one_simulation_grant_once() {
    const N: usize = 16;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for args in [
        &["provision", "kit", "unit-a"][..],
        &["pack", "kit/builder", "1", "package"],
        &["approve", "kit/approver", "unit-a", "package", "request"],
    ] {
        assert_eq!(run(root, args).0, 0);
    }
    let start = &Barrier::new(N);
    let outcomes = thread::scope(|scope| {
        let workers: Vec<_> = (0..N)
            .map(|i| {
                scope.spawn(move || {
                    let receipt = format!("report-{i}");
                    start.wait();
                    let (code, decision) = run(root, &["apply", "kit/device", "request", &receipt]);
                    (receipt, code, decision)
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .collect::<Vec<_>>()
    });
    let mut accepted = 0;
    for (receipt, code, decision) in outcomes {
        match (code, decision.as_str()) {
            (0, "SIMULATED LIGHT 1") => accepted += 1,
            (3, "REPLAY") => (),
            _ => panic!("unexpected decision {code} {decision}"),
        }
        let (verified, text) = run(root, &["verify", "kit/auditor", "request", &receipt]);
        assert_eq!(verified, 0);
        assert!(text.starts_with(&format!("VERIFIED unit-a · {decision} · SHA256 ")));
    }
    assert_eq!(accepted, 1);
    assert_eq!(
        std::fs::read_dir(root.join("kit/device/received"))
            .unwrap()
            .count(),
        1
    );
    println!(
        "{N} submissions | {accepted} simulated acceptance | {} replays | {N} verified reports",
        N - accepted
    );
}
