//! Compiled only into the test harness. Real subprocess exits around a simulated
//! observation, never around USB or Pi operations. No production crash switch.
use super::*;
const CHILD: &str = "ROOM_LIGHT_TEST_PHASE";

pub(super) fn observe_simulation(dir: &Path) -> Result<()> {
    let Ok(phase) = env::var(CHILD) else {
        return Ok(());
    };
    if phase == "before" {
        std::process::exit(75);
    }
    let mut observer = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(dir.join("effects"))?;
    observer.write_all(b"X")?;
    observer.sync_all()?;
    if phase == "after" {
        std::process::exit(75);
    }
    Ok(())
}

// Keep the helper inside the same test. Every child starts with a fresh address space.
#[test]
fn spent_does_not_mean_acted() -> Result<()> {
    if let Ok(phase) = env::var(CHILD) {
        let out = match phase.as_str() {
            "before" | "after" => "first",
            "replay" => "retry",
            "corrupt" => "held",
            _ => return Err("bad test phase".into()),
        };
        let code = apply(
            Path::new("kit/device"),
            Path::new("request"),
            Path::new(out),
            Output::Sim,
        )?;
        std::process::exit(i32::from(code));
    }
    for (phase, expected) in [("before", 0), ("after", 1)] {
        let tmp = tempfile::tempdir()?;
        let d = tmp.path();
        let path = |p: &str| d.join(p);
        provision(&path("kit"), "unit-a")?;
        let args: Vec<String> = [
            "pack".into(),
            path("kit/builder").display().to_string(),
            "1".into(),
            path("pkg").display().to_string(),
        ]
        .into();
        run(&args)?;
        approve(
            "approve",
            &path("kit/approver"),
            "unit-a",
            &path("pkg"),
            &path("request"),
        )?;
        let child = |mode: &str, expected_code| -> Result<()> {
            let output = Command::new(env::current_exe()?)
                .current_dir(d)
                .args(["--exact", "field::interruption::spent_does_not_mean_acted"])
                .env(CHILD, mode)
                .output()?;
            assert_eq!(
                output.status.code(),
                Some(expected_code),
                "{mode}: {output:?}"
            );
            Ok(())
        };
        let verify = |report: &str| {
            run(&[
                "verify".into(),
                path("kit/auditor").display().to_string(),
                path("request").display().to_string(),
                path(report).display().to_string(),
            ])
        };
        let count = || -> Result<u64> {
            let p = path("kit/device/effects");
            Ok(if p.try_exists()? {
                p.metadata()?.len()
            } else {
                0
            })
        };
        child(phase, 75)?;
        assert_eq!(path("first").metadata()?.len(), 0);
        assert!(verify("first").is_err());
        assert_eq!(count()?, expected);
        child("replay", 3)?;
        assert_eq!(verify("retry")?, 0);
        let r: Signed<Report> = serde_json::from_slice(&read(&path("retry"))?)?;
        assert_eq!(r.data.decision, "REPLAY");
        assert_eq!(count()?, expected);
        // A malformed claim record must never be cleared or treated as a fresh claim.
        let marker = fs::read_dir(path("kit/device/received"))?
            .next()
            .ok_or("missing claim")??
            .path();
        fs::write(&marker, b"torn")?;
        child("corrupt", 4)?;
        assert_eq!(verify("held")?, 0);
        let held: Signed<Report> = serde_json::from_slice(&read(&path("held"))?)?;
        assert_eq!(held.data.decision, "HELD CHECK STORAGE OR PINS");
        assert_eq!(fs::read(marker)?, b"torn");
        assert_eq!(count()?, expected);
        println!(
            "exit {phase} effect | receipt missing | REPLAY verified | observer {expected} | damaged journal held"
        );
    }
    Ok(())
}
