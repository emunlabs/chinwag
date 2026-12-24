use room_light::authority;

use authority::{Grant, IssuerId, Pin, Refusal::*, Snapshot, provision, refresh, validate};
use std::{env, fs, path::Path, process::Command};

const A: IssuerId = IssuerId([1; 32]);
const B: IssuerId = IssuerId([2; 32]);
const C: IssuerId = IssuerId([3; 32]);
const PINS: &[Pin] = &[
    Pin {
        issuer: A,
        min_epoch: 2,
    },
    Pin {
        issuer: B,
        min_epoch: 1,
    },
];
const UPDATE: Snapshot = Snapshot {
    issuer: A,
    epoch: 2,
    issued_at: 100,
    expires_at: 900,
};
const GRANT: Grant = Grant {
    issuer: A,
    epoch: 2,
    target: "unit-a",
    not_before: 100,
    expires_at: 500,
};

fn fixture() -> tempfile::TempDir {
    let d = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    provision(d.path(), GRANT.target, PINS).unwrap();
    d
}

#[test]
fn grant_requires_explicitly_enrolled_issuer_target_and_current_snapshot() {
    let d = fixture();
    let p = d.path();
    assert!(provision(p, "unit-b", PINS).is_err());
    assert_eq!(validate(p, GRANT, || Some(100)), Err(SnapshotRequired));
    let unknown = Snapshot {
        issuer: C,
        ..UPDATE
    };
    assert_eq!(refresh(p, unknown, || Some(100)), Err(UnknownIssuer));
    assert_eq!(
        refresh(p, Snapshot { epoch: 1, ..UPDATE }, || Some(100)),
        Err(EpochRollback)
    );
    refresh(p, UPDATE, || Some(100)).unwrap();
    for (grant, expected) in [
        (Grant { issuer: C, ..GRANT }, UnknownIssuer),
        (
            Grant {
                target: "unit-b",
                ..GRANT
            },
            WrongTarget,
        ),
        (Grant { epoch: 1, ..GRANT }, EpochRollback),
        (Grant { epoch: 3, ..GRANT }, SnapshotRequired),
        (
            Grant {
                not_before: 101,
                ..GRANT
            },
            NotYetValid,
        ),
    ] {
        assert_eq!(validate(p, grant, || Some(100)), Err(expected));
    }
    for expires_at in [99, 100, 701, u64::MAX] {
        let invalid = Grant {
            expires_at,
            ..GRANT
        };
        assert_eq!(validate(p, invalid, || Some(100)), Err(InvalidLifetime));
    }
    let longest = Grant {
        expires_at: 700,
        ..GRANT
    };
    validate(p, longest, || Some(100)).unwrap();
}

#[test]
fn snapshots_expire_locally_and_cannot_rewind() {
    let d = fixture();
    let p = d.path();
    let current = Snapshot {
        issued_at: 110,
        expires_at: 120,
        ..UPDATE
    };
    refresh(p, current, || Some(110)).unwrap();
    for older in [
        UPDATE,
        Snapshot {
            expires_at: 121,
            ..current
        },
        Snapshot {
            issued_at: 111,
            ..UPDATE
        },
        Snapshot {
            expires_at: 110,
            ..UPDATE
        },
    ] {
        assert_eq!(refresh(p, older, || Some(110)), Err(StaleSnapshot));
    }
    validate(p, GRANT, || Some(119)).unwrap();
    assert_eq!(validate(p, GRANT, || Some(120)), Err(StaleSnapshot));
    refresh(
        p,
        Snapshot {
            issued_at: 120,
            ..UPDATE
        },
        || Some(120),
    )
    .unwrap();
    let grant = Grant {
        not_before: 200,
        expires_at: 800,
        ..GRANT
    };
    validate(p, grant, || Some(719)).unwrap();
    assert_eq!(validate(p, grant, || Some(720)), Err(StaleSnapshot));
    assert_eq!(refresh(p, UPDATE, || Some(720)), Err(StaleSnapshot));
}

#[test]
fn issuer_and_time_floors_survive_process_restart() {
    let bumped = Grant {
        epoch: 3,
        expires_at: 600,
        ..GRANT
    };
    let independent = Grant {
        issuer: B,
        epoch: 1,
        ..bumped
    };
    if env::var_os("ROOM_LIGHT_AUTHORITY_CHILD").is_some() {
        let p = Path::new(".");
        assert_eq!(validate(p, GRANT, || Some(499)), Err(ClockRollback));
        assert_eq!(validate(p, GRANT, || Some(500)), Err(EpochRollback));
        assert_eq!(refresh(p, UPDATE, || Some(500)), Err(EpochRollback));
        validate(p, bumped, || Some(500)).unwrap();
        validate(p, independent, || Some(500)).unwrap();
        fs::write(p.join("child-ok"), []).unwrap();
        return;
    }
    let d = fixture();
    let p = d.path();
    assert_eq!(refresh(p, UPDATE, || None), Err(NoTrustedTime));
    refresh(p, UPDATE, || Some(100)).unwrap();
    refresh(
        p,
        Snapshot {
            issuer: B,
            epoch: 1,
            ..UPDATE
        },
        || Some(100),
    )
    .unwrap();
    refresh(p, Snapshot { epoch: 3, ..UPDATE }, || Some(100)).unwrap();
    let grant = Grant { epoch: 3, ..GRANT };
    assert_eq!(validate(p, grant, || None), Err(NoTrustedTime));
    validate(p, grant, || Some(499)).unwrap();
    assert_eq!(validate(p, grant, || Some(500)), Err(Expired));
    fs::write(p.join("authority/leftover.tmp"), b"partial").unwrap();
    assert!(
        Command::new(env::current_exe().unwrap())
            .args(["--exact", "issuer_and_time_floors_survive_process_restart"])
            .env("ROOM_LIGHT_AUTHORITY_CHILD", "1")
            .current_dir(p)
            .status()
            .unwrap()
            .success()
    );
    assert!(p.join("child-ok").exists());
}

#[test]
fn missing_truncated_and_individually_restored_files_stop_validation() {
    for name in ["state", "guard", "lock"] {
        let d = fixture();
        let p = d.path();
        let path = p.join("authority").join(name);
        let before = fs::read(&path).unwrap();
        refresh(p, UPDATE, || Some(100)).unwrap();
        if name != "lock" {
            fs::write(&path, before).unwrap();
            assert_eq!(validate(p, GRANT, || Some(100)), Err(StateUnavailable));
            fs::write(&path, b"{").unwrap();
            assert_eq!(refresh(p, UPDATE, || Some(100)), Err(StateUnavailable));
        }
        fs::remove_file(&path).unwrap();
        assert_eq!(validate(p, GRANT, || Some(100)), Err(StateUnavailable));
        assert!(!path.exists());
    }
}

#[test]
fn trusted_time_is_sampled_under_the_lock() {
    let d = fixture();
    let p = d.path();
    refresh(p, UPDATE, || {
        let file = fs::File::open(p.join("authority/lock")).unwrap();
        assert!(file.try_lock().is_err());
        Some(100)
    })
    .unwrap();
}
