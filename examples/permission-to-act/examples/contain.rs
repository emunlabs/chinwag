//! Deterministic policy rehearsal with throwaway reviewers and synthetic time.
use ml_dsa::{Generate, MlDsa65, Signature, Signer, SigningKey};
use room_light::{
    authority::{self, Grant, IssuerId, Pin, Refusal, Snapshot},
    lease::{Controller, Error},
    release::{Approval, ReleasePolicy, Reviewer, SYNTHETIC_SOURCE, review_message},
};
use sha2::{Digest, Sha256};

fn main() {
    let dir = tempfile::tempdir().expect("private test directory");
    let root = dir.path();
    let target = "unit-a";
    let artifact = b"simulate one flash";
    let digest = Sha256::digest(artifact).into();
    let keys = [SigningKey::<MlDsa65>::generate(), SigningKey::generate()];
    let reviewers = ["build", "operations"];
    let policy = ReleasePolicy {
        fixture_sha256: digest,
        reviewers: std::array::from_fn(|i| Reviewer {
            id: reviewers[i],
            key: keys[i].as_ref(),
        }),
    };
    let signatures = reviewers
        .iter()
        .zip(&keys)
        .map(|(id, key)| {
            let sig: Signature<MlDsa65> = key
                .try_sign(review_message(id, &digest).unwrap().as_bytes())
                .unwrap();
            sig.encode()
        })
        .collect::<Vec<_>>();
    let votes: [_; 2] = std::array::from_fn(|i| Approval {
        reviewer: reviewers[i],
        signature: &signatures[i],
    });
    let checked = policy.verify(SYNTHETIC_SOURCE, artifact, &votes).unwrap();
    assert!(policy.verify(SYNTHETIC_SOURCE, b"changed", &votes).is_err());
    println!("REVIEWED  two fixture keys approved the exact bytes");

    // The authority adapter expects pre-authenticated facts. These are fixtures.
    let issuer = IssuerId([1; 32]);
    let grant = Grant {
        issuer,
        target,
        epoch: 1,
        not_before: 100,
        expires_at: 400,
    };
    let snapshot = Snapshot {
        issuer,
        epoch: 1,
        issued_at: 100,
        expires_at: 400,
    };
    authority::provision(
        root,
        target,
        &[Pin {
            issuer,
            min_epoch: 1,
        }],
    )
    .unwrap();
    authority::refresh(root, snapshot, || Some(100)).unwrap();
    let mut controller = Controller::new(target).unwrap();
    let worker = controller.acquire(1, digest, 0, 30).unwrap();
    authority::validate(root, grant, || Some(101)).unwrap();
    controller
        .dispatch(&worker, target, Sha256::digest(checked).into(), 1)
        .unwrap();
    println!("SIMULATED  worker 1 admitted once");

    authority::refresh(
        root,
        Snapshot {
            epoch: 2,
            issued_at: 102,
            ..snapshot
        },
        || Some(102),
    )
    .unwrap();
    assert_eq!(
        authority::validate(root, grant, || Some(103)),
        Err(Refusal::EpochRollback)
    );
    controller.stop(&worker).unwrap();
    assert_eq!(
        controller.acquire(2, digest, 31, 30).unwrap_err(),
        Error::Busy
    );
    println!("REVOKED  old grant refused even before its expiry");
    println!("HOLD  no handoff on timeout or missing acknowledgement");
    // Simulate a separate observer establishing that the old worker is idle.
    controller.observe_quiescence(&worker).unwrap();
    let replacement = controller.acquire(2, digest, 32, 30).unwrap();
    assert_eq!(controller.check(&worker, 33), Err(Error::Stale));
    assert_eq!(
        authority::validate(root, grant, || Some(104)),
        Err(Refusal::EpochRollback)
    );
    controller.stop(&replacement).unwrap();
    println!("IDLE  replacement reserved after observation, no automatic retry");
}

#[test]
fn review_revoke_drain_and_hold() {
    main();
}
