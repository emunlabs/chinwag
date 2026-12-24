use room_light::release;

use ml_dsa::{Generate, MlDsa65, Signature, Signer, SigningKey};
use release::{Approval, Denial::*, ReleasePolicy, Reviewer, SYNTHETIC_SOURCE, review_message};
use sha2::{Digest, Sha256};

const FIXTURE: &[u8] = b"synthetic lamp fixture\0v1\n";
type Key = SigningKey<MlDsa65>;

fn sign(key: &Key, id: &str, bytes: &[u8]) -> Vec<u8> {
    let message = review_message(id, &Sha256::digest(bytes).into()).unwrap();
    let sig: Signature<MlDsa65> = key.try_sign(message.as_bytes()).unwrap();
    sig.encode().to_vec()
}

fn exercise(test: impl FnOnce(ReleasePolicy<'_>, [Approval<'_>; 2], &Key)) {
    let (a, b) = (Key::generate(), Key::generate());
    let policy = ReleasePolicy {
        fixture_sha256: Sha256::digest(FIXTURE).into(),
        reviewers: [
            Reviewer {
                id: "alice",
                key: a.as_ref(),
            },
            Reviewer {
                id: "bob",
                key: b.as_ref(),
            },
        ],
    };
    let votes = [
        Approval {
            reviewer: "alice",
            signature: &sign(&a, "alice", FIXTURE),
        },
        Approval {
            reviewer: "bob",
            signature: &sign(&b, "bob", FIXTURE),
        },
    ];
    test(policy, votes, &a);
}

#[test]
fn accepts_both_orders_and_returns_the_exact_input() {
    exercise(|policy, mut votes, _| {
        let input = FIXTURE.to_vec();
        for _ in 0..2 {
            let checked = policy.verify(SYNTHETIC_SOURCE, &input, &votes).unwrap();
            assert!(std::ptr::eq(checked, input.as_slice()));
            votes.reverse();
        }
    });
}

#[test]
fn rejects_unknown_source_and_changed_bytes_even_after_repinning() {
    exercise(|mut policy, votes, _| {
        for source in ["", "unknown", "room-light/synthetic-fixture/v2"] {
            assert_eq!(
                policy.verify(source, FIXTURE, &votes),
                Err(UnknownProvenance)
            );
        }
        let mut changed = FIXTURE.to_vec();
        changed[0] ^= 1;
        assert_eq!(
            policy.verify(SYNTHETIC_SOURCE, &changed, &votes),
            Err(ArtifactMismatch)
        );
        policy.fixture_sha256 = Sha256::digest(&changed).into();
        assert_eq!(
            policy.verify(SYNTHETIC_SOURCE, &changed, &votes),
            Err(InvalidSignature)
        );
    });
}

#[test]
fn requires_exactly_one_vote_per_pinned_identity() {
    exercise(|policy, [a, b], _| {
        let missing = Err(MissingOrUnexpectedReviewer);
        let check = |v: &[Approval<'_>]| policy.verify(SYNTHETIC_SOURCE, FIXTURE, v);
        assert_eq!(check(&[]), missing);
        assert_eq!(check(&[a]), missing);
        assert_eq!(check(&[a, a]), missing);
        assert_eq!(
            check(&[
                a,
                Approval {
                    reviewer: "eve",
                    ..b
                }
            ]),
            missing
        );
        assert_eq!(check(&[a, b, a]), missing);
    });
}

#[test]
fn a_valid_first_vote_cannot_mask_a_corrupted_second_vote() {
    exercise(|policy, [a, b], _| {
        let mut raw = b.signature.to_vec();
        raw[0] ^= 1;
        let altered = Approval {
            signature: &raw,
            ..b
        };
        assert_eq!(
            policy.verify(SYNTHETIC_SOURCE, FIXTURE, &[a, altered]),
            Err(InvalidSignature)
        );
    });
}

#[test]
fn rejects_duplicate_pins_and_key_aliases() {
    exercise(|mut policy, votes, _| {
        policy.reviewers[1].id = "alice";
        assert_eq!(
            policy.verify(SYNTHETIC_SOURCE, FIXTURE, &votes),
            Err(InvalidPins)
        );
        policy.reviewers[1].id = "bob";
        policy.reviewers[1].key = policy.reviewers[0].key;
        assert_eq!(
            policy.verify(SYNTHETIC_SOURCE, FIXTURE, &votes),
            Err(InvalidPins)
        );
        assert_eq!(
            review_message("alice\nbob", &policy.fixture_sha256),
            Err(InvalidPins)
        );
    });
}

#[test]
fn rejects_wrong_key_wrong_signed_identity_and_malformed_signature() {
    exercise(|policy, [_, b], alice| {
        for raw in [
            sign(&Key::generate(), "alice", FIXTURE),
            sign(alice, "bob", FIXTURE),
            vec![0; 3],
        ] {
            let votes = [
                Approval {
                    reviewer: "alice",
                    signature: &raw,
                },
                b,
            ];
            assert_eq!(
                policy.verify(SYNTHETIC_SOURCE, FIXTURE, &votes),
                Err(InvalidSignature)
            );
        }
    });
}
