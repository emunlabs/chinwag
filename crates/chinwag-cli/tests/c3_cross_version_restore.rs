// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0
#![cfg(target_os = "macos")]
#![forbid(unsafe_code)]

//! CHWG-PQC-01 Check C3: objects written before the PQC upgrade stay readable beside new ones.
//!
//! Every historical input is a committed fixture produced by baseline `3020a812`, never a
//! lookalike sealed by current code. All keys here are synthetic test keys.
//!
//! `chinwag-ci` exposes no public constructor for a seeded legacy key, so this file only
//! authenticates the baseline `CHWGCE01` blobs. Decrypting them for both destinations is proved
//! by `envelope::tests::c3_baseline_3020a812_chwgce01_opens_for_both_destinations`.

use bls12_381::Scalar;
use chinwag_acu::pqc_track_a::{
    AcuObjectLifecycleStore, AcuProfileTransitionGuard, AcuTrackAProfile,
    AllowedSignersPqcAcuRegistry, PolicyEvolutionKind, evolve_emergency_lock, evolve_revocation,
    evolve_seat_insertion, evolve_threshold_escalation, evolve_warm_fork,
};
use chinwag_acu::{
    CoalitionInsertionRowShare, DEFAULT_CISO_ACU_ID, SeatSecretKey, WarmForkRequest,
    acu_partial_decrypt_at_epoch,
};
use chinwag_ci::envelope::{
    ClaimedProvenance, Destination, KemSuite, KeyPins, authenticate, parse_storage_blob,
};
use chinwag_ci::pqc_v2::{
    KeyPinsV2, SealedCwcardV2, SealedEnvelopeV2, acu_release_gate_chwgce02, authenticate_chwgce02,
    open_chwgce02, seal_chwgce02, seal_cwcard02, verify_and_open_cwcard02,
};
use chinwag_pqc::kem::{HpkeKemSuite, KemSeed};
use chinwag_pqc::mldsa::MlDsa65Seed;
use chinwag_seed::vault::{Binding, Recipient, Slot, open, seal};
use rand_core::OsRng;
use sha2::{Digest, Sha256};

const EMUNVLT1: &str = include_str!("fixtures/c3/emunvlt1-hpke013-golden.hex");
const CHWGCE01_X25519: &[u8] =
    include_bytes!("../../chinwag-ci/tests/fixtures/baseline-3020a812-chwgce01-x25519.bin");
const CHWGCE01_X25519_PINS: &[u8] =
    include_bytes!("../../chinwag-ci/tests/fixtures/baseline-3020a812-chwgce01-x25519.pins.json");
const CHWGCE01_XWING: &[u8] =
    include_bytes!("../../chinwag-ci/tests/fixtures/baseline-3020a812-chwgce01-xwing.bin");
const CHWGCE01_XWING_PINS: &[u8] =
    include_bytes!("../../chinwag-ci/tests/fixtures/baseline-3020a812-chwgce01-xwing.pins.json");
const ACU_EPOCH_1: &[u8] =
    include_bytes!("../../chinwag-acu/tests/fixtures/baseline-3020a812-ep1.bin");

const ACU_EPOCH_1_SHA256: &str = "289bcba759ef028f8fb9b5965a7fa0840f265544556d60bf5ed9a1f7674688d4";
const ACU_IMMUTABLE_BLAKE3: &str =
    "baed2bb50c08aa6a1784e7e050fb3847b85572cd4dc0913ee849ed3e4043cf3a";
const ACU_PLAINTEXT: &[u8] = br#"{"ticket":"CHWG-PQC-01","check":18,"producer":"3020a812bfac1a8dbd1b076b0d4cf620a5172033","secret":"baseline-3020a812-epoch1-continuity-fixture"}"#;

fn key32(hex_text: &str) -> [u8; 32] {
    hex::decode(hex_text).unwrap().try_into().unwrap()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[test]
fn emunvlt1_golden_and_new_emunvlt2_restore_through_one_reader() {
    let binding = Binding::public_chinwag(&"a".repeat(40)).unwrap();
    let old = hex::decode(EMUNVLT1.trim()).unwrap();
    assert_eq!(&old[..8], b"EMUNVLT1");
    let old_demo = key32("6a2fa22422d426decc56b7d2f716988f03594e0561aaac56ca3155d0caba1c84");
    let old_org = key32("d63a8d0582690d85434c47d8110fc68d75cf596908076ec048e6044cba477e76");
    let expected = b"CHWG-PQC-01 C3 real hpke 0.13.0 EMUNVLT1 dual-recipient golden fixture";

    let new_demo = Recipient::from_seed([0xD1; 32]);
    let new_org = Recipient::from_seed([0xD2; 32]);
    let new = seal(&binding, expected, &new_demo.public, &new_org.public).unwrap();
    assert_eq!(&new[..8], b"EMUNVLT2");
    assert_eq!(u16::from_le_bytes([new[12], new[13]]), 0x647a);

    for (slot, old_key, new_key) in [
        (Slot::Demo, &old_demo, new_demo.secret_bytes()),
        (Slot::Organization, &old_org, new_org.secret_bytes()),
    ] {
        assert_eq!(open(&binding, slot, old_key, &old).unwrap(), expected);
        assert_eq!(open(&binding, slot, new_key, &new).unwrap(), expected);
        assert!(open(&binding, slot, new_key, &old).is_err());
        assert!(open(&binding, slot, old_key, &new).is_err());
    }
    assert!(open(&binding, Slot::Demo, &old_org, &old).is_err());

    // The version tag is authenticated, so relabelling cannot move a capsule between readers.
    let mut relabelled_old = old;
    relabelled_old[7] = b'2';
    assert!(open(&binding, Slot::Demo, &old_demo, &relabelled_old).is_err());
    let mut relabelled_new = new;
    relabelled_new[7] = b'1';
    assert!(
        open(
            &binding,
            Slot::Demo,
            new_demo.secret_bytes(),
            &relabelled_new
        )
        .is_err()
    );
}

fn baseline_claims() -> ClaimedProvenance {
    ClaimedProvenance {
        admission_sha256: [1; 32],
        repository: "example/ci-test".into(),
        repository_id: 42,
        source_commit: [2; 20],
        workflow_ref: "example/ci-test/.github/workflows/ci.yml@refs/heads/proof".into(),
        workflow_commit: [3; 20],
        run_id: 100,
        run_attempt: 1,
        initiating_instance: "WORKHORSE#test-instance-1234".into(),
        intent_digest: [4; 32],
        command_profile_sha256: [5; 32],
        delivery_profile_sha256: [6; 32],
        policy_sha256: [7; 32],
        policy_epoch: 1,
    }
}

#[test]
fn baseline_chwgce01_authenticates_beside_chwgce02_and_cwcard02() {
    let claims = baseline_claims();
    let runner = iroh::SecretKey::from_bytes(&[0xC1; 32]).public();
    for (blob, pins, suite) in [
        (
            CHWGCE01_X25519,
            CHWGCE01_X25519_PINS,
            KemSuite::X25519Legacy,
        ),
        (
            CHWGCE01_XWING,
            CHWGCE01_XWING_PINS,
            KemSuite::X25519MlKem768,
        ),
    ] {
        assert_eq!(&blob[..8], b"CHWGCE01");
        let pins: KeyPins = serde_json::from_slice(pins).unwrap();
        let sealed = parse_storage_blob(blob).unwrap();
        let auth = authenticate(
            &sealed.manifest,
            &sealed.ciphertext,
            &claims,
            &pins,
            runner.as_bytes(),
        )
        .unwrap();
        assert!(auth.suite().unwrap() == suite);
        assert_eq!(auth.complete_storage_blob().unwrap(), blob);

        let mut tampered = sealed.ciphertext.clone();
        tampered[0] ^= 1;
        assert!(
            authenticate(
                &sealed.manifest,
                &tampered,
                &claims,
                &pins,
                runner.as_bytes()
            )
            .is_err()
        );
        assert!(SealedEnvelopeV2::from_blob(blob).is_err());
        assert!(SealedCwcardV2::from_blob(blob).is_err());
    }

    let signer = MlDsa65Seed::from_bytes([0x61; 32]).unwrap();
    let rogue = MlDsa65Seed::from_bytes([0x62; 32]).unwrap();
    let plaintext = b"new CI artifact written after the upgrade";
    for suite in [HpkeKemSuite::XWing, HpkeKemSuite::MlKem768] {
        let key = |tag: u8| KemSeed::from_bytes(suite, [tag; 32]).unwrap();
        let (acu, recipient, archive) = (key(0x71), key(0x72), key(0x73));
        let (recipient_response, archive_response) = (key(0x74), key(0x75));
        let blob = seal_chwgce02(
            &signer,
            claims.clone(),
            &acu.public_key(),
            &recipient.public_key(),
            &archive.public_key(),
            &recipient_response.public_key(),
            &archive_response.public_key(),
            plaintext,
        )
        .unwrap()
        .to_blob()
        .unwrap();
        assert_eq!(&blob[..8], b"CHWGCE02");
        assert!(parse_storage_blob(&blob).is_err());

        let pin = |seed: &KemSeed| sha256(seed.public_key().as_bytes());
        let pins = KeyPinsV2 {
            kem_id: suite.kem_id(),
            acu_gate_pk_sha256: pin(&acu),
            recipient_psk_pk_sha256: pin(&recipient),
            archive_psk_pk_sha256: pin(&archive),
            recipient_response_pk_sha256: pin(&recipient_response),
            archive_response_pk_sha256: pin(&archive_response),
        };
        let sealed = SealedEnvelopeV2::from_blob(&blob).unwrap();
        assert!(authenticate_chwgce02(&sealed, &claims, &pins, &rogue.verifying_key()).is_err());
        let auth = authenticate_chwgce02(&sealed, &claims, &pins, &signer.verifying_key()).unwrap();
        for (role, party, response) in [
            (Destination::Recipient, &recipient, &recipient_response),
            (Destination::Archive, &archive, &archive_response),
        ] {
            let request = [0x21; 32];
            let gate = acu_release_gate_chwgce02(
                &auth,
                &acu,
                &response.public_key(),
                role,
                &request,
                None,
            )
            .unwrap();
            let opened = open_chwgce02(&auth, role, party, response, &request, &gate).unwrap();
            assert_eq!(opened.as_slice(), plaintext);
        }

        let card = seal_cwcard02(
            &signer,
            "ALISTAIR",
            &recipient.public_key(),
            claims.clone(),
            1_798_000_000,
            plaintext,
        )
        .unwrap()
        .to_blob()
        .unwrap();
        assert_eq!(&card[..8], b"CWCARD02");
        let card = SealedCwcardV2::from_blob(&card).unwrap();
        let read = |verifier: &MlDsa65Seed| {
            verify_and_open_cwcard02(
                &card,
                "ALISTAIR",
                &claims,
                &verifier.verifying_key(),
                &recipient,
                None,
            )
        };
        assert_eq!(read(&signer).unwrap().as_slice(), plaintext);
        assert!(read(&rogue).is_err());
    }
}

#[test]
fn baseline_acu_epoch_1_evolves_to_epoch_6_with_unchanged_immutable_digest() {
    let mut rng = OsRng;
    assert_eq!(hex::encode(sha256(ACU_EPOCH_1)), ACU_EPOCH_1_SHA256);

    let seat = |id: &str, scalar: u64, pq: u8| {
        SeatSecretKey::from_scalar_and_pq_seed(id, Scalar::from(scalar), [pq; 32]).unwrap()
    };
    let (sk_acu, pk_acu) = seat(DEFAULT_CISO_ACU_ID, 0x1001, 0xA0);
    let (sk_a, pk_a) = seat("branch:alpha", 0x1002, 0xA1);
    let (sk_b, pk_b) = seat("branch:beta", 0x1003, 0xA2);
    let (sk_c, pk_c) = seat("branch:gamma", 0x1004, 0xA3);
    let (_sk_d, pk_d) = seat("branch:delta", 0x1005, 0xA4);
    let operator = MlDsa65Seed::from_bytes([0x10; 32]).unwrap();

    let mut registry = AllowedSignersPqcAcuRegistry::new();
    for (tag, public) in [
        (0x10, &pk_acu),
        (0x11, &pk_a),
        (0x12, &pk_b),
        (0x13, &pk_c),
        (0x14, &pk_d),
    ] {
        let signer = MlDsa65Seed::from_bytes([tag; 32]).unwrap();
        registry
            .register_seat(
                public.seat_id.clone(),
                signer.verifying_key(),
                public.clone(),
                None,
            )
            .unwrap();
    }
    let keys = registry.active_acu_keys();

    let guard = AcuProfileTransitionGuard::new(AcuTrackAProfile::TrackAStrictPqc, 1).unwrap();
    let mut store = AcuObjectLifecycleStore::adopt_preexisting_object(
        ACU_EPOCH_1.to_vec(),
        guard,
        DEFAULT_CISO_ACU_ID,
        &operator,
    )
    .unwrap();

    let ep1 = store.payload().unwrap();
    let share = |row: usize, sk: &SeatSecretKey| {
        acu_partial_decrypt_at_epoch(&ep1.acu_ciphertext.rows[row], sk, 1)
    };
    assert_eq!(
        ep1.decrypt_with_local_key(&[share(0, &sk_a), share(2, &sk_acu)], &sk_a, &keys)
            .unwrap(),
        ACU_PLAINTEXT
    );

    for epoch in 1..=6u64 {
        if epoch > 1 {
            let kind = match epoch {
                2 => PolicyEvolutionKind::SeatInsertion,
                3 => PolicyEvolutionKind::WarmForkSibling,
                4 => PolicyEvolutionKind::ThresholdEscalation,
                5 => PolicyEvolutionKind::SeatRevocation,
                _ => PolicyEvolutionKind::EmergencyLock,
            };
            let lease = store.acquire_writer_lease(DEFAULT_CISO_ACU_ID).unwrap();
            let version = store
                .apply_evolution(
                    &lease,
                    &format!("c3-to-epoch-{epoch}"),
                    &format!("c3-params-{epoch}"),
                    kind,
                    &operator,
                    |p, _| {
                        match epoch {
                            2 => {
                                let row = p.acu_ciphertext.rows[0].matrix_row.clone();
                                let shares = [
                                    CoalitionInsertionRowShare::issue_for_row(
                                        &p.acu_ciphertext,
                                        0,
                                        &sk_a,
                                    )?,
                                    CoalitionInsertionRowShare::issue_for_row(
                                        &p.acu_ciphertext,
                                        2,
                                        &sk_acu,
                                    )?,
                                ];
                                evolve_seat_insertion(
                                    &mut p.acu_ciphertext,
                                    &sk_acu,
                                    "branch:gamma",
                                    row,
                                    &shares,
                                    &keys,
                                    &mut rng,
                                )?;
                                let pq = p.decapsulate_pq_shares_for_seat(&sk_a)?;
                                let pq_row =
                                    p.pq_header.as_ref().unwrap().rows[0].matrix_row.clone();
                                p.insert_authorized_pq_seat(
                                    "branch:gamma",
                                    pq_row,
                                    &pq,
                                    &keys,
                                    &mut rng,
                                )?;
                            }
                            3 => {
                                let fork = WarmForkRequest::create(
                                    &p.acu_ciphertext,
                                    1,
                                    &sk_b,
                                    &pk_d,
                                    &mut rng,
                                )?;
                                evolve_warm_fork(&mut p.acu_ciphertext, &sk_acu, &fork, &keys)?;
                                p.attach_pq_sibling_capsule(&sk_b, &pk_d, &mut rng)?;
                            }
                            4 => evolve_threshold_escalation(
                                &mut p.acu_ciphertext,
                                &sk_acu,
                                &[0, 1, 3, 4],
                                1,
                                &keys,
                                &mut rng,
                            )?,
                            5 => {
                                let revoked = ["branch:alpha", "branch:delta"];
                                evolve_revocation(
                                    &mut p.acu_ciphertext,
                                    &sk_acu,
                                    &revoked,
                                    &keys,
                                    &mut rng,
                                )?;
                                p.prune_revoked_pq_capsules(&revoked)?;
                            }
                            _ => evolve_emergency_lock(
                                &mut p.acu_ciphertext,
                                &sk_acu,
                                &["branch:beta", "branch:gamma"],
                                &keys,
                                &mut rng,
                            )?,
                        }
                        Ok(())
                    },
                )
                .unwrap();
            assert_eq!(version, epoch);
            store.release_writer_lease(&lease).unwrap();
        }

        let snapshot = serde_json::to_vec(&store.snapshot()).unwrap();
        store = AcuObjectLifecycleStore::restore_from_snapshot(
            serde_json::from_slice(&snapshot).unwrap(),
            &registry,
            epoch,
        )
        .unwrap();
        let payload = store.payload().unwrap();
        assert_eq!(payload.acu_ciphertext.policy_epoch, epoch);
        assert_eq!(
            hex::encode(payload.immutable_aead_blake3()),
            ACU_IMMUTABLE_BLAKE3
        );

        if epoch == 5 {
            let share = |row: usize, sk: &SeatSecretKey| {
                acu_partial_decrypt_at_epoch(&payload.acu_ciphertext.rows[row], sk, 5)
            };
            let mut pq = payload.decapsulate_pq_shares_for_seat(&sk_b).unwrap();
            pq.extend(payload.decapsulate_pq_shares_for_seat(&sk_c).unwrap());
            assert_eq!(
                payload
                    .decrypt(
                        &[share(0, &sk_b), share(2, &sk_c), share(1, &sk_acu)],
                        &pq,
                        &keys
                    )
                    .unwrap(),
                ACU_PLAINTEXT
            );
        }
    }
    assert_eq!(store.receipts().len(), 6);
}
