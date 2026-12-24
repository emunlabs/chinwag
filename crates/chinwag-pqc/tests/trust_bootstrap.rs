// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Wave 1A Check #3 & Wave 1B Check #4 trust bootstrap, 2 MiB offline roster overlap sizing,
//! cold-cache hold, offline rotation without rebuild, live 5C pin binding, and two-person
//! disposable root succession / lost-device revocation tests.

use chinwag_pqc::{
    PqcError,
    mldsa::MlDsa65Seed,
    slhdsa::SlhDsa192sSigningKey,
    trust::{
        CustodyMode, ENROLLMENT_V4_SCHEMA, HostAuthorityV2, HostEnrollmentV4,
        MAX_OFFLINE_ROSTER_BYTES, OfflineRosterBundleV2, RECONCILIATION_V2_SCHEMA,
        RootSuccessionBundleV1, RootTrustPinFile, RosterEntryV2, WaitReconciliationV2,
        load_local_offline_roster_or_hold,
    },
};

#[test]
fn check_03_bootstrap_cold_cache_hold_offline_rotation_and_127x2x2_overlap_under_2mib() {
    let root_sk = SlhDsa192sSigningKey::generate().unwrap();
    let root_pk = root_sk.verifying_key();
    let artifact_5b_sha256 = "a".repeat(64);

    // 1. Live 5C root pin binds cleanly to exact 5B release artifact SHA-256 without rebuild.
    let pin_file = RootTrustPinFile::new(&root_pk, Some(artifact_5b_sha256.clone()), 1, 1).unwrap();
    let verified_pin = pin_file.verify_pin(Some(&artifact_5b_sha256)).unwrap();
    assert_eq!(verified_pin, root_pk);
    // Mismatched artifact digest MUST fail closed.
    assert_eq!(
        pin_file.verify_pin(Some(&"b".repeat(64))).unwrap_err(),
        PqcError::PolicyRejected
    );

    // 2. Cold cache with NO trusted local bundle holds/fails closed.
    assert_eq!(
        load_local_offline_roster_or_hold(None, &root_pk, 1, Some(&artifact_5b_sha256), 1_000)
            .unwrap_err(),
        PqcError::ColdCacheHold
    );

    // 3. Measure serialized maximum overlap: 127 seats × 2 roles × 2 generations = 508 ML-DSA-65 keys!
    let mut entries = Vec::with_capacity(127 * 2 * 2);
    for seat_idx in 0..127u16 {
        let seat = format!("SEAT-{seat_idx:03}");
        for role in ["bus_signer", "ci_receipt"] {
            for gen_num in 1..=2u32 {
                let mut seed = [0u8; 32];
                seed[0] = (seat_idx & 0xff) as u8;
                seed[1] = (seat_idx >> 8) as u8;
                seed[2] = if role == "bus_signer" { 1 } else { 2 };
                seed[3] = gen_num as u8;
                seed[31] = 0x5a;
                let pk = MlDsa65Seed::from_bytes(seed).unwrap().verifying_key();
                entries.push(
                    RosterEntryV2::new(seat.clone(), role, gen_num, &pk, 100, 10_000).unwrap(),
                );
            }
        }
    }
    assert_eq!(entries.len(), 508);

    let (_bundle_v1, serialized_v1) = OfflineRosterBundleV2::sign_new(
        &root_sk,
        1,
        1,
        100,
        10_000,
        Some(artifact_5b_sha256.clone()),
        None,
        entries,
        vec![],
    )
    .unwrap();
    println!(
        "CHECK_03_MAX_OVERLAP_127x2x2_BYTES={} (cap={})",
        serialized_v1.len(),
        MAX_OFFLINE_ROSTER_BYTES
    );
    assert!(serialized_v1.len() < MAX_OFFLINE_ROSTER_BYTES);
    assert!(serialized_v1.len() > 1_300_000);

    let verified_v1 = load_local_offline_roster_or_hold(
        Some(&serialized_v1),
        &root_pk,
        1,
        Some(&artifact_5b_sha256),
        1_000,
    )
    .unwrap();
    assert_eq!(verified_v1.active_keys.len(), 508);
    assert_eq!(
        verified_v1.active_keys_for("SEAT-042", "bus_signer").len(),
        2
    );

    // 4. Offline seat rotation without binary rebuild: revoke gen 1 key, keep gen 2, bump epoch 2.
    let revoked_kid = verified_v1
        .active_keys_for("SEAT-042", "bus_signer")
        .into_iter()
        .find(|k| k.generation == 1)
        .unwrap()
        .key_id;
    let gen2_pk = verified_v1
        .active_keys_for("SEAT-042", "bus_signer")
        .into_iter()
        .find(|k| k.generation == 2)
        .unwrap()
        .pubkey
        .clone();
    let (_bundle_v2, serialized_v2) = OfflineRosterBundleV2::sign_new(
        &root_sk,
        2,
        2,
        1_100,
        20_000,
        Some(artifact_5b_sha256.clone()),
        None,
        vec![RosterEntryV2::new("SEAT-042", "bus_signer", 2, &gen2_pk, 1_000, 20_000).unwrap()],
        vec![hex::encode(revoked_kid)],
    )
    .unwrap();
    let verified_v2 = load_local_offline_roster_or_hold(
        Some(&serialized_v2),
        &root_pk,
        2,
        Some(&artifact_5b_sha256),
        1_500,
    )
    .unwrap();
    assert!(verified_v2.get_by_key_id(&revoked_kid).is_none());
    assert!(verified_v2.get_by_key_id(&gen2_pk.key_id()).is_some());

    // 5. Monotonic epoch floor: replaying epoch 1 bundle against local floor 2 MUST fail closed!
    assert_eq!(
        load_local_offline_roster_or_hold(
            Some(&serialized_v1),
            &root_pk,
            2,
            Some(&artifact_5b_sha256),
            1_500
        )
        .unwrap_err(),
        PqcError::PolicyRejected
    );
}

#[test]
fn check_04_two_person_root_succession_lost_device_revocation_and_never_lower_epoch() {
    let root_a_sk = SlhDsa192sSigningKey::generate().unwrap();
    let root_a_pk = root_a_sk.verifying_key();
    let root_b_sk = SlhDsa192sSigningKey::generate().unwrap();
    let root_b_pk = root_b_sk.verifying_key();

    // Two distinct custodian approvers + enrollment authority + two device keys
    let approver_1 = MlDsa65Seed::generate().unwrap();
    let approver_2 = MlDsa65Seed::generate().unwrap();
    let enroll_auth = MlDsa65Seed::generate().unwrap();
    let lost_device = MlDsa65Seed::generate().unwrap();
    let replacement_device = MlDsa65Seed::generate().unwrap();

    // Epoch 1 roster commits pre-authorized successor root B + custodian approvers + enrollment authority.
    let (_r1, r1_bytes) = OfflineRosterBundleV2::sign_new(
        &root_a_sk,
        1,
        1,
        100,
        10_000,
        None,
        Some(&root_b_pk),
        vec![
            RosterEntryV2::new(
                "BRIAN",
                "root_custodian_approver",
                1,
                &approver_1.verifying_key(),
                100,
                10_000,
            )
            .unwrap(),
            RosterEntryV2::new(
                "ALISTAIR",
                "root_custodian_approver",
                1,
                &approver_2.verifying_key(),
                100,
                10_000,
            )
            .unwrap(),
            RosterEntryV2::new(
                "OWNER-AUTH",
                "enrollment_authority",
                1,
                &enroll_auth.verifying_key(),
                100,
                10_000,
            )
            .unwrap(),
        ],
        vec![],
    )
    .unwrap();
    let verified_r1 =
        OfflineRosterBundleV2::verify_bytes(&r1_bytes, &root_a_pk, 1, None, 500).unwrap();

    // Epoch 1 authority + lost_device enrollment (using explicit temporary 0600 founder exception)
    let auth_e1 = HostAuthorityV2::sign_new(&root_a_sk, 1, vec![], vec![]).unwrap();
    let mut grant_old = HostEnrollmentV4 {
        schema: ENROLLMENT_V4_SCHEMA.to_owned(),
        grant_id: "grant-lost-device-1".to_owned(),
        authority_epoch: 1,
        actor: "WORKHORSE#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444".to_owned(),
        host_kind: "codex_app_server".to_owned(),
        host_version: "0.1.0-pqc".to_owned(),
        host_node: Some("node-2".to_owned()),
        conversation_id: "01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444".to_owned(),
        device_pubkey_mldsa65_b64url: lost_device.verifying_key().to_b64url(),
        custody_mode: CustodyMode::TemporarySoftwareSeed0600 {
            founder_exception_id: "BRIAN-2026-12-24-48H-LAUNCHAGENT".to_owned(),
            expires_at_unix: 5_000,
        },
        supports_idempotent_admission_lookup: true,
        owner: "Brian Spector".to_owned(),
        granted_capabilities: vec!["bus_wait".to_owned(), "same_chat_wake".to_owned()],
        allowed_rooms: vec!["#eng".to_owned()],
        allowed_tasks: vec!["CHWG-0302".to_owned()],
        max_turns_quota: 32,
        enrolled_at_unix: 200,
        expires_at_unix: 4_000,
        issuer_key_id_sha256_hex: String::new(),
        issuer_signature_mldsa65_b64url: String::new(),
    };
    grant_old.sign_in_place(&enroll_auth).unwrap();
    grant_old
        .verify(
            &auth_e1,
            &root_a_pk,
            &verified_r1,
            1,
            "WORKHORSE#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444",
            500,
        )
        .unwrap();

    // Two-person root succession to Root B (bumping min epochs to 2).
    // Negative: single-person / duplicate approver rejected!
    assert!(
        RootSuccessionBundleV1::create(
            &root_a_pk,
            &root_b_sk,
            2,
            2,
            600,
            ("BRIAN", &approver_1),
            ("BRIAN", &approver_1),
        )
        .is_err()
    );
    let succession = RootSuccessionBundleV1::create(
        &root_a_pk,
        &root_b_sk,
        2,
        2,
        600,
        ("BRIAN", &approver_1),
        ("ALISTAIR", &approver_2),
    )
    .unwrap();
    let promoted_root = succession
        .verify_and_rotate(&root_a_pk, &verified_r1, 1)
        .unwrap();
    assert_eq!(promoted_root, root_b_pk);

    // Root B issues epoch 2 roster & authority revoking lost_device + grant_old.
    let enroll_auth_v2 = MlDsa65Seed::generate().unwrap();
    let (_r2, r2_bytes) = OfflineRosterBundleV2::sign_new(
        &root_b_sk,
        2,
        2,
        650,
        20_000,
        None,
        None,
        vec![
            RosterEntryV2::new(
                "OWNER-AUTH",
                "enrollment_authority",
                2,
                &enroll_auth_v2.verifying_key(),
                650,
                20_000,
            )
            .unwrap(),
        ],
        vec![hex::encode(enroll_auth.verifying_key().key_id())],
    )
    .unwrap();
    let verified_r2 =
        OfflineRosterBundleV2::verify_bytes(&r2_bytes, &root_b_pk, 2, None, 700).unwrap();

    let auth_e2 = HostAuthorityV2::sign_new(
        &root_b_sk,
        2,
        vec!["grant-lost-device-1".to_owned()],
        vec![hex::encode(lost_device.verifying_key().key_id())],
    )
    .unwrap();

    // Prior Root A authority & old device grant stay permanently rejected under Root B / floor 2.
    assert!(auth_e1.verify(&root_b_pk, 2).is_err());
    assert!(
        grant_old
            .verify(
                &auth_e2,
                &root_b_pk,
                &verified_r2,
                2,
                "WORKHORSE#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444",
                700,
            )
            .is_err()
    );

    // Replacement device re-enrolls cleanly under epoch 2 & reconciliation v2 verifies.
    let mut grant_new = grant_old.clone();
    grant_new.grant_id = "grant-replacement-device-2".to_owned();
    grant_new.authority_epoch = 2;
    grant_new.device_pubkey_mldsa65_b64url = replacement_device.verifying_key().to_b64url();
    grant_new.custody_mode = CustodyMode::SecureEnclave {
        key_reference_id: "se-macbook-replacement-01".to_owned(),
    };
    grant_new.sign_in_place(&enroll_auth_v2).unwrap();
    let verified_dev = grant_new
        .verify(
            &auth_e2,
            &root_b_pk,
            &verified_r2,
            2,
            "WORKHORSE#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444",
            700,
        )
        .unwrap();
    assert_eq!(verified_dev, replacement_device.verifying_key());

    let mut recon = WaitReconciliationV2 {
        schema: RECONCILIATION_V2_SCHEMA.to_owned(),
        actor: "WORKHORSE#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444".to_owned(),
        authority_epoch: 2,
        reconciled_seq: 7389,
        reconciled_id: "bus-1798140539-45c34d8c".to_owned(),
        reconciled_digest_sha256:
            "45c34d8cf41a82bd38c575f581aafee36059cbc23da58d51ffe92268bcd06c53".to_owned(),
        issued_at_unix: 700,
        issuer_key_id_sha256_hex: String::new(),
        issuer_signature_mldsa65_b64url: String::new(),
    };
    recon.sign_in_place(&enroll_auth_v2).unwrap();
    recon
        .verify(
            &auth_e2,
            &root_b_pk,
            &verified_r2,
            2,
            "WORKHORSE#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444",
        )
        .unwrap();

    // Never lower epoch floor: epoch 1 authority signed even by Root B fails against local floor 2.
    let downgraded_auth = HostAuthorityV2::sign_new(&root_b_sk, 1, vec![], vec![]).unwrap();
    assert_eq!(
        downgraded_auth.verify(&root_b_pk, 2).unwrap_err(),
        PqcError::PolicyRejected
    );
}
