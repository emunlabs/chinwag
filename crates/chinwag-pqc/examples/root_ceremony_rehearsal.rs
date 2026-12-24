// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Disposable Check #4 Root Ceremony & Linked PQ `age1pq1...` Recovery Rehearsal Helper.
//!
//! Strictly operates on caller-supplied temp directories with disposable synthetic test keys.
//! NEVER touches `~/.chinwag/signing/*` or `owner_ed25519`.

use chinwag_pqc::{
    encode_b64url,
    mldsa::MlDsa65Seed,
    slhdsa::{SLH_DSA_192S_SK_BYTES, SlhDsa192sPublicKey, SlhDsa192sSigningKey},
    trust::{OfflineRosterBundleV2, RootSuccessionBundleV1, RootTrustPinFile, RosterEntryV2},
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const SYNTH_RELEASE_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn usage_and_exit() -> ! {
    eprintln!("usage: root_ceremony_rehearsal <generate|restore-and-succeed> <tmp_dir>");
    std::process::exit(2);
}

fn write_private_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write private temp file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600 temp file");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        usage_and_exit();
    }
    let step = args[1].as_str();
    let dir = PathBuf::from(&args[2]);

    match step {
        "generate" => {
            // 1. Generate disposable offline SLH-DSA-SHA2-192s Root A and pre-authorized Successor Root B
            let root_a = SlhDsa192sSigningKey::generate().expect("generate disposable Root A");
            let root_a_pk = root_a.verifying_key();
            let root_a_sk_bytes = root_a.to_zeroizing_bytes();
            assert_eq!(root_a_sk_bytes.len(), SLH_DSA_192S_SK_BYTES);

            let root_b = SlhDsa192sSigningKey::generate().expect("generate disposable Root B");
            let root_b_pk = root_b.verifying_key();
            let root_b_sk_bytes = root_b.to_zeroizing_bytes();

            // Persist disposable 96-byte Root A secret (0600) for PQ age1pq1... backup & delete test
            write_private_file(&dir.join("root_a_sk.bin"), &*root_a_sk_bytes);
            write_private_file(&dir.join("root_b_sk.bin"), &*root_b_sk_bytes);

            // Persist two distinct disposable approver ML-DSA-65 seeds (0600) for two-person succession
            let approver_1 = MlDsa65Seed::generate().unwrap();
            let approver_2 = MlDsa65Seed::generate().unwrap();
            approver_1
                .write_new_0600_file_nofollow(&dir.join("approver_1.seed"))
                .unwrap();
            approver_2
                .write_new_0600_file_nofollow(&dir.join("approver_2.seed"))
                .unwrap();

            // Persist non-secret 48 B root pin + synthetic 5B release SHA-256 binding
            let pin = RootTrustPinFile::new(&root_a_pk, Some(SYNTH_RELEASE_SHA.into()), 1, 1)
                .expect("build pin");
            fs::write(
                dir.join("root_a_pin.json"),
                serde_json::to_vec_pretty(&pin).unwrap(),
            )
            .unwrap();

            // Mint disposable operational seat key (lost-device candidate) and sign Epoch 1 roster
            let lost_device_seed = MlDsa65Seed::generate().unwrap();
            let lost_device_pk = lost_device_seed.verifying_key();
            let lost_device_kid = hex::encode(lost_device_pk.key_id());
            fs::write(dir.join("lost_device_kid.txt"), &lost_device_kid).unwrap();

            let entries = vec![
                RosterEntryV2::new(
                    "REHEARSAL-DEVICE",
                    "host_signing",
                    1,
                    &lost_device_pk,
                    1_798_140_000,
                    1_800_732_000,
                )
                .unwrap(),
                RosterEntryV2::new(
                    "APPROVER-1",
                    "root_custodian_approver",
                    1,
                    &approver_1.verifying_key(),
                    1_798_140_000,
                    1_800_732_000,
                )
                .unwrap(),
                RosterEntryV2::new(
                    "APPROVER-2",
                    "root_custodian_approver",
                    1,
                    &approver_2.verifying_key(),
                    1_798_140_000,
                    1_800_732_000,
                )
                .unwrap(),
            ];

            let (_bundle1, raw1) = OfflineRosterBundleV2::sign_new(
                &root_a,
                1,
                1,
                1_798_140_000,
                1_800_732_000,
                Some(SYNTH_RELEASE_SHA.into()),
                Some(&root_b_pk),
                entries,
                vec![],
            )
            .expect("sign Epoch 1 roster");
            OfflineRosterBundleV2::verify_bytes(
                &raw1,
                &root_a_pk,
                1,
                Some(SYNTH_RELEASE_SHA),
                1_798_140_010,
            )
            .expect("verify Epoch 1");
            fs::write(dir.join("roster_epoch1.json"), &raw1).unwrap();

            println!(
                "CHECK_04_GEN root_a_key_id={} root_a_pk_b64url={} epoch=1 lost_device_kid={}",
                hex::encode(root_a_pk.key_id()),
                encode_b64url(root_a_pk.as_bytes()),
                lost_device_kid
            );
        }
        "restore-and-succeed" => {
            // 1. Load ORIGINAL non-secret 48 B pin and RESTORED 96-byte Root A secret (decrypted from age1pq1...)
            let pin: RootTrustPinFile =
                serde_json::from_slice(&fs::read(dir.join("root_a_pin.json")).unwrap()).unwrap();
            let orig_root_a_pk: SlhDsa192sPublicKey = pin
                .verify_pin(Some(SYNTH_RELEASE_SHA))
                .expect("verify original pin");
            let restored_sk_bytes =
                fs::read(dir.join("restored_root_a_sk.bin")).expect("read restored root sk");
            let restored_root_a = SlhDsa192sSigningKey::from_bytes(&restored_sk_bytes)
                .expect("reload restored SLH-DSA-SHA2-192s Root A");
            let restored_pk = restored_root_a.verifying_key();

            // MUST reproduce exact identical 48 B public key & 32 B key_id_v1!
            assert_eq!(restored_pk.as_bytes(), orig_root_a_pk.as_bytes());
            assert_eq!(restored_pk.key_id(), orig_root_a_pk.key_id());

            let root_b = SlhDsa192sSigningKey::from_bytes(
                &fs::read(dir.join("root_b_sk.bin")).expect("read disposable Root B"),
            )
            .expect("reload disposable Root B");
            let root_b_pk = root_b.verifying_key();
            let approver_1 =
                MlDsa65Seed::load_from_0600_file_nofollow(&dir.join("approver_1.seed")).unwrap();
            let approver_2 =
                MlDsa65Seed::load_from_0600_file_nofollow(&dir.join("approver_2.seed")).unwrap();

            // 2. Using the RESTORED Root A, revoke the lost device and enroll replacement device at Epoch 2
            let lost_kid = fs::read_to_string(dir.join("lost_device_kid.txt"))
                .unwrap()
                .trim()
                .to_string();
            let replacement_seed = MlDsa65Seed::generate().unwrap();
            let replacement_pk = replacement_seed.verifying_key();
            let replacement_kid = hex::encode(replacement_pk.key_id());

            let entries_epoch2 = vec![
                RosterEntryV2::new(
                    "REHEARSAL-DEVICE",
                    "host_signing",
                    2,
                    &replacement_pk,
                    1_798_140_100,
                    1_800_732_100,
                )
                .unwrap(),
                RosterEntryV2::new(
                    "APPROVER-1",
                    "root_custodian_approver",
                    1,
                    &approver_1.verifying_key(),
                    1_798_140_000,
                    1_800_732_100,
                )
                .unwrap(),
                RosterEntryV2::new(
                    "APPROVER-2",
                    "root_custodian_approver",
                    1,
                    &approver_2.verifying_key(),
                    1_798_140_000,
                    1_800_732_100,
                )
                .unwrap(),
            ];

            let (_bundle2, raw2) = OfflineRosterBundleV2::sign_new(
                &restored_root_a,
                2,
                2,
                1_798_140_100,
                1_800_732_100,
                Some(SYNTH_RELEASE_SHA.into()),
                Some(&root_b_pk),
                entries_epoch2.clone(),
                vec![lost_kid.clone()],
            )
            .expect("sign Epoch 2 roster with restored Root A");

            // Verify Epoch 2 against ORIGINAL pinned Root A pubkey + verify lost device is revoked + Epoch 1 floor rollback refused
            let verified_epoch2 = OfflineRosterBundleV2::verify_bytes(
                &raw2,
                &orig_root_a_pk,
                2,
                Some(SYNTH_RELEASE_SHA),
                1_798_140_110,
            )
            .expect("Epoch 2 signed by restored Root A must verify against original 48 B pin");
            let lost_kid_arr: [u8; 32] = hex::decode(&lost_kid).unwrap().try_into().unwrap();
            assert!(verified_epoch2.revoked_ids.contains(&lost_kid_arr));
            assert!(verified_epoch2.get_by_key_id(&lost_kid_arr).is_none());

            let raw1 = fs::read(dir.join("roster_epoch1.json")).unwrap();
            assert!(
                OfflineRosterBundleV2::verify_bytes(
                    &raw1,
                    &orig_root_a_pk,
                    2,
                    Some(SYNTH_RELEASE_SHA),
                    1_798_140_110,
                )
                .is_err(),
                "epoch rollback below floor 2 must be rejected"
            );

            // 3. Rehearse two-person root succession from restored Root A -> pre-authorized Successor Root B (Epoch 3)
            assert!(
                RootSuccessionBundleV1::create(
                    &orig_root_a_pk,
                    &root_b,
                    3,
                    3,
                    1_798_140_200,
                    ("APPROVER-1", &approver_1),
                    ("APPROVER-1", &approver_1),
                )
                .is_err(),
                "duplicate single approver must fail closed"
            );

            let succession = RootSuccessionBundleV1::create(
                &orig_root_a_pk,
                &root_b,
                3,
                3,
                1_798_140_200,
                ("APPROVER-1", &approver_1),
                ("APPROVER-2", &approver_2),
            )
            .expect("sign two-person succession");

            let verified_root_b_pk = succession
                .verify_and_rotate(&orig_root_a_pk, &verified_epoch2, 2)
                .expect("two-person succession must succeed");
            assert_eq!(verified_root_b_pk.as_bytes(), root_b_pk.as_bytes());

            // Sign Epoch 3 roster under Successor Root B and verify retired Root A cannot verify Epoch 3
            let (_bundle3, raw3) = OfflineRosterBundleV2::sign_new(
                &root_b,
                3,
                3,
                1_798_140_300,
                1_800_732_300,
                Some(SYNTH_RELEASE_SHA.into()),
                None,
                entries_epoch2,
                vec![lost_kid.clone()],
            )
            .expect("sign Epoch 3 roster with Root B");
            OfflineRosterBundleV2::verify_bytes(
                &raw3,
                &verified_root_b_pk,
                3,
                Some(SYNTH_RELEASE_SHA),
                1_798_140_310,
            )
            .expect("verify Epoch 3 with Successor Root B");
            assert!(
                OfflineRosterBundleV2::verify_bytes(
                    &raw3,
                    &orig_root_a_pk,
                    3,
                    Some(SYNTH_RELEASE_SHA),
                    1_798_140_310,
                )
                .is_err(),
                "retired Root A must not verify Epoch 3 signed by Root B"
            );

            println!(
                "CHECK_04_RESTORE_OK restored_matches_orig_pk=true root_a_kid={} root_b_kid={} revoked_kid={} replacement_kid={} epochs=1->2->3 two_person_verified=true retired_root_a_rejected=true",
                hex::encode(orig_root_a_pk.key_id()),
                hex::encode(verified_root_b_pk.key_id()),
                lost_kid,
                replacement_kid
            );
        }
        _ => usage_and_exit(),
    }
}
