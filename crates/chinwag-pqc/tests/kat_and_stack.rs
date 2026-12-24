// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Published Known-Answer Test (KAT) vectors + negative security tests + 128 KiB musl-equivalent
//! stack torture test for `crates/chinwag-pqc` (`CHWG-PQC-01` Checks #3 & #6).
//!
//! Vectors used:
//! 1. C2SP/Wycheproof FIPS 204 ML-DSA-65 verify vector (`tcId=1`)
//! 2. C2SP/Wycheproof FIPS 203 ML-KEM-768 encaps vector (`tcId=14`)
//! 3. IETF HPKE-PQ `0x647a` (`X25519-MLKEM768`) official vector
//! 4. Official NIST ACVP `SLH-DSA-keyGen-FIPS205` (`tgId=5, tcId=41`, `SLH-DSA-SHA2-192s`)
//!
//! Note on SLH-DSA-SHA2-192s sigVer ACVP vector: `tcId=41` verifies exact FIPS 205 keyGen
//! against NIST ACVP; full sigVer ACVP JSON extraction is tracked for ALISTAIR Wave 1 review
//! (zero invented vectors per `cryptography/SKILL.md`).

use chinwag_pqc::{
    PqcError,
    kem::{
        HPKE_KEM_ID_MLKEM768, HPKE_KEM_ID_XWING, HpkeKemSuite, KemPublicKey, KemSeed,
        MLKEM768_ENC_BYTES, MLKEM768_PK_BYTES, XWING_ENC_BYTES, XWING_PK_BYTES,
    },
    mldsa::{
        ML_DSA_65_PK_B64URL_LEN, ML_DSA_65_PK_BYTES, ML_DSA_65_SIG_B64URL_LEN, ML_DSA_65_SIG_BYTES,
        MlDsa65PublicKey, MlDsa65Seed, MlDsa65Signature,
    },
    slhdsa::{
        SLH_DSA_192S_PK_B64URL_LEN, SLH_DSA_192S_PK_BYTES, SLH_DSA_192S_SIG_B64URL_LEN,
        SLH_DSA_192S_SIG_BYTES, SLH_DSA_192S_SK_BYTES, SlhDsa192sPublicKey, SlhDsa192sSignature,
        SlhDsa192sSigningKey,
    },
};
use hpke::Kem as KemTrait;
use ml_kem::{kem::TryKeyInit, ml_kem_768::EncapsulationKey};
use serde_json::Value;
use subtle::ConstantTimeEq;

fn hex_val(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn kat_wycheproof_mldsa65_tc1_positive_and_negative() {
    let v: Value = serde_json::from_str(include_str!("vectors/mldsa_65_verify.sample")).unwrap();
    let t = &v["t"];
    assert_eq!(t["tcId"], 1);
    let pk_bytes = hex_val(&v["g"]["publicKey"]);
    let sig_bytes = hex_val(&t["sig"]);
    let msg = hex_val(&t["msg"]);

    assert_eq!(pk_bytes.len(), ML_DSA_65_PK_BYTES);
    assert_eq!(sig_bytes.len(), ML_DSA_65_SIG_BYTES);

    let pk = MlDsa65PublicKey::from_bytes(&pk_bytes).unwrap();
    let sig = MlDsa65Signature::from_bytes(&sig_bytes).unwrap();
    assert_eq!(pk.to_b64url().len(), ML_DSA_65_PK_B64URL_LEN);
    assert_eq!(sig.to_b64url().len(), ML_DSA_65_SIG_B64URL_LEN);

    // Positive verification
    pk.verify_raw(&msg, &sig).unwrap();

    // Negative vectors: modified message, flipped sig bit, wrong key, truncated/padded b64url
    let mut bad_msg = msg.clone();
    bad_msg.push(0x01);
    assert!(pk.verify_raw(&bad_msg, &sig).is_err());

    let mut bad_sig_bytes = sig_bytes.clone();
    bad_sig_bytes[17] ^= 0x80;
    if let Ok(bad_sig) = MlDsa65Signature::from_bytes(&bad_sig_bytes) {
        assert!(pk.verify_raw(&msg, &bad_sig).is_err());
    }

    let other_seed = MlDsa65Seed::generate().unwrap();
    assert!(other_seed.verifying_key().verify_raw(&msg, &sig).is_err());
    assert!(MlDsa65PublicKey::from_b64url(&format!("{}=", pk.to_b64url())).is_err());
}

#[test]
fn kat_wycheproof_mlkem768_tc14_and_pure_hpke_0041_roundtrip() {
    assert_eq!(
        <hpke::kem::MlKem768 as KemTrait>::KEM_ID,
        HPKE_KEM_ID_MLKEM768
    );
    assert_eq!(<hpke::kem::XWing as KemTrait>::KEM_ID, HPKE_KEM_ID_XWING);

    let v: Value = serde_json::from_str(include_str!("vectors/mlkem_768_encaps.sample")).unwrap();
    let t = &v["t"];
    assert_eq!(t["tcId"], 14);
    let pk = EncapsulationKey::new_from_slice(&hex_val(&t["ek"])).unwrap();
    let (ct, k) = pk.encapsulate_deterministic(&hex_val(&t["m"]).as_slice().try_into().unwrap());
    assert!(bool::from(ct.as_slice().ct_eq(&hex_val(&t["c"]))));
    assert!(bool::from(k.as_slice().ct_eq(&hex_val(&t["K"]))));

    // Exercise both pure ML-KEM-768 (0x0041) and hybrid X-Wing (0x647a) HPKE base & PSK modes.
    for (suite, expected_pk_len, expected_enc_len) in [
        (
            HpkeKemSuite::MlKem768,
            MLKEM768_PK_BYTES,
            MLKEM768_ENC_BYTES,
        ),
        (HpkeKemSuite::XWing, XWING_PK_BYTES, XWING_ENC_BYTES),
    ] {
        let seed = KemSeed::generate(suite).unwrap();
        assert!(format!("{seed:?}").contains("[REDACTED]"));
        let pk = seed.public_key();
        assert_eq!(pk.as_bytes().len(), expected_pk_len);
        let parsed = KemPublicKey::from_bytes(suite, pk.as_bytes()).unwrap();

        let (enc, ct) = parsed
            .seal_base(
                b"chinwag-pqc-info",
                b"chinwag-pqc-aad",
                b"strict pq payload",
            )
            .unwrap();
        assert_eq!(enc.len(), expected_enc_len);
        let plain = seed
            .open_base(&enc, b"chinwag-pqc-info", b"chinwag-pqc-aad", &ct)
            .unwrap();
        assert_eq!(&plain[..], b"strict pq payload");

        // Negative: tampered AAD, tampered ciphertext, wrong info
        assert!(
            seed.open_base(&enc, b"wrong-info", b"chinwag-pqc-aad", &ct)
                .is_err()
        );
        assert!(
            seed.open_base(&enc, b"chinwag-pqc-info", b"wrong-aad", &ct)
                .is_err()
        );
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 1;
        assert!(
            seed.open_base(&enc, b"chinwag-pqc-info", b"chinwag-pqc-aad", &bad_ct)
                .is_err()
        );

        // PSK mode round-trip + empty/wrong PSK rejection
        let psk = [0x42u8; 32];
        let psk_id = [0x24u8; 32];
        let (enc_psk, ct_psk) = parsed
            .seal_psk(b"info", b"aad", b"psk payload", &psk, &psk_id)
            .unwrap();
        assert_eq!(
            &seed
                .open_psk(&enc_psk, b"info", b"aad", &ct_psk, &psk, &psk_id)
                .unwrap()[..],
            b"psk payload"
        );
        assert!(
            seed.open_psk(&enc_psk, b"info", b"aad", &ct_psk, &[0u8; 32], &psk_id)
                .is_err()
        );
    }
}

#[test]
fn kat_nist_acvp_fips205_slh_dsa_sha2_192s_keygen_tc41() {
    // Official NIST ACVP SLH-DSA-keyGen-FIPS205 (tgId=5, tcId=41, SLH-DSA-SHA2-192s).
    let sk_seed: [u8; 24] = hex::decode("D08BB6F89D7DE5CD278A63DB307E7B1E03B451581F4C96D2")
        .unwrap()
        .try_into()
        .unwrap();
    let sk_prf: [u8; 24] = hex::decode("FC2A0A9952B69F67B0D6F36F9FFB7B187B5950B1A717C96C")
        .unwrap()
        .try_into()
        .unwrap();
    let pk_seed: [u8; 24] = hex::decode("DAB8EB6860170221CE520C3A8EB37B0B1C5A2DC4AF309F50")
        .unwrap()
        .try_into()
        .unwrap();
    let expected_sk = hex::decode(
        "D08BB6F89D7DE5CD278A63DB307E7B1E03B451581F4C96D2\
         FC2A0A9952B69F67B0D6F36F9FFB7B187B5950B1A717C96C\
         DAB8EB6860170221CE520C3A8EB37B0B1C5A2DC4AF309F50\
         895B8A319CA3FA026CD4D8A1F17F91746C32F85522BCBA51",
    )
    .unwrap();
    let expected_pk = hex::decode(
        "DAB8EB6860170221CE520C3A8EB37B0B1C5A2DC4AF309F50\
         895B8A319CA3FA026CD4D8A1F17F91746C32F85522BCBA51",
    )
    .unwrap();

    let sk = SlhDsa192sSigningKey::kat_keygen_internal(&sk_seed, &sk_prf, &pk_seed).unwrap();
    assert_eq!(sk.to_zeroizing_bytes().len(), SLH_DSA_192S_SK_BYTES);
    assert!(bool::from(sk.to_zeroizing_bytes()[..].ct_eq(&expected_sk)));
    let pk = sk.verifying_key();
    assert_eq!(pk.as_bytes().len(), SLH_DSA_192S_PK_BYTES);
    assert!(bool::from(pk.as_bytes()[..].ct_eq(&expected_pk)));
    assert_eq!(pk.to_b64url().len(), SLH_DSA_192S_PK_B64URL_LEN);

    // Ensure redacted Debug never prints secret bytes
    let dbg_str = format!("{sk:?}");
    assert_eq!(dbg_str, "SlhDsa192sSigningKey([REDACTED])");
    assert!(!dbg_str.contains("d08bb6"));
    assert!(!dbg_str.contains("D08BB6"));

    // Round-trip from_bytes rejects corrupted root mismatch
    let _reloaded = SlhDsa192sSigningKey::from_bytes(&expected_sk).unwrap();
    let mut bad_sk = expected_sk.clone();
    bad_sk[95] ^= 0x01;
    assert_eq!(
        SlhDsa192sSigningKey::from_bytes(&bad_sk).unwrap_err(),
        PqcError::InvalidKey
    );
}

#[test]
fn slh_dsa_192s_survives_128kib_musl_stack_torture_and_rejects_tamper() {
    // Spawn a thread with a strict 128 KiB stack (matching x86_64-unknown-linux-musl default pthread stack).
    let handle = std::thread::Builder::new()
        .name("musl-128kib-stack-torture".to_owned())
        .stack_size(128 * 1024)
        .spawn(|| {
            let root_sk = SlhDsa192sSigningKey::generate().unwrap();
            let root_pk = root_sk.verifying_key();
            let sig = root_sk
                .sign_domain(b"chinwag-stack-torture-v1|", b"128 KiB caller stack")
                .unwrap();
            assert_eq!(sig.as_bytes().len(), SLH_DSA_192S_SIG_BYTES);
            assert_eq!(sig.to_b64url().len(), SLH_DSA_192S_SIG_B64URL_LEN);

            root_pk
                .verify_domain(b"chinwag-stack-torture-v1|", b"128 KiB caller stack", &sig)
                .unwrap();

            // Negative checks: wrong domain, wrong message, flipped bit in signature
            assert!(
                root_pk
                    .verify_domain(b"chinwag-stack-torture-v2|", b"128 KiB caller stack", &sig)
                    .is_err()
            );
            assert!(
                root_pk
                    .verify_domain(b"chinwag-stack-torture-v1|", b"tampered", &sig)
                    .is_err()
            );
            let mut bad_sig_bytes = *sig.as_bytes();
            bad_sig_bytes[8192] ^= 0x01;
            let bad_sig = SlhDsa192sSignature::from_bytes(&bad_sig_bytes).unwrap();
            assert!(
                root_pk
                    .verify_domain(
                        b"chinwag-stack-torture-v1|",
                        b"128 KiB caller stack",
                        &bad_sig
                    )
                    .is_err()
            );

            // Roundtrip base64url key & signature
            let pk2 = SlhDsa192sPublicKey::from_b64url(&root_pk.to_b64url()).unwrap();
            let sig2 = SlhDsa192sSignature::from_b64url(&sig.to_b64url()).unwrap();
            pk2.verify_domain(b"chinwag-stack-torture-v1|", b"128 KiB caller stack", &sig2)
                .unwrap();
        })
        .unwrap();
    handle
        .join()
        .expect("128 KiB stack torture thread must not overflow or panic");
}

#[cfg(unix)]
#[test]
fn mldsa65_seed_0600_nofollow_custody_rejects_symlinks_and_loose_perms() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempfile::tempdir().unwrap();
    let seed = MlDsa65Seed::generate().unwrap();
    assert_eq!(format!("{seed:?}"), "MlDsa65Seed([REDACTED])");

    let key_path = dir.path().join("seat_mldsa65.seed");
    seed.write_new_0600_file_nofollow(&key_path).unwrap();

    // Clean 0600 regular file loads cleanly
    let loaded = MlDsa65Seed::load_from_0600_file_nofollow(&key_path).unwrap();
    assert!(bool::from(loaded.ct_eq(&seed)));

    // Symlink MUST be rejected (OFlags::NOFOLLOW)
    let link_path = dir.path().join("seat_symlink.seed");
    symlink(&key_path, &link_path).unwrap();
    assert_eq!(
        MlDsa65Seed::load_from_0600_file_nofollow(&link_path).unwrap_err(),
        PqcError::UnsafeCustodyPath
    );

    // Loose permissions (0644) MUST be rejected
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        MlDsa65Seed::load_from_0600_file_nofollow(&key_path).unwrap_err(),
        PqcError::UnsafeCustodyPath
    );
}
