// Copyright (c) 2026 Emun Labs, Inc. (1401 Lavaca St STE 81335, Austin, TX 78701)
// SPDX-License-Identifier: Apache-2.0

//! Strict identifier grammars, hex codecs, constant-time comparison, and Ed25519 helpers shared
//! by the wire types.

#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

pub(crate) const MAX_SEAT_ID_BYTES: usize = 64;
pub(crate) const MAX_INSTANCE_BYTES: usize = 128;
pub(crate) const MAX_TASK_ID_BYTES: usize = 128;

pub(crate) fn is_lower_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn decode_hex_array<const N: usize>(value: &str) -> Option<[u8; N]> {
    if !is_lower_hex(value, N) {
        return None;
    }
    let mut out = [0_u8; N];
    hex::decode_to_slice(value, &mut out).ok()?;
    Some(out)
}

/// A Git object identifier: SHA-1 (40 hex) or SHA-256 (64 hex), lowercase.
pub(crate) fn is_git_oid(value: &str) -> bool {
    is_lower_hex(value, 20) || is_lower_hex(value, 32)
}

/// Seat grammar shared with `chinwag-ci` actor addresses: `[A-Z0-9][A-Z0-9_-]{0,63}`, never `ALL`.
pub(crate) fn is_valid_seat_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SEAT_ID_BYTES
        && value != "ALL"
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || b"_-".contains(&byte))
}

/// Splits a `<SEAT>#<INSTANCE>` actor address (INV-THREAD-ID-01) into its seat and instance.
pub(crate) fn split_actor(value: &str) -> Option<(&str, &str)> {
    let (seat, instance) = value.split_once('#')?;
    let instance_ok = (1..=MAX_INSTANCE_BYTES).contains(&instance.len())
        && !instance.starts_with('.')
        && !instance.ends_with('.')
        && instance
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte));
    (is_valid_seat_id(seat) && instance_ok).then_some((seat, instance))
}

pub(crate) fn is_valid_task_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TASK_ID_BYTES
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

pub(crate) fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    bool::from(left.ct_eq(right))
}

/// Membership test that inspects every element so timing does not reveal the match position.
pub(crate) fn ct_contains<T: AsRef<[u8]>>(haystack: &[T], needle: &[u8]) -> bool {
    let mut found = Choice::from(0);
    for candidate in haystack {
        found |= candidate.as_ref().ct_eq(needle);
    }
    bool::from(found)
}

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub(crate) fn domain_separated(domain: &[u8], canonical: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(domain.len() + canonical.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(canonical);
    message
}

pub(crate) fn sign_hex(key: &SigningKey, message: &[u8]) -> String {
    hex::encode(key.sign(message).to_bytes())
}

/// RFC 8032 strict verification of a lowercase-hex detached signature.
pub(crate) fn verify_strict_hex(key: &VerifyingKey, message: &[u8], signature_hex: &str) -> bool {
    let Some(bytes) = decode_hex_array::<64>(signature_hex) else {
        return false;
    };
    key.verify_strict(message, &Signature::from_bytes(&bytes))
        .is_ok()
}

#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
pub(crate) fn parse_verifying_key_hex(value: &str) -> Option<VerifyingKey> {
    VerifyingKey::from_bytes(&decode_hex_array::<32>(value)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8032 section 7.1, TEST 1 through TEST 3: (secret key, public key, message, signature).
    const RFC8032_VECTORS: &[(&str, &str, &str, &str)] = &[
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    #[test]
    fn rfc8032_known_answer_vectors_sign_and_verify_strict() {
        for (secret, public, message, signature) in RFC8032_VECTORS {
            let key = SigningKey::from_bytes(&decode_hex_array::<32>(secret).unwrap());
            let message = hex::decode(message).unwrap();
            assert_eq!(hex::encode(key.verifying_key().to_bytes()), *public);
            assert_eq!(sign_hex(&key, &message), *signature);
            let verifying = parse_verifying_key_hex(public).unwrap();
            assert!(verify_strict_hex(&verifying, &message, signature));
        }
    }

    #[test]
    fn verify_strict_rejects_tampered_message_wrong_key_and_malformed_signature() {
        let (_, public, _, signature) = RFC8032_VECTORS[1];
        let verifying = parse_verifying_key_hex(public).unwrap();
        assert!(!verify_strict_hex(&verifying, &[0x73], signature));
        let other = parse_verifying_key_hex(RFC8032_VECTORS[0].1).unwrap();
        assert!(!verify_strict_hex(&other, &[0x72], signature));
        assert!(!verify_strict_hex(
            &verifying,
            &[0x72],
            &signature.to_uppercase()
        ));
        assert!(!verify_strict_hex(&verifying, &[0x72], &signature[..126]));
        let mut flipped = signature.to_owned();
        flipped.replace_range(0..1, "8");
        assert!(!verify_strict_hex(&verifying, &[0x72], &flipped));
    }

    #[test]
    fn verify_strict_rejects_small_order_public_key() {
        // The identity point (y = 1) is a small-order key that plain `verify` accepts for the
        // all-zero-R signature; `verify_strict` must not.
        let mut identity = [0_u8; 32];
        identity[0] = 1;
        let key = VerifyingKey::from_bytes(&identity).unwrap();
        let mut signature = [0_u8; 64];
        signature[0] = 1;
        assert!(
            ed25519_dalek::Verifier::verify(
                &key,
                b"any message",
                &Signature::from_bytes(&signature)
            )
            .is_ok()
        );
        assert!(!verify_strict_hex(
            &key,
            b"any message",
            &hex::encode(signature)
        ));
    }

    #[test]
    fn actor_and_seat_grammars_match_thread_id_invariant() {
        assert_eq!(split_actor("RUST#chwg-0290"), Some(("RUST", "chwg-0290")));
        assert_eq!(split_actor("DEV-10#a.b_c"), Some(("DEV-10", "a.b_c")));
        for invalid in [
            "RUST", "rust#x", "#x", "RUST#", "RUST#.x", "RUST#x.", "RUST#x y", "ALL#x", "RU ST#x",
            "RUST#x#y",
        ] {
            assert_eq!(split_actor(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn constant_time_membership_scans_whole_list() {
        let list = [[1_u8; 32], [2_u8; 32], [3_u8; 32]];
        assert!(ct_contains(&list, &[2_u8; 32]));
        assert!(!ct_contains(&list, &[4_u8; 32]));
        assert!(!ct_contains(&list, &[2_u8; 31]));
    }
}
