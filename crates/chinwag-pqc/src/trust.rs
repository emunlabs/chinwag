// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Offline Root Trust Bootstrap (`CHWG-PQC-01` Checks #3 & #4).
//!
//! Implements:
//! - `RootTrustPin` (`48 B` `SLH-DSA-SHA2-192s` pin, bound to an exact release artifact SHA-256
//!   at ceremony time without rebuilding the binary);
//! - `OfflineRosterBundleV2` (`<= 2 MiB` hard cap supporting `127 seats × 2 roles × 2 generations`
//!   overlapping ML-DSA-65 keys + `21,632 B` SLH-DSA-SHA2-192s root signature, offline rotation
//!   without rebuild, and fail-closed cold-cache hold);
//! - `RootSuccessionBundleV1` (two-person approved pre-authorized successor root rotation);
//! - `HostAuthorityV2` (`chinwag.host.authority.v2`), `HostEnrollmentV4` (`chinwag.host.enrollment.v4`),
//!   and `WaitReconciliationV2` (`chinwag.bus.wait-reconciliation.v2`);
//! - `CustodyMode` enforcing zero silent fallback between hardware Secure Enclave and the operator's
//!   explicit temporary `0600` zeroized FIPS 204 seed exception.

use crate::{
    PqcError, decode_hex_32,
    mldsa::{ML_DSA_65_ALG_ID, MlDsa65PublicKey, MlDsa65Seed, MlDsa65Signature},
    slhdsa::{SLH_DSA_192S_ALG_ID, SlhDsa192sPublicKey, SlhDsa192sSignature, SlhDsa192sSigningKey},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;

/// Hard upper bound (`2 MiB`) for the root-signed offline roster bundle (`#3` reconciled cap).
pub const MAX_OFFLINE_ROSTER_BYTES: usize = 2 * 1024 * 1024;
/// Hard upper bound (`64 KiB`) for root-signed control/authority/enrollment/reconciliation bundles.
pub const MAX_CONTROL_BUNDLE_BYTES: usize = 64 * 1024;
/// Maximum safe JS/JSON integer for epochs and timestamps.
pub const MAX_SAFE_JSON_U64: u64 = 9_007_199_254_740_991;

pub const ROSTER_V2_SCHEMA: &str = "chinwag.offline-roster.v2";
pub const ROSTER_V2_DOMAIN: &[u8] = b"chinwag-offline-roster-v2|";
pub const AUTHORITY_V2_SCHEMA: &str = "chinwag.host.authority.v2";
pub const AUTHORITY_V2_DOMAIN: &[u8] = b"chinwag-host-authority-v2|";
pub const ENROLLMENT_V4_SCHEMA: &str = "chinwag.host.enrollment.v4";
pub const ENROLLMENT_V4_DOMAIN: &[u8] = b"chinwag-host-enrollment-v4|";
pub const RECONCILIATION_V2_SCHEMA: &str = "chinwag.bus.wait-reconciliation.v2";
pub const RECONCILIATION_V2_DOMAIN: &[u8] = b"chinwag-bus-wait-reconciliation-v2|";
pub const ROOT_SUCCESSION_V1_SCHEMA: &str = "chinwag.root.succession.v1";
pub const ROOT_SUCCESSION_V1_DOMAIN: &[u8] = b"chinwag-root-succession-v1|";
pub const PIN_ARTIFACT_BINDING_V1_SCHEMA: &str = "chinwag.root-pin-binding.v1";
pub const PIN_ARTIFACT_BINDING_V1_DOMAIN: &[u8] = b"chinwag-root-pin-binding-v1|";

/// Explicit device key custody mode — ZERO silent fallback between modes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", deny_unknown_fields)]
pub enum CustodyMode {
    /// Hardware-backed Apple CryptoKit Secure Enclave ML-DSA custody.
    SecureEnclave { key_reference_id: String },
    /// Explicitly authorized temporary `0600` zeroized FIPS 204 seed file custody
    /// (`OFlags::NOFOLLOW`, RAM zeroized), bounded by `expires_at_unix`.
    TemporarySoftwareSeed0600 {
        /// The operator's identifier for this exception. The key name is part of the signed
        /// `HostEnrollmentV4` payload, so renaming it would invalidate existing signatures.
        founder_exception_id: String,
        expires_at_unix: u64,
    },
}

/// Recursively canonicalizes a `serde_json::Value` so EVERY object at every nesting depth
/// is serialized in deterministic lexicographical key order — completely immune to workspace
/// `serde_json/preserve_order` (`indexmap`) feature unification across native vs WASM builds.
fn write_canonical_json_value(
    value: &serde_json::Value,
    out: &mut Vec<u8>,
) -> Result<(), PqcError> {
    match value {
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {
            let encoded = serde_json::to_vec(value).map_err(|_| PqcError::PolicyRejected)?;
            out.extend_from_slice(&encoded);
            Ok(())
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json_value(item, out)?;
            }
            out.push(b']');
            Ok(())
        }
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<&str, &serde_json::Value> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push(b'{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let key_encoded = serde_json::to_vec(k).map_err(|_| PqcError::PolicyRejected)?;
                out.extend_from_slice(&key_encoded);
                out.push(b':');
                write_canonical_json_value(v, out)?;
            }
            out.push(b'}');
            Ok(())
        }
    }
}

/// Recursively canonical sorted-key JSON bytes (immune to `serde_json/preserve_order`).
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, PqcError> {
    let json = serde_json::to_value(value).map_err(|_| PqcError::PolicyRejected)?;
    let mut out = Vec::new();
    write_canonical_json_value(&json, &mut out)?;
    Ok(out)
}

/// Canonical recursively sorted-key JSON payload omitting the specified top-level signature field.
pub fn canonical_signing_payload<T: Serialize>(
    domain: &[u8],
    value: &T,
    omit_field: &str,
) -> Result<Vec<u8>, PqcError> {
    let mut json = serde_json::to_value(value).map_err(|_| PqcError::PolicyRejected)?;
    let obj = json.as_object_mut().ok_or(PqcError::PolicyRejected)?;
    obj.remove(omit_field);
    let mut out = Vec::with_capacity(domain.len() + 256);
    out.extend_from_slice(domain);
    write_canonical_json_value(&json, &mut out)?;
    Ok(out)
}

/// Locally trusted `48 B` offline `SLH-DSA-SHA2-192s` root pin file (`<= 4 KiB`), installed
/// out-of-band by the operator (binds directly to an exact 5B release build SHA-256 at 5C
/// without rebuilding the binary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootTrustPinFile {
    pub schema: String,
    pub alg: String,
    pub root_pubkey_b64url: String,
    pub root_fingerprint_sha256: String,
    /// Chooses how the running binary is bound to this trust.
    ///
    /// - `Some`: exact. Only that binary may use the pin, and the roster must name the same
    ///   digest. Any upgrade is refused until the operator installs a new pin and roster.
    /// - `None`: root-pinned. The root key and epoch floors still apply, but the binary may
    ///   change. A digest inside the roster then only records the release it was issued for, and
    ///   `ReleaseSync` signature checks decide which binaries get installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_release_artifact_sha256: Option<String>,
    pub min_roster_epoch: u64,
    pub min_authority_epoch: u64,
}

impl RootTrustPinFile {
    pub fn new(
        root_pk: &SlhDsa192sPublicKey,
        bound_release_artifact_sha256: Option<String>,
        min_roster_epoch: u64,
        min_authority_epoch: u64,
    ) -> Result<Self, PqcError> {
        if let Some(ref digest) = bound_release_artifact_sha256 {
            let _ = decode_hex_32(digest)?;
        }
        if min_roster_epoch > MAX_SAFE_JSON_U64 || min_authority_epoch > MAX_SAFE_JSON_U64 {
            return Err(PqcError::PolicyRejected);
        }
        Ok(Self {
            schema: PIN_ARTIFACT_BINDING_V1_SCHEMA.to_owned(),
            alg: SLH_DSA_192S_ALG_ID.to_owned(),
            root_pubkey_b64url: root_pk.to_b64url(),
            root_fingerprint_sha256: root_pk.fingerprint_sha256_hex(),
            bound_release_artifact_sha256,
            min_roster_epoch,
            min_authority_epoch,
        })
    }

    pub fn verify_pin(
        &self,
        expected_artifact_sha256: Option<&str>,
    ) -> Result<SlhDsa192sPublicKey, PqcError> {
        if self.schema != PIN_ARTIFACT_BINDING_V1_SCHEMA
            || self.alg != SLH_DSA_192S_ALG_ID
            || self.min_roster_epoch > MAX_SAFE_JSON_U64
            || self.min_authority_epoch > MAX_SAFE_JSON_U64
        {
            return Err(PqcError::PolicyRejected);
        }
        let pk = SlhDsa192sPublicKey::from_b64url(&self.root_pubkey_b64url)?;
        let expected_fp = pk.fingerprint_sha256_hex();
        if !bool::from(
            self.root_fingerprint_sha256
                .as_bytes()
                .ct_eq(expected_fp.as_bytes()),
        ) {
            return Err(PqcError::InvalidKey);
        }
        if let Some(expected_art) = expected_artifact_sha256 {
            let _ = decode_hex_32(expected_art)?;
            let Some(ref bound) = self.bound_release_artifact_sha256 else {
                return Err(PqcError::PolicyRejected);
            };
            let _ = decode_hex_32(bound)?;
            if !bool::from(bound.as_bytes().ct_eq(expected_art.as_bytes())) {
                return Err(PqcError::PolicyRejected);
            }
        }
        Ok(pk)
    }
}

/// Bootstrap-only compiled 32-byte algorithm-tagged seat key identifier (`127 × 32 B = 4,064 B`).
/// Used solely for bootstrap cross-checking; live rotations happen via signed `OfflineRosterBundleV2`
/// without rebuilding binaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapCompiledKeyId {
    pub seat: &'static str,
    pub key_id_sha256: [u8; 32],
}

/// Single role-bound `ML-DSA-65` operational key entry inside `OfflineRosterBundleV2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RosterEntryV2 {
    pub seat: String,
    pub role: String,
    pub generation: u32,
    pub alg: String,
    pub pubkey_b64url: String,
    pub key_id_sha256_hex: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

impl RosterEntryV2 {
    pub fn new(
        seat: impl Into<String>,
        role: impl Into<String>,
        generation: u32,
        pk: &MlDsa65PublicKey,
        not_before_unix: u64,
        not_after_unix: u64,
    ) -> Result<Self, PqcError> {
        let seat = seat.into();
        let role = role.into();
        if seat.is_empty()
            || seat.len() > 64
            || role.is_empty()
            || role.len() > 64
            || generation == 0
            || not_after_unix <= not_before_unix
            || not_after_unix > MAX_SAFE_JSON_U64
        {
            return Err(PqcError::PolicyRejected);
        }
        Ok(Self {
            seat,
            role,
            generation,
            alg: ML_DSA_65_ALG_ID.to_owned(),
            pubkey_b64url: pk.to_b64url(),
            key_id_sha256_hex: hex::encode(pk.key_id()),
            not_before_unix,
            not_after_unix,
        })
    }

    pub fn verify_and_decode(&self) -> Result<(MlDsa65PublicKey, [u8; 32]), PqcError> {
        if self.seat.is_empty()
            || self.seat.len() > 64
            || self.role.is_empty()
            || self.role.len() > 64
            || self.generation == 0
            || self.alg != ML_DSA_65_ALG_ID
            || self.not_after_unix <= self.not_before_unix
            || self.not_after_unix > MAX_SAFE_JSON_U64
        {
            return Err(PqcError::PolicyRejected);
        }
        let pk = MlDsa65PublicKey::from_b64url(&self.pubkey_b64url)?;
        let declared_id = decode_hex_32(&self.key_id_sha256_hex)?;
        let computed_id = pk.key_id();
        if !bool::from(declared_id[..].ct_eq(&computed_id[..])) {
            return Err(PqcError::InvalidKey);
        }
        Ok((pk, computed_id))
    }
}

/// Offline `SLH-DSA-SHA2-192s` root-signed roster bundle (`<= 2 MiB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineRosterBundleV2 {
    pub schema: String,
    pub roster_epoch: u64,
    pub min_roster_epoch: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_release_artifact_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preauthorized_successor_root_b64url: Option<String>,
    pub entries: Vec<RosterEntryV2>,
    pub revoked_key_ids_sha256_hex: Vec<String>,
    pub root_pubkey_b64url: String,
    pub root_signature_slh_dsa_192s_b64url: String,
}

impl OfflineRosterBundleV2 {
    /// Signs an offline roster bundle using the offline `SLH-DSA-SHA2-192s` root key and enforces
    /// the strict `2 MiB` serialized cap.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        root_sk: &SlhDsa192sSigningKey,
        roster_epoch: u64,
        min_roster_epoch: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
        bound_release_artifact_sha256: Option<String>,
        preauthorized_successor_root: Option<&SlhDsa192sPublicKey>,
        entries: Vec<RosterEntryV2>,
        revoked_key_ids_sha256_hex: Vec<String>,
    ) -> Result<(Self, Vec<u8>), PqcError> {
        let root_pk = root_sk.verifying_key();
        let mut bundle = Self {
            schema: ROSTER_V2_SCHEMA.to_owned(),
            roster_epoch,
            min_roster_epoch,
            issued_at_unix,
            expires_at_unix,
            bound_release_artifact_sha256,
            preauthorized_successor_root_b64url: preauthorized_successor_root
                .map(SlhDsa192sPublicKey::to_b64url),
            entries,
            revoked_key_ids_sha256_hex,
            root_pubkey_b64url: root_pk.to_b64url(),
            root_signature_slh_dsa_192s_b64url: String::new(),
        };
        let payload = canonical_signing_payload(
            ROSTER_V2_DOMAIN,
            &bundle,
            "root_signature_slh_dsa_192s_b64url",
        )?;
        let sig = root_sk.sign_raw(&payload)?;
        bundle.root_signature_slh_dsa_192s_b64url = sig.to_b64url();
        let serialized = serde_json::to_vec(&bundle).map_err(|_| PqcError::PolicyRejected)?;
        if serialized.len() > MAX_OFFLINE_ROSTER_BYTES {
            return Err(PqcError::SizeLimitExceeded);
        }
        Ok((bundle, serialized))
    }

    /// Parses and cryptographically verifies a raw offline roster bundle against the locally
    /// pinned `48 B` `SLH-DSA-SHA2-192s` root key, monotonic epoch floor, and 1-to-1 key bijection.
    pub fn verify_bytes(
        raw_bytes: &[u8],
        pinned_root: &SlhDsa192sPublicKey,
        local_min_roster_epoch: u64,
        expected_artifact_sha256: Option<&str>,
        now_unix: u64,
    ) -> Result<VerifiedOfflineRoster, PqcError> {
        if raw_bytes.is_empty() {
            return Err(PqcError::ColdCacheHold);
        }
        if raw_bytes.len() > MAX_OFFLINE_ROSTER_BYTES {
            return Err(PqcError::SizeLimitExceeded);
        }
        let bundle: Self =
            serde_json::from_slice(raw_bytes).map_err(|_| PqcError::PolicyRejected)?;
        if bundle.schema != ROSTER_V2_SCHEMA
            || bundle.roster_epoch == 0
            || bundle.roster_epoch < bundle.min_roster_epoch
            || bundle.min_roster_epoch < local_min_roster_epoch
            || bundle.roster_epoch > MAX_SAFE_JSON_U64
            || bundle.expires_at_unix <= bundle.issued_at_unix
            || now_unix < bundle.issued_at_unix
            || now_unix > bundle.expires_at_unix
        {
            return Err(PqcError::PolicyRejected);
        }
        if let Some(expected_art) = expected_artifact_sha256 {
            let _ = decode_hex_32(expected_art)?;
            let Some(ref bound) = bundle.bound_release_artifact_sha256 else {
                return Err(PqcError::PolicyRejected);
            };
            let _ = decode_hex_32(bound)?;
            if !bool::from(bound.as_bytes().ct_eq(expected_art.as_bytes())) {
                return Err(PqcError::PolicyRejected);
            }
        }
        let declared_root = SlhDsa192sPublicKey::from_b64url(&bundle.root_pubkey_b64url)?;
        if !bool::from(declared_root.ct_eq(pinned_root)) {
            return Err(PqcError::VerificationFailed);
        }
        let preauthorized_successor = match &bundle.preauthorized_successor_root_b64url {
            Some(encoded) => {
                let succ = SlhDsa192sPublicKey::from_b64url(encoded)?;
                if bool::from(succ.ct_eq(pinned_root)) {
                    return Err(PqcError::PolicyRejected);
                }
                Some(succ)
            }
            None => None,
        };
        let sig = SlhDsa192sSignature::from_b64url(&bundle.root_signature_slh_dsa_192s_b64url)?;
        let payload = canonical_signing_payload(
            ROSTER_V2_DOMAIN,
            &bundle,
            "root_signature_slh_dsa_192s_b64url",
        )?;
        pinned_root.verify_raw(&payload, &sig)?;

        let mut revoked_ids = BTreeSet::new();
        for hex_id in &bundle.revoked_key_ids_sha256_hex {
            revoked_ids.insert(decode_hex_32(hex_id)?);
        }

        // Enforce strict sole-keypair bijection (no two distinct (seat, role) pairs share a pubkey)
        // AND reject duplicate (seat, role, generation) tuples with distinct keys.
        let mut seen_key_ids: BTreeMap<[u8; 32], (String, String)> = BTreeMap::new();
        let mut seen_slots: BTreeMap<(String, String, u32), [u8; 32]> = BTreeMap::new();
        let mut by_key_id: BTreeMap<[u8; 32], VerifiedRoleKey> = BTreeMap::new();
        for entry in &bundle.entries {
            let (pk, kid) = entry.verify_and_decode()?;
            if let Some((prev_seat, prev_role)) = seen_key_ids.get(&kid) {
                if prev_seat != &entry.seat || prev_role != &entry.role {
                    return Err(PqcError::PolicyRejected);
                }
            } else {
                seen_key_ids.insert(kid, (entry.seat.clone(), entry.role.clone()));
            }
            let slot = (entry.seat.clone(), entry.role.clone(), entry.generation);
            if let Some(prev_kid) = seen_slots.get(&slot) {
                if !bool::from(prev_kid[..].ct_eq(&kid[..])) {
                    return Err(PqcError::PolicyRejected);
                }
            } else {
                seen_slots.insert(slot, kid);
            }
            if revoked_ids.contains(&kid) {
                continue;
            }
            if now_unix < entry.not_before_unix || now_unix > entry.not_after_unix {
                continue;
            }
            by_key_id.insert(
                kid,
                VerifiedRoleKey {
                    seat: entry.seat.clone(),
                    role: entry.role.clone(),
                    generation: entry.generation,
                    pubkey: pk,
                    key_id: kid,
                    not_before_unix: entry.not_before_unix,
                    not_after_unix: entry.not_after_unix,
                },
            );
        }

        Ok(VerifiedOfflineRoster {
            roster_epoch: bundle.roster_epoch,
            min_roster_epoch: bundle.min_roster_epoch,
            expires_at_unix: bundle.expires_at_unix,
            bound_release_artifact_sha256: bundle.bound_release_artifact_sha256,
            preauthorized_successor,
            revoked_ids,
            active_keys: by_key_id,
        })
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedRoleKey {
    pub seat: String,
    pub role: String,
    pub generation: u32,
    pub pubkey: MlDsa65PublicKey,
    pub key_id: [u8; 32],
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

/// Cold-cache-safe verified roster state. Never constructible without root verification.
#[derive(Debug, Clone)]
pub struct VerifiedOfflineRoster {
    pub roster_epoch: u64,
    pub min_roster_epoch: u64,
    pub expires_at_unix: u64,
    pub bound_release_artifact_sha256: Option<String>,
    pub preauthorized_successor: Option<SlhDsa192sPublicKey>,
    pub revoked_ids: BTreeSet<[u8; 32]>,
    pub active_keys: BTreeMap<[u8; 32], VerifiedRoleKey>,
}

impl VerifiedOfflineRoster {
    /// Looks up an active (non-revoked, in-window) role key for `(seat, role)`.
    #[must_use]
    pub fn active_keys_for(&self, seat: &str, role: &str) -> Vec<&VerifiedRoleKey> {
        self.active_keys
            .values()
            .filter(|k| k.seat == seat && k.role == role)
            .collect()
    }

    /// Looks up an active key by its 32-byte algorithm-tagged key ID.
    #[must_use]
    pub fn get_by_key_id(&self, key_id: &[u8; 32]) -> Option<&VerifiedRoleKey> {
        if self.revoked_ids.contains(key_id) {
            return None;
        }
        self.active_keys.get(key_id)
    }
}

/// Fail-closed local cache loader: returns `Err(PqcError::ColdCacheHold)` when `cached_bundle` is `None`.
pub fn load_local_offline_roster_or_hold(
    cached_bundle: Option<&[u8]>,
    pinned_root: &SlhDsa192sPublicKey,
    local_min_roster_epoch: u64,
    expected_artifact_sha256: Option<&str>,
    now_unix: u64,
) -> Result<VerifiedOfflineRoster, PqcError> {
    let Some(bytes) = cached_bundle else {
        return Err(PqcError::ColdCacheHold);
    };
    OfflineRosterBundleV2::verify_bytes(
        bytes,
        pinned_root,
        local_min_roster_epoch,
        expected_artifact_sha256,
        now_unix,
    )
}

/// Two-person approved root succession bundle (`Check #4` offline root rotation / recovery).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootSuccessionBundleV1 {
    pub schema: String,
    pub previous_root_pubkey_b64url: String,
    pub new_root_pubkey_b64url: String,
    pub new_min_authority_epoch: u64,
    pub new_min_roster_epoch: u64,
    pub issued_at_unix: u64,
    pub approver_one_seat: String,
    pub approver_one_pubkey_b64url: String,
    pub approver_one_sig_mldsa65_b64url: String,
    pub approver_two_seat: String,
    pub approver_two_pubkey_b64url: String,
    pub approver_two_sig_mldsa65_b64url: String,
    pub new_root_self_sig_slh_dsa_192s_b64url: String,
}

#[derive(Debug, Clone, Serialize)]
struct SuccessionApprovalStatement<'a> {
    schema: &'a str,
    previous_root_pubkey_b64url: &'a str,
    new_root_pubkey_b64url: &'a str,
    new_min_authority_epoch: u64,
    new_min_roster_epoch: u64,
    issued_at_unix: u64,
}

impl RootSuccessionBundleV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        previous_root_pk: &SlhDsa192sPublicKey,
        new_root_sk: &SlhDsa192sSigningKey,
        new_min_authority_epoch: u64,
        new_min_roster_epoch: u64,
        issued_at_unix: u64,
        approver_one: (&str, &MlDsa65Seed),
        approver_two: (&str, &MlDsa65Seed),
    ) -> Result<Self, PqcError> {
        if approver_one.0 == approver_two.0 {
            return Err(PqcError::PolicyRejected);
        }
        let new_root_pk = new_root_sk.verifying_key();
        if bool::from(previous_root_pk.ct_eq(&new_root_pk)) {
            return Err(PqcError::PolicyRejected);
        }
        let stmt = SuccessionApprovalStatement {
            schema: ROOT_SUCCESSION_V1_SCHEMA,
            previous_root_pubkey_b64url: &previous_root_pk.to_b64url(),
            new_root_pubkey_b64url: &new_root_pk.to_b64url(),
            new_min_authority_epoch,
            new_min_roster_epoch,
            issued_at_unix,
        };
        let stmt_bytes = canonical_json_bytes(&stmt)?;
        let sig1 = approver_one
            .1
            .sign_domain(ROOT_SUCCESSION_V1_DOMAIN, &stmt_bytes)?;
        let sig2 = approver_two
            .1
            .sign_domain(ROOT_SUCCESSION_V1_DOMAIN, &stmt_bytes)?;
        let mut bundle = Self {
            schema: ROOT_SUCCESSION_V1_SCHEMA.to_owned(),
            previous_root_pubkey_b64url: previous_root_pk.to_b64url(),
            new_root_pubkey_b64url: new_root_pk.to_b64url(),
            new_min_authority_epoch,
            new_min_roster_epoch,
            issued_at_unix,
            approver_one_seat: approver_one.0.to_owned(),
            approver_one_pubkey_b64url: approver_one.1.verifying_key().to_b64url(),
            approver_one_sig_mldsa65_b64url: sig1.to_b64url(),
            approver_two_seat: approver_two.0.to_owned(),
            approver_two_pubkey_b64url: approver_two.1.verifying_key().to_b64url(),
            approver_two_sig_mldsa65_b64url: sig2.to_b64url(),
            new_root_self_sig_slh_dsa_192s_b64url: String::new(),
        };
        let self_payload = canonical_signing_payload(
            ROOT_SUCCESSION_V1_DOMAIN,
            &bundle,
            "new_root_self_sig_slh_dsa_192s_b64url",
        )?;
        let root_sig = new_root_sk.sign_raw(&self_payload)?;
        bundle.new_root_self_sig_slh_dsa_192s_b64url = root_sig.to_b64url();
        Ok(bundle)
    }

    /// Verifies that the new root matches the pre-authorized successor committed in the prior
    /// verified roster, carries two distinct authorized `ML-DSA-65` approvers, never lowers either
    /// epoch floor, and is self-signed by the new `SLH-DSA-SHA2-192s` root.
    pub fn verify_and_rotate(
        &self,
        current_root: &SlhDsa192sPublicKey,
        current_roster: &VerifiedOfflineRoster,
        current_min_authority_epoch: u64,
    ) -> Result<SlhDsa192sPublicKey, PqcError> {
        let serialized_len = serde_json::to_vec(self)
            .map_err(|_| PqcError::PolicyRejected)?
            .len();
        if serialized_len > MAX_CONTROL_BUNDLE_BYTES {
            return Err(PqcError::SizeLimitExceeded);
        }
        if self.schema != ROOT_SUCCESSION_V1_SCHEMA
            || self.approver_one_seat == self.approver_two_seat
            || self.new_min_authority_epoch < current_min_authority_epoch
            || self.new_min_roster_epoch < current_roster.min_roster_epoch
            || self.new_min_authority_epoch > MAX_SAFE_JSON_U64
            || self.new_min_roster_epoch > MAX_SAFE_JSON_U64
            || self.issued_at_unix > MAX_SAFE_JSON_U64
        {
            return Err(PqcError::PolicyRejected);
        }
        let prev_pk = SlhDsa192sPublicKey::from_b64url(&self.previous_root_pubkey_b64url)?;
        if !bool::from(prev_pk.ct_eq(current_root)) {
            return Err(PqcError::VerificationFailed);
        }
        let new_pk = SlhDsa192sPublicKey::from_b64url(&self.new_root_pubkey_b64url)?;
        let Some(ref expected_successor) = current_roster.preauthorized_successor else {
            return Err(PqcError::PolicyRejected);
        };
        if !bool::from(new_pk.ct_eq(expected_successor)) {
            return Err(PqcError::VerificationFailed);
        }

        let stmt = SuccessionApprovalStatement {
            schema: ROOT_SUCCESSION_V1_SCHEMA,
            previous_root_pubkey_b64url: &self.previous_root_pubkey_b64url,
            new_root_pubkey_b64url: &self.new_root_pubkey_b64url,
            new_min_authority_epoch: self.new_min_authority_epoch,
            new_min_roster_epoch: self.new_min_roster_epoch,
            issued_at_unix: self.issued_at_unix,
        };
        let stmt_bytes = canonical_json_bytes(&stmt)?;

        let pk1 = MlDsa65PublicKey::from_b64url(&self.approver_one_pubkey_b64url)?;
        let pk2 = MlDsa65PublicKey::from_b64url(&self.approver_two_pubkey_b64url)?;
        if pk1 == pk2 {
            return Err(PqcError::PolicyRejected);
        }
        // Both approvers must be active, non-revoked "root_custodian_approver" keys in current_roster!
        let k1 = current_roster
            .get_by_key_id(&pk1.key_id())
            .ok_or(PqcError::VerificationFailed)?;
        let k2 = current_roster
            .get_by_key_id(&pk2.key_id())
            .ok_or(PqcError::VerificationFailed)?;
        if k1.seat != self.approver_one_seat
            || k2.seat != self.approver_two_seat
            || k1.role != "root_custodian_approver"
            || k2.role != "root_custodian_approver"
        {
            return Err(PqcError::PolicyRejected);
        }
        let sig1 = MlDsa65Signature::from_b64url(&self.approver_one_sig_mldsa65_b64url)?;
        let sig2 = MlDsa65Signature::from_b64url(&self.approver_two_sig_mldsa65_b64url)?;
        pk1.verify_domain(ROOT_SUCCESSION_V1_DOMAIN, &stmt_bytes, &sig1)?;
        pk2.verify_domain(ROOT_SUCCESSION_V1_DOMAIN, &stmt_bytes, &sig2)?;

        let self_payload = canonical_signing_payload(
            ROOT_SUCCESSION_V1_DOMAIN,
            self,
            "new_root_self_sig_slh_dsa_192s_b64url",
        )?;
        let root_sig =
            SlhDsa192sSignature::from_b64url(&self.new_root_self_sig_slh_dsa_192s_b64url)?;
        new_pk.verify_raw(&self_payload, &root_sig)?;
        Ok(new_pk)
    }
}

/// `chinwag.host.authority.v2` — Offline `SLH-DSA-SHA2-192s` root-signed host authority state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostAuthorityV2 {
    pub schema: String,
    pub min_authority_epoch: u64,
    pub revoked_grant_ids: Vec<String>,
    pub revoked_device_key_ids_sha256_hex: Vec<String>,
    pub issuer_root_pubkey_b64url: String,
    pub issuer_signature_slh_dsa_192s_b64url: String,
}

impl HostAuthorityV2 {
    pub fn sign_new(
        root_sk: &SlhDsa192sSigningKey,
        min_authority_epoch: u64,
        revoked_grant_ids: Vec<String>,
        revoked_device_key_ids_sha256_hex: Vec<String>,
    ) -> Result<Self, PqcError> {
        let mut auth = Self {
            schema: AUTHORITY_V2_SCHEMA.to_owned(),
            min_authority_epoch,
            revoked_grant_ids,
            revoked_device_key_ids_sha256_hex,
            issuer_root_pubkey_b64url: root_sk.verifying_key().to_b64url(),
            issuer_signature_slh_dsa_192s_b64url: String::new(),
        };
        let payload = canonical_signing_payload(
            AUTHORITY_V2_DOMAIN,
            &auth,
            "issuer_signature_slh_dsa_192s_b64url",
        )?;
        auth.issuer_signature_slh_dsa_192s_b64url = root_sk.sign_raw(&payload)?.to_b64url();
        let bytes = serde_json::to_vec(&auth).map_err(|_| PqcError::PolicyRejected)?;
        if bytes.len() > MAX_CONTROL_BUNDLE_BYTES {
            return Err(PqcError::SizeLimitExceeded);
        }
        Ok(auth)
    }

    pub fn verify(
        &self,
        pinned_root: &SlhDsa192sPublicKey,
        local_min_authority_epoch: u64,
    ) -> Result<(), PqcError> {
        let encoded_len = serde_json::to_vec(self)
            .map_err(|_| PqcError::PolicyRejected)?
            .len();
        if encoded_len > MAX_CONTROL_BUNDLE_BYTES {
            return Err(PqcError::SizeLimitExceeded);
        }
        if self.schema != AUTHORITY_V2_SCHEMA
            || self.min_authority_epoch < local_min_authority_epoch
            || self.min_authority_epoch > MAX_SAFE_JSON_U64
            || self.revoked_grant_ids.len() > 1024
            || self.revoked_grant_ids.iter().any(|id| id.len() > 160)
            || self.revoked_device_key_ids_sha256_hex.len() > 1024
        {
            return Err(PqcError::PolicyRejected);
        }
        for hex_id in &self.revoked_device_key_ids_sha256_hex {
            let _ = decode_hex_32(hex_id)?;
        }
        let issuer = SlhDsa192sPublicKey::from_b64url(&self.issuer_root_pubkey_b64url)?;
        if !bool::from(issuer.ct_eq(pinned_root)) {
            return Err(PqcError::VerificationFailed);
        }
        let sig = SlhDsa192sSignature::from_b64url(&self.issuer_signature_slh_dsa_192s_b64url)?;
        let payload = canonical_signing_payload(
            AUTHORITY_V2_DOMAIN,
            self,
            "issuer_signature_slh_dsa_192s_b64url",
        )?;
        pinned_root.verify_raw(&payload, &sig)
    }
}

/// `chinwag.host.enrollment.v4` — PQC host enrollment grant signed by a root-authorized `ML-DSA-65`
/// `enrollment_authority` key in the verified offline roster (keeping operational grants compact
/// while anchored to the offline `SLH-DSA-SHA2-192s` root).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostEnrollmentV4 {
    pub schema: String,
    pub grant_id: String,
    pub authority_epoch: u64,
    pub actor: String,
    pub host_kind: String,
    pub host_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_node: Option<String>,
    pub conversation_id: String,
    pub device_pubkey_mldsa65_b64url: String,
    pub custody_mode: CustodyMode,
    pub supports_idempotent_admission_lookup: bool,
    pub owner: String,
    pub granted_capabilities: Vec<String>,
    pub allowed_rooms: Vec<String>,
    pub allowed_tasks: Vec<String>,
    pub max_turns_quota: u64,
    pub enrolled_at_unix: u64,
    pub expires_at_unix: u64,
    pub issuer_key_id_sha256_hex: String,
    pub issuer_signature_mldsa65_b64url: String,
}

impl HostEnrollmentV4 {
    pub fn sign_in_place(&mut self, authority_seed: &MlDsa65Seed) -> Result<(), PqcError> {
        self.schema = ENROLLMENT_V4_SCHEMA.to_owned();
        self.issuer_key_id_sha256_hex = hex::encode(authority_seed.verifying_key().key_id());
        self.issuer_signature_mldsa65_b64url.clear();
        let payload = canonical_signing_payload(
            ENROLLMENT_V4_DOMAIN,
            self,
            "issuer_signature_mldsa65_b64url",
        )?;
        self.issuer_signature_mldsa65_b64url = authority_seed.sign_raw(&payload)?.to_b64url();
        Ok(())
    }

    pub fn verify(
        &self,
        authority: &HostAuthorityV2,
        pinned_root: &SlhDsa192sPublicKey,
        roster: &VerifiedOfflineRoster,
        local_min_authority_epoch: u64,
        expected_actor: &str,
        now_unix: u64,
    ) -> Result<MlDsa65PublicKey, PqcError> {
        authority.verify(pinned_root, local_min_authority_epoch)?;
        let encoded_len = serde_json::to_vec(self)
            .map_err(|_| PqcError::PolicyRejected)?
            .len();
        if encoded_len > MAX_CONTROL_BUNDLE_BYTES {
            return Err(PqcError::SizeLimitExceeded);
        }
        if self.schema != ENROLLMENT_V4_SCHEMA
            || self.actor != expected_actor
            || !self.actor.contains('#')
            || self.grant_id.is_empty()
            || self.grant_id.len() > 160
            || self.conversation_id.is_empty()
            || self.conversation_id.len() > 256
            || self.conversation_id.chars().any(char::is_control)
            || self.host_version.len() > 128
            || !matches!(
                self.host_kind.as_str(),
                "antigravity_bg_task" | "codex_app_server"
            )
            || !self.granted_capabilities.iter().any(|c| c == "bus_wait")
            || !self
                .granted_capabilities
                .iter()
                .any(|c| c == "same_chat_wake")
            || self.allowed_rooms.is_empty()
            || self.allowed_rooms.len() > 32
            || self.allowed_tasks.is_empty()
            || self.allowed_tasks.len() > 64
            || !(1..=32).contains(&self.max_turns_quota)
            || self.authority_epoch < authority.min_authority_epoch
            || self.authority_epoch > MAX_SAFE_JSON_U64
            || self.enrolled_at_unix > now_unix
            || self.expires_at_unix < now_unix
            || self.expires_at_unix <= self.enrolled_at_unix
            || authority.revoked_grant_ids.contains(&self.grant_id)
        {
            return Err(PqcError::PolicyRejected);
        }
        match &self.custody_mode {
            CustodyMode::SecureEnclave { key_reference_id } => {
                if key_reference_id.is_empty() || key_reference_id.len() > 256 {
                    return Err(PqcError::PolicyRejected);
                }
            }
            CustodyMode::TemporarySoftwareSeed0600 {
                founder_exception_id,
                expires_at_unix,
            } => {
                if founder_exception_id.is_empty()
                    || founder_exception_id.len() > 256
                    || *expires_at_unix > MAX_SAFE_JSON_U64
                    || now_unix > *expires_at_unix
                {
                    return Err(PqcError::PolicyRejected);
                }
            }
        }
        let device_pk = MlDsa65PublicKey::from_b64url(&self.device_pubkey_mldsa65_b64url)?;
        let device_kid_hex = hex::encode(device_pk.key_id());
        if authority
            .revoked_device_key_ids_sha256_hex
            .contains(&device_kid_hex)
        {
            return Err(PqcError::PolicyRejected);
        }
        let issuer_kid = decode_hex_32(&self.issuer_key_id_sha256_hex)?;
        let issuer_entry = roster
            .get_by_key_id(&issuer_kid)
            .ok_or(PqcError::VerificationFailed)?;
        if issuer_entry.role != "enrollment_authority" {
            return Err(PqcError::PolicyRejected);
        }
        let sig = MlDsa65Signature::from_b64url(&self.issuer_signature_mldsa65_b64url)?;
        let payload = canonical_signing_payload(
            ENROLLMENT_V4_DOMAIN,
            self,
            "issuer_signature_mldsa65_b64url",
        )?;
        issuer_entry.pubkey.verify_raw(&payload, &sig)?;
        Ok(device_pk)
    }
}

/// `chinwag.bus.wait-reconciliation.v2` — PQC owner-signed reconciliation proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitReconciliationV2 {
    pub schema: String,
    pub actor: String,
    pub authority_epoch: u64,
    pub reconciled_seq: u64,
    pub reconciled_id: String,
    pub reconciled_digest_sha256: String,
    pub issued_at_unix: u64,
    pub issuer_key_id_sha256_hex: String,
    pub issuer_signature_mldsa65_b64url: String,
}

impl WaitReconciliationV2 {
    pub fn sign_in_place(&mut self, authority_seed: &MlDsa65Seed) -> Result<(), PqcError> {
        self.schema = RECONCILIATION_V2_SCHEMA.to_owned();
        self.issuer_key_id_sha256_hex = hex::encode(authority_seed.verifying_key().key_id());
        self.issuer_signature_mldsa65_b64url.clear();
        let payload = canonical_signing_payload(
            RECONCILIATION_V2_DOMAIN,
            self,
            "issuer_signature_mldsa65_b64url",
        )?;
        self.issuer_signature_mldsa65_b64url = authority_seed.sign_raw(&payload)?.to_b64url();
        Ok(())
    }

    pub fn verify(
        &self,
        authority: &HostAuthorityV2,
        pinned_root: &SlhDsa192sPublicKey,
        roster: &VerifiedOfflineRoster,
        local_min_authority_epoch: u64,
        expected_actor: &str,
    ) -> Result<(), PqcError> {
        let serialized_len = serde_json::to_vec(self)
            .map_err(|_| PqcError::PolicyRejected)?
            .len();
        if serialized_len > MAX_CONTROL_BUNDLE_BYTES {
            return Err(PqcError::SizeLimitExceeded);
        }
        authority.verify(pinned_root, local_min_authority_epoch)?;
        if self.schema != RECONCILIATION_V2_SCHEMA
            || self.actor != expected_actor
            || self.authority_epoch < authority.min_authority_epoch
            || self.authority_epoch > MAX_SAFE_JSON_U64
            || self.reconciled_seq > MAX_SAFE_JSON_U64
            || self.issued_at_unix > MAX_SAFE_JSON_U64
            || self.reconciled_id.is_empty()
            || self.reconciled_id.len() > 256
        {
            return Err(PqcError::PolicyRejected);
        }
        let _ = decode_hex_32(&self.reconciled_digest_sha256)?;
        let issuer_kid = decode_hex_32(&self.issuer_key_id_sha256_hex)?;
        let issuer_entry = roster
            .get_by_key_id(&issuer_kid)
            .ok_or(PqcError::VerificationFailed)?;
        if issuer_entry.role != "enrollment_authority" {
            return Err(PqcError::PolicyRejected);
        }
        let sig = MlDsa65Signature::from_b64url(&self.issuer_signature_mldsa65_b64url)?;
        let payload = canonical_signing_payload(
            RECONCILIATION_V2_DOMAIN,
            self,
            "issuer_signature_mldsa65_b64url",
        )?;
        issuer_entry.pubkey.verify_raw(&payload, &sig)
    }
}
