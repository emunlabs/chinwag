// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Post-Quantum Bus Wire Signing & Framing (`chinwag-bus-sig-v4`, `ML-DSA-65`)
//! (`CHWG-PQC-01` Wave 2 Check #7 & Check #10 transition cohort gate).
//!
//! Verification rules:
//! - Takes ONLY root-verified [`VerifiedOfflineRoster`] + explicit `now_unix` (enforcing both
//!   bundle expiry and per-key `[not_before_unix, not_after_unix]` validity windows).
//! - Authenticates `sender_endpoint_id` as the 8th length-prefixed field AND enforces
//!   `id == bus-{ts}-{digest[..8]}` plus v2 field bounds BEFORE hashing/verification.
//! - Implements explicit [`verify_bus_message_policy`] Dual/Strict combinator (zero silent v2
//!   fallback when any v4 field is present; `StrictPqcOnly` forbids legacy Ed25519 fields).
//! - Binds `BusEnvelopeV4` outer metadata (`room`, `sender_key_id_mldsa65`) to the signed
//!   `BusMessage` inside `frame_b64url`, enforcing exact `64 KiB` / `96 KiB` / `128 KiB` caps.
//! - Implements [`ReleaseTransitionGate`] for dual-signed `RELEASE_BUILT` and fail-closed
//!   `RELEASE_INSTALLED` cohort verification before `strict_pqc` activation.

#![forbid(unsafe_code)]

use crate::agent_instance::{self, ActorAddress};
use crate::bus_federation::BusMessage;
use crate::bus_wait_message::{message_digest, verify_original};
use crate::seat_pubkey_registry::{KeyBijectionValidator, TrustAnchorError};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chinwag_pqc::mldsa::{ML_DSA_65_SIG_B64URL_LEN, MlDsa65Seed, MlDsa65Signature};
use chinwag_pqc::trust::{MAX_OFFLINE_ROSTER_BYTES, VerifiedOfflineRoster};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

pub const BUS_SIG_V4_DOMAIN: &str = "chinwag-bus-sig-v4";
pub const BUS_ENVELOPE_V4_SCHEMA: &str = "chinwag.bus.envelope.v4";
pub const BUS_JOURNAL_ROW_V4_SCHEMA: &str = "chinwag.bus.journal-row.v4";
pub const BUS_SIGNING_ROLE: &str = "bus_signing";
/// The only roster role that may authorize replacing a binary.
pub const RELEASE_SIGNING_ROLE: &str = "release_signing";

/// Hard ceiling (`64 KiB`) on a raw binary v4 bus frame.
pub const MAX_V4_BINARY_FRAME_BYTES: usize = 64 * 1024;
/// Unpadded `base64url` length of `65,536` bytes (`87,382 B`).
pub const MAX_V4_FRAME_B64URL_BYTES: usize = 87_382;
/// Hard ceiling (`96 KiB`) on a serialized `BusEnvelopeV4` JSON object (`10,922 B` wrapper headroom).
pub const MAX_V4_JSON_ENVELOPE_BYTES: usize = 96 * 1024;
/// Hard ceiling (`128 KiB`) on a complete JSONL journal row **including trailing LF (`\n`)**.
pub const MAX_V4_JOURNAL_ROW_BYTES: usize = 128 * 1024;

// Pre-hash field ceilings matching `bus_wait_message.rs` (M-4).
const MAX_ID_BYTES: usize = 160;
const MAX_SENDER_BYTES: usize = 256;
const MAX_ENDPOINT_BYTES: usize = 128;
const MAX_ROOM_BYTES: usize = 128;
const MAX_TO_BYTES: usize = 256;
const MAX_TASK_BYTES: usize = 256;
const MAX_BODY_BYTES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusV4Policy {
    /// Transition cohort: if ANY v4 field is present, v4 MUST verify (zero silent fallback to v2);
    /// only when ALL v4 fields are absent may legacy Ed25519 `verify_original` admit the message.
    DualTransition,
    /// Strict PQ cohort: every live authority decision MUST carry a valid `chinwag-bus-sig-v4`
    /// `ML-DSA-65` signature AND MUST NOT carry unauthenticated legacy Ed25519 witness fields.
    StrictPqcOnly,
}

impl BusV4Policy {
    pub fn configured_bus_policy() -> Result<Option<Self>, &'static str> {
        let legacy = Self::configured("CHINWAG_BUS_SIG_POLICY")?;
        const NAME: &str = "CHINWAG_PQC_SECURITY_POLICY";
        let policy = match std::env::var(NAME) {
            Err(std::env::VarError::NotPresent) => return Ok(legacy),
            Ok(value) => crate::bus_pqc_ingress::parse_bus_security_policy(&value).ok_or(NAME)?,
            _ => return Err(NAME),
        };
        if legacy.is_some_and(|other| other != policy) {
            return Err("conflicting PQC policies");
        }
        Ok(Some(policy))
    }

    pub(crate) fn configured(name: &'static str) -> Result<Option<Self>, &'static str> {
        match std::env::var(name) {
            Err(std::env::VarError::NotPresent) => Ok(None),
            Ok(value) if value == "dual_transition" => Ok(Some(Self::DualTransition)),
            Ok(value) if value == "strict_pqc" => Ok(Some(Self::StrictPqcOnly)),
            _ => Err(name),
        }
    }
}

/// Operator-selected ceremony artifacts. Never derive the pin from a message,
/// an enrollment, or the candidate repository.
pub(crate) struct PqcTrust {
    pub root: chinwag_pqc::slhdsa::SlhDsa192sPublicKey,
    pub min_authority_epoch: u64,
    pub roster: VerifiedOfflineRoster,
}

impl PqcTrust {
    pub fn configured() -> bool {
        std::env::var_os("CHINWAG_PQC_ROOT_PIN").is_some()
            || std::env::var_os("CHINWAG_PQC_ROSTER").is_some()
    }

    pub fn load(now: u64) -> Result<Self, &'static str> {
        let pin = read_trust_env("CHINWAG_PQC_ROOT_PIN", 4096)?;
        Self::load_pinned(&pin, None, now)
    }

    /// Verifies a roster under caller-supplied pin bytes. The roster is root-signed, so it may
    /// come from `CHINWAG_PQC_ROSTER` when `roster_path` is absent.
    pub fn load_pinned(
        pin: &[u8],
        roster_path: Option<&Path>,
        now: u64,
    ) -> Result<Self, &'static str> {
        use chinwag_pqc::trust::{OfflineRosterBundleV2, RootTrustPinFile};
        const ROSTER: &str = "CHINWAG_PQC_ROSTER";
        let bundle = match roster_path {
            Some(path) => read_trust_path(path, "roster_path", MAX_OFFLINE_ROSTER_BYTES)?,
            None => read_trust_env(ROSTER, MAX_OFFLINE_ROSTER_BYTES)?,
        };
        let pin: RootTrustPinFile =
            serde_json::from_slice(pin).map_err(|_| "invalid PQC root pin")?;
        let artifact = if pin.bound_release_artifact_sha256.is_some() {
            let exe = std::env::current_exe().map_err(|_| "PQC executable unavailable")?;
            Some(hex::encode(
                crate::release_sync::local_binary_sha256(&exe).ok_or("PQC executable digest")?,
            ))
        } else {
            None
        };
        let root = pin
            .verify_pin(artifact.as_deref())
            .map_err(|_| "invalid PQC root pin or artifact")?;
        let roster = OfflineRosterBundleV2::verify_bytes(
            &bundle,
            &root,
            pin.min_roster_epoch,
            artifact.as_deref(),
            now,
        )
        .map_err(|_| "invalid or expired PQC roster")?;
        KeyBijectionValidator::check_roster(&roster).map_err(|error| error.code())?;
        Ok(Self {
            root,
            min_authority_epoch: pin.min_authority_epoch,
            roster,
        })
    }
}

fn read_trust_env(name: &'static str, limit: usize) -> Result<Vec<u8>, &'static str> {
    let path = PathBuf::from(std::env::var_os(name).ok_or(name)?);
    read_trust_path(&path, name, limit)
}

fn read_trust_path(path: &Path, name: &'static str, limit: usize) -> Result<Vec<u8>, &'static str> {
    use std::{io::Read, os::unix::fs::MetadataExt};
    if !path.is_absolute() || path.canonicalize().map_err(|_| name)? != path {
        return Err(name);
    }
    let (file, meta) =
        crate::release_sync::open_regular_file_nofollow(path, true, true).map_err(|_| name)?;
    if meta.mode() & 0o7022 != 0 || meta.len() > limit as u64 {
        return Err(name);
    }
    let mut data = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| name)?;
    if data.len() > limit {
        return Err(name);
    }
    Ok(data)
}

/// The signature trust a journal reader applies to stored rows.
pub enum JournalTrust {
    /// No PQC trust is configured, so the caller's Ed25519 check decides.
    Legacy,
    Pqc {
        roster: Box<VerifiedOfflineRoster>,
        policy: BusV4Policy,
    },
    /// PQC trust is configured but unusable. No row verifies.
    Unavailable,
}

impl JournalTrust {
    /// Reads the same configuration as `chinwag bus wait`, so both show the same messages.
    pub fn configured(now_unix: u64) -> Result<Self, &'static str> {
        let policy = BusV4Policy::configured_bus_policy()?;
        if policy.is_none() && !PqcTrust::configured() {
            return Ok(Self::Legacy);
        }
        Ok(Self::Pqc {
            roster: Box::new(PqcTrust::load(now_unix)?.roster),
            policy: policy.unwrap_or(BusV4Policy::DualTransition),
        })
    }

    pub fn accepts(
        &self,
        message: &BusMessage,
        now_unix: u64,
        legacy_verify: impl Fn(&BusMessage) -> bool,
    ) -> bool {
        match self {
            Self::Legacy => legacy_verify(message),
            Self::Pqc { roster, policy } => verify_bus_message_policy_with_legacy(
                message,
                roster,
                *policy,
                now_unix,
                legacy_verify,
            )
            .is_ok(),
            Self::Unavailable => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BusV4Error {
    BinaryFrameTooLarge,
    JsonEnvelopeTooLarge,
    JournalRowTooLarge,
    Malformed,
    FieldOutOfBounds,
    InvalidActor,
    WitnessMismatch,
    LegacyRejectedInStrictMode,
    RosterExpired,
    KeyExpiredOrNotYetValid,
    UnpinnedSender,
    InvalidSignature,
    EnvelopeMetadataMismatch,
    CohortNotReady,
}

impl fmt::Display for BusV4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BinaryFrameTooLarge => "v4 binary frame exceeds 64 KiB cap",
            Self::JsonEnvelopeTooLarge => "v4 JSON envelope exceeds 96 KiB cap",
            Self::JournalRowTooLarge => {
                "v4 journal row (including trailing LF) exceeds 128 KiB cap"
            }
            Self::Malformed => "non-canonical encoding or malformed v4 wire object",
            Self::FieldOutOfBounds => "bus message field exceeds pre-hash size ceiling",
            Self::InvalidActor => "invalid sender or recipient actor address",
            Self::WitnessMismatch => "message digest, id prefix, or witness mismatch",
            Self::LegacyRejectedInStrictMode => {
                "legacy Ed25519 message or legacy fields forbidden under StrictPqcOnly"
            }
            Self::RosterExpired => "verified offline roster bundle has expired",
            Self::KeyExpiredOrNotYetValid => "sender ML-DSA-65 key is outside its validity window",
            Self::UnpinnedSender => {
                "sender ML-DSA-65 key_id not authorized in VerifiedOfflineRoster"
            }
            Self::InvalidSignature => "ML-DSA-65 signature invalid",
            Self::EnvelopeMetadataMismatch => {
                "BusEnvelopeV4 metadata does not match signed inner BusMessage"
            }
            Self::CohortNotReady => {
                "strict_pqc refused: not all required cohort hosts have verified RELEASE_INSTALLED"
            }
        })
    }
}

impl std::error::Error for BusV4Error {}

fn check_field_bounds(msg: &BusMessage) -> Result<(), BusV4Error> {
    if msg.id.is_empty()
        || msg.id.len() > MAX_ID_BYTES
        || msg.sender.is_empty()
        || msg.sender.len() > MAX_SENDER_BYTES
        || msg.sender_endpoint_id.is_empty()
        || msg.sender_endpoint_id.len() > MAX_ENDPOINT_BYTES
        || msg.room.is_empty()
        || msg.room.len() > MAX_ROOM_BYTES
        || msg.to.as_deref().is_some_and(|s| s.len() > MAX_TO_BYTES)
        || msg
            .task_id
            .as_deref()
            .is_some_and(|s| s.len() > MAX_TASK_BYTES)
        || msg.body.len() > MAX_BODY_BYTES
    {
        return Err(BusV4Error::FieldOutOfBounds);
    }
    Ok(())
}

/// Unambiguous **8-field** length-prefixed canonical signing payload for `chinwag-bus-sig-v4`
/// (binding `sender_endpoint_id` lockstep with `tools/chinwag-activation/src/exchange.rs` to
/// eliminate first-writer witness conflict poisoning).
pub fn canonical_signing_payload_v4(msg: &BusMessage) -> String {
    let to = msg.to.as_deref().unwrap_or("");
    let task = msg.task_id.as_deref().unwrap_or("");
    let ts = msg.ts_unix.to_string();
    format!(
        "{BUS_SIG_V4_DOMAIN}|{}:{}|{}:{}|{}:{}|{}:{}|{}:{}|{}:{}|{}:{}|{}:{}",
        msg.id.len(),
        msg.id,
        ts.len(),
        ts,
        msg.sender.len(),
        msg.sender,
        to.len(),
        to,
        msg.room.len(),
        msg.room,
        task.len(),
        task,
        msg.body.len(),
        msg.body,
        msg.sender_endpoint_id.len(),
        msg.sender_endpoint_id
    )
}

/// Populates canonical `digest_sha256`, `id` (if empty), and additive `chinwag-bus-sig-v4`
/// (`ML-DSA-65`) fields on `msg` without stripping co-existing Ed25519 transition fields.
pub fn sign_bus_message_v4(msg: &mut BusMessage, seed: &MlDsa65Seed) -> Result<(), BusV4Error> {
    check_field_bounds(msg)?;
    ActorAddress::parse(&msg.sender).map_err(|_| BusV4Error::InvalidActor)?;
    if let Some(to) = msg.to.as_deref() {
        agent_instance::parse_recipients(to).map_err(|_| BusV4Error::InvalidActor)?;
    }
    let expected_digest = message_digest(msg);
    msg.digest_sha256 = expected_digest.clone();
    let expected_id = format!("bus-{}-{}", msg.ts_unix, &expected_digest[..8]);
    if msg.id != expected_id {
        msg.id = expected_id;
    }
    let payload = canonical_signing_payload_v4(msg);
    let sig = seed
        .sign_raw(payload.as_bytes())
        .map_err(|_| BusV4Error::InvalidSignature)?;
    msg.sig_version = Some(BUS_SIG_V4_DOMAIN.to_owned());
    msg.sender_key_id_mldsa65 = Some(hex::encode(seed.verifying_key().key_id()));
    msg.signature_mldsa65_b64url = Some(sig.to_b64url());
    Ok(())
}

/// Verifies a `BusMessage` carrying `chinwag-bus-sig-v4` against a root-verified
/// [`VerifiedOfflineRoster`] and explicit `now_unix` clock (ignoring untrusted `msg.sig_verified`).
///
/// This admits a message to the bus. A `release_signing` key may sign only `RELEASE_BUILT`.
/// Admission is not permission to install: see [`verify_release_authority_v4`].
pub fn verify_bus_message_v4_with_roster(
    msg: &BusMessage,
    roster: &VerifiedOfflineRoster,
    policy: BusV4Policy,
    now_unix: u64,
) -> Result<(), BusV4Error> {
    verify_v4_for_role(msg, roster, policy, now_unix, |role| {
        role == BUS_SIGNING_ROLE
            || (role == RELEASE_SIGNING_ROLE
                && crate::release_sync::is_release_built_candidate(msg))
    })
}

/// Requires a v4 signature by an active `release_signing` key. `bus_signing` is refused.
pub(crate) fn verify_release_authority_v4(
    msg: &BusMessage,
    roster: &VerifiedOfflineRoster,
    now_unix: u64,
) -> Result<(), BusV4Error> {
    verify_v4_for_role(msg, roster, BusV4Policy::DualTransition, now_unix, |role| {
        role == RELEASE_SIGNING_ROLE
    })
}

fn verify_v4_for_role(
    msg: &BusMessage,
    roster: &VerifiedOfflineRoster,
    policy: BusV4Policy,
    now_unix: u64,
    role_allowed: impl Fn(&str) -> bool,
) -> Result<(), BusV4Error> {
    check_field_bounds(msg)?;
    if now_unix > roster.expires_at_unix {
        return Err(BusV4Error::RosterExpired);
    }
    ActorAddress::parse(&msg.sender)
        .and_then(ActorAddress::require_instance)
        .map_err(|_| BusV4Error::InvalidActor)?;
    if let Some(to) = msg.to.as_deref() {
        agent_instance::parse_recipients(to).map_err(|_| BusV4Error::InvalidActor)?;
    }

    let expected_digest = message_digest(msg);
    if !bool::from(
        expected_digest
            .as_bytes()
            .ct_eq(msg.digest_sha256.as_bytes()),
    ) {
        return Err(BusV4Error::WitnessMismatch);
    }
    let expected_id = format!("bus-{}-{}", msg.ts_unix, &expected_digest[..8]);
    if !bool::from(expected_id.as_bytes().ct_eq(msg.id.as_bytes())) {
        return Err(BusV4Error::WitnessMismatch);
    }

    if policy == BusV4Policy::StrictPqcOnly
        && (msg.pubkey_ed25519.is_some() || msg.signature_ed25519.is_some())
    {
        return Err(BusV4Error::LegacyRejectedInStrictMode);
    }

    let has_v4 = msg.sig_version.is_some()
        || msg.sender_key_id_mldsa65.is_some()
        || msg.signature_mldsa65_b64url.is_some();
    if !has_v4 {
        return match policy {
            BusV4Policy::StrictPqcOnly => Err(BusV4Error::LegacyRejectedInStrictMode),
            BusV4Policy::DualTransition => Err(BusV4Error::InvalidSignature),
        };
    }

    if msg.sig_version.as_deref() != Some(BUS_SIG_V4_DOMAIN) {
        return Err(BusV4Error::Malformed);
    }
    let key_id_hex = msg
        .sender_key_id_mldsa65
        .as_deref()
        .ok_or(BusV4Error::Malformed)?;
    let sig_b64 = msg
        .signature_mldsa65_b64url
        .as_deref()
        .ok_or(BusV4Error::Malformed)?;
    if sig_b64.len() != ML_DSA_65_SIG_B64URL_LEN || key_id_hex.len() != 64 {
        return Err(BusV4Error::Malformed);
    }
    let key_id_bytes: [u8; 32] = hex::decode(key_id_hex)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(BusV4Error::Malformed)?;
    if hex::encode(key_id_bytes) != key_id_hex {
        return Err(BusV4Error::Malformed);
    }

    let base_seat = msg
        .sender
        .split('#')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    let role_key = roster
        .get_by_key_id(&key_id_bytes)
        .ok_or(BusV4Error::UnpinnedSender)?;
    if !role_key.seat.eq_ignore_ascii_case(&base_seat) || !role_allowed(&role_key.role) {
        return Err(BusV4Error::UnpinnedSender);
    }
    if !bool::from(role_key.key_id.ct_eq(&key_id_bytes)) {
        return Err(BusV4Error::UnpinnedSender);
    }
    if now_unix < role_key.not_before_unix || now_unix > role_key.not_after_unix {
        return Err(BusV4Error::KeyExpiredOrNotYetValid);
    }

    let sig = MlDsa65Signature::from_b64url(sig_b64).map_err(|_| BusV4Error::InvalidSignature)?;
    let payload = canonical_signing_payload_v4(msg);
    role_key
        .pubkey
        .verify_raw(payload.as_bytes(), &sig)
        .map_err(|_| BusV4Error::InvalidSignature)
}

/// Complete transition-aware bus verifier combinator (M-1 / M-2):
/// - Under [`BusV4Policy::StrictPqcOnly`]: mandates valid `chinwag-bus-sig-v4` with zero Ed25519
///   witness fields; refuses all legacy v2 messages.
/// - Under [`BusV4Policy::DualTransition`]: if ANY v4 field is present on `msg`, v4 MUST verify
///   with ZERO fallback to Ed25519 v2 (anti-downgrade!). Only if all three v4 fields are absent
///   does it delegate to legacy Ed25519 `verify_original`.
pub fn verify_bus_message_policy(
    msg: &BusMessage,
    roster: &VerifiedOfflineRoster,
    policy: BusV4Policy,
    now_unix: u64,
) -> Result<(), BusV4Error> {
    verify_bus_message_policy_with_legacy(msg, roster, policy, now_unix, |m| {
        verify_original(m).is_ok()
    })
}

/// Transition-aware bus verifier accepting a caller-supplied legacy Ed25519 verifier (production
/// passes `verify_original`; end-to-end dual-signed H-2 QUIC tests inject a test legacy roster).
pub fn verify_bus_message_policy_with_legacy<F>(
    msg: &BusMessage,
    roster: &VerifiedOfflineRoster,
    policy: BusV4Policy,
    now_unix: u64,
    legacy_verify: F,
) -> Result<(), BusV4Error>
where
    F: Fn(&BusMessage) -> bool,
{
    let has_v4 = msg.sig_version.is_some()
        || msg.sender_key_id_mldsa65.is_some()
        || msg.signature_mldsa65_b64url.is_some();
    match policy {
        BusV4Policy::StrictPqcOnly => {
            verify_bus_message_v4_with_roster(msg, roster, BusV4Policy::StrictPqcOnly, now_unix)
        }
        BusV4Policy::DualTransition => {
            if has_v4 {
                verify_bus_message_v4_with_roster(
                    msg,
                    roster,
                    BusV4Policy::DualTransition,
                    now_unix,
                )?;
                // Dual-mode gap closure: if ANY legacy Ed25519 field is present
                // alongside v4, it MUST also verify cryptographically (preventing unauthenticated
                // Ed25519 witness stuffing); if both Ed25519 fields are absent, v4 alone governs.
                let has_ed = msg.pubkey_ed25519.is_some() || msg.signature_ed25519.is_some();
                if has_ed && !legacy_verify(msg) {
                    return Err(BusV4Error::WitnessMismatch);
                }
                Ok(())
            } else if legacy_verify(msg) {
                Ok(())
            } else {
                Err(BusV4Error::InvalidSignature)
            }
        }
    }
}

/// Wire JSON envelope wrapping a `<= 64 KiB` binary v4 frame as canonical unpadded `base64url`
/// (`<= 87,382 B`) inside a `<= 96 KiB` JSON object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BusEnvelopeV4 {
    pub schema: String,
    pub sig_version: String,
    pub room: String,
    pub sender_key_id_mldsa65: String,
    pub frame_b64url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pad_note: Option<String>,
}

impl BusEnvelopeV4 {
    pub fn from_binary_frame(
        room: &str,
        sender_key_id_mldsa65: &str,
        binary_frame: &[u8],
    ) -> Result<Vec<u8>, BusV4Error> {
        Self::from_binary_frame_with_note(room, sender_key_id_mldsa65, binary_frame, None)
    }

    pub fn from_binary_frame_with_note(
        room: &str,
        sender_key_id_mldsa65: &str,
        binary_frame: &[u8],
        pad_note: Option<String>,
    ) -> Result<Vec<u8>, BusV4Error> {
        if binary_frame.len() > MAX_V4_BINARY_FRAME_BYTES {
            return Err(BusV4Error::BinaryFrameTooLarge);
        }
        let frame_b64url = URL_SAFE_NO_PAD.encode(binary_frame);
        if frame_b64url.len() > MAX_V4_FRAME_B64URL_BYTES {
            return Err(BusV4Error::BinaryFrameTooLarge);
        }
        let env = Self {
            schema: BUS_ENVELOPE_V4_SCHEMA.to_owned(),
            sig_version: BUS_SIG_V4_DOMAIN.to_owned(),
            room: room.to_owned(),
            sender_key_id_mldsa65: sender_key_id_mldsa65.to_owned(),
            frame_b64url,
            pad_note,
        };
        let encoded = serde_json::to_vec(&env).map_err(|_| BusV4Error::Malformed)?;
        if encoded.len() > MAX_V4_JSON_ENVELOPE_BYTES {
            return Err(BusV4Error::JsonEnvelopeTooLarge);
        }
        Ok(encoded)
    }

    /// Encodes a signed `BusMessage` into a `<= 64 KiB` binary frame and wraps it in a `<= 96 KiB`
    /// `BusEnvelopeV4` binding `room` and `sender_key_id_mldsa65`.
    pub fn from_signed_message(msg: &BusMessage) -> Result<Vec<u8>, BusV4Error> {
        let kid = msg
            .sender_key_id_mldsa65
            .as_deref()
            .ok_or(BusV4Error::Malformed)?;
        let binary_frame = serde_json::to_vec(msg).map_err(|_| BusV4Error::Malformed)?;
        Self::from_binary_frame(&msg.room, kid, &binary_frame)
    }

    pub fn parse_and_decode(json_bytes: &[u8]) -> Result<(Self, Vec<u8>), BusV4Error> {
        if json_bytes.len() > MAX_V4_JSON_ENVELOPE_BYTES {
            return Err(BusV4Error::JsonEnvelopeTooLarge);
        }
        let env: Self = serde_json::from_slice(json_bytes).map_err(|_| BusV4Error::Malformed)?;
        if env.schema != BUS_ENVELOPE_V4_SCHEMA
            || env.sig_version != BUS_SIG_V4_DOMAIN
            || env.frame_b64url.len() > MAX_V4_FRAME_B64URL_BYTES
            || env.frame_b64url.contains('=')
        {
            return Err(BusV4Error::Malformed);
        }
        let raw = URL_SAFE_NO_PAD
            .decode(&env.frame_b64url)
            .map_err(|_| BusV4Error::Malformed)?;
        if raw.len() > MAX_V4_BINARY_FRAME_BYTES || URL_SAFE_NO_PAD.encode(&raw) != env.frame_b64url
        {
            return Err(BusV4Error::BinaryFrameTooLarge);
        }
        Ok((env, raw))
    }

    /// Parses a `BusEnvelopeV4`, decodes its signed `BusMessage` payload, verifies envelope
    /// metadata (`room`, `sender_key_id_mldsa65`) equals the signed fields inside the frame, and
    /// cryptographically verifies the message under `roster`, `policy`, and `now_unix`.
    pub fn parse_and_verify_message(
        json_bytes: &[u8],
        roster: &VerifiedOfflineRoster,
        policy: BusV4Policy,
        now_unix: u64,
    ) -> Result<(Self, BusMessage), BusV4Error> {
        let (env, raw) = Self::parse_and_decode(json_bytes)?;
        let msg: BusMessage = serde_json::from_slice(&raw).map_err(|_| BusV4Error::Malformed)?;
        if env.room != msg.room
            || msg.sender_key_id_mldsa65.as_deref() != Some(env.sender_key_id_mldsa65.as_str())
        {
            return Err(BusV4Error::EnvelopeMetadataMismatch);
        }
        verify_bus_message_policy(&msg, roster, policy, now_unix)?;
        Ok((env, msg))
    }
}

/// Complete JSONL journal row (`<= 128 KiB` **including trailing LF `\n`**).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BusJournalRowV4 {
    pub schema: String,
    pub seq: u64,
    pub envelope: BusEnvelopeV4,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_note: Option<String>,
}

impl BusJournalRowV4 {
    pub fn encode_jsonl_line(seq: u64, envelope_json_bytes: &[u8]) -> Result<Vec<u8>, BusV4Error> {
        Self::encode_jsonl_line_with_note(seq, envelope_json_bytes, None)
    }

    pub fn encode_jsonl_line_with_note(
        seq: u64,
        envelope_json_bytes: &[u8],
        audit_note: Option<String>,
    ) -> Result<Vec<u8>, BusV4Error> {
        let (envelope, _raw) = BusEnvelopeV4::parse_and_decode(envelope_json_bytes)?;
        let row = Self {
            schema: BUS_JOURNAL_ROW_V4_SCHEMA.to_owned(),
            seq,
            envelope,
            audit_note,
        };
        let mut line = serde_json::to_vec(&row).map_err(|_| BusV4Error::Malformed)?;
        line.push(b'\n');
        if line.len() > MAX_V4_JOURNAL_ROW_BYTES {
            return Err(BusV4Error::JournalRowTooLarge);
        }
        Ok(line)
    }

    pub fn parse_jsonl_line(line_with_lf: &[u8]) -> Result<(Self, Vec<u8>), BusV4Error> {
        if line_with_lf.len() > MAX_V4_JOURNAL_ROW_BYTES {
            return Err(BusV4Error::JournalRowTooLarge);
        }
        if !line_with_lf.ends_with(b"\n") {
            return Err(BusV4Error::Malformed);
        }
        let trimmed = &line_with_lf[..line_with_lf.len() - 1];
        if trimmed.contains(&b'\n') {
            return Err(BusV4Error::Malformed);
        }
        let row: Self = serde_json::from_slice(trimmed).map_err(|_| BusV4Error::Malformed)?;
        if row.schema != BUS_JOURNAL_ROW_V4_SCHEMA {
            return Err(BusV4Error::Malformed);
        }
        let env_json = serde_json::to_vec(&row.envelope).map_err(|_| BusV4Error::Malformed)?;
        let (_env, raw) = BusEnvelopeV4::parse_and_decode(&env_json)?;
        Ok((row, raw))
    }
}

/// Fail-closed cohort release transition gate (`CHWG-PQC-01` Check #10):
/// binds each required cohort `host` to its OWN designated `seat` in `VerifiedOfflineRoster`,
/// refusing `strict_pqc` until every `(host, expected_seat)` pair has emitted a cryptographically
/// verified `RELEASE_INSTALLED` bus message naming `target_release_sha`.
#[derive(Debug, Clone)]
pub struct ReleaseTransitionGate {
    pub target_release_sha: String,
    /// `host_name -> required_seat_uppercase` (distinct seat per host; no cross-host attestation).
    pub required_host_seats: std::collections::BTreeMap<String, String>,
}

impl ReleaseTransitionGate {
    pub fn new(
        target_release_sha: impl Into<String>,
        required_host_seats: &[(&str, &str)],
    ) -> Self {
        Self {
            target_release_sha: target_release_sha.into(),
            required_host_seats: required_host_seats
                .iter()
                .map(|(h, s)| ((*h).to_owned(), s.trim().to_ascii_uppercase()))
                .collect(),
        }
    }

    /// Evaluates signed `RELEASE_INSTALLED` bus messages against `roster` and returns `Ok(())`
    /// ONLY when every required host has a valid `chinwag-bus-sig-v4` `RELEASE_INSTALLED` receipt
    /// signed by THAT host's designated seat naming `self.target_release_sha`.
    pub fn verify_strict_pqc_ready(
        &self,
        messages: &[BusMessage],
        roster: &VerifiedOfflineRoster,
        now_unix: u64,
    ) -> Result<(), BusV4Error> {
        if self.target_release_sha.len() != 40
            || !self
                .target_release_sha
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || self.required_host_seats.is_empty()
            || self.required_host_seats.iter().any(|(host, seat)| {
                host.trim().is_empty()
                    || host.chars().any(char::is_control)
                    || seat.trim().is_empty()
            })
        {
            return Err(BusV4Error::Malformed);
        }
        // Require distinct seats per host so one compromised host cannot attest another.
        let unique_seats: BTreeSet<&str> = self
            .required_host_seats
            .values()
            .map(String::as_str)
            .collect();
        if unique_seats.len() != self.required_host_seats.len() {
            return Err(BusV4Error::Malformed);
        }
        let mut confirmed_hosts = BTreeSet::new();
        for msg in messages {
            if msg.room != "#all" {
                continue;
            }
            if verify_bus_message_v4_with_roster(msg, roster, BusV4Policy::DualTransition, now_unix)
                .is_err()
            {
                continue;
            }
            let sender_seat = msg
                .sender
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            let mut is_installed = false;
            let mut host: Option<&str> = None;
            let mut sha: Option<&str> = None;
            for line in msg.body.lines() {
                let line = line.trim();
                if line == "event=RELEASE_INSTALLED" {
                    is_installed = true;
                } else if let Some(v) = line.strip_prefix("host=") {
                    host = Some(v);
                } else if let Some(v) = line.strip_prefix("release_sha=") {
                    sha = Some(v);
                }
            }
            if is_installed
                && sha == Some(self.target_release_sha.as_str())
                && let Some(h) = host
                && self
                    .required_host_seats
                    .get(h)
                    .is_some_and(|expected_seat| expected_seat == &sender_seat)
            {
                confirmed_hosts.insert(h.to_owned());
            }
        }
        if confirmed_hosts.len() == self.required_host_seats.len() {
            Ok(())
        } else {
            Err(BusV4Error::CohortNotReady)
        }
    }
}

/// Add v4 to the publisher's exact Ed25519-signed manifest. A host and commit
/// alone cannot represent a release (the artifact digests and size are required).
pub fn dual_sign_release_manifest(
    mut message: BusMessage,
    seed: &MlDsa65Seed,
) -> Result<BusMessage, BusV4Error> {
    use crate::release_sync::{RELEASE_BUILT_PREFIX, ReleaseManifestV1};
    let manifest: ReleaseManifestV1 = serde_json::from_str(
        message
            .body
            .strip_prefix(RELEASE_BUILT_PREFIX)
            .ok_or(BusV4Error::Malformed)?,
    )
    .map_err(|_| BusV4Error::Malformed)?;
    manifest
        .validate_structural()
        .map_err(|_| BusV4Error::Malformed)?;
    if message.room != "#all"
        || message.signature_ed25519.is_none()
        || message.pubkey_ed25519.is_none()
        || message.digest_sha256 != message_digest(&message)
        || message.id != format!("bus-{}-{}", message.ts_unix, &message.digest_sha256[..8])
    {
        return Err(BusV4Error::WitnessMismatch);
    }
    sign_bus_message_v4(&mut message, seed)?;
    Ok(message)
}

/// Compatibility probe for standalone readers and transport tests. The old
/// call shape supplies no artifact, so use the host bytes as the fixture and
/// refuse production seat credentials. Real releases use [`dual_sign_release_manifest`].
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn emit_dual_signed_release_built(
    seq: u64,
    ts_unix: u64,
    ts_iso: impl Into<String>,
    sender: impl Into<String>,
    host: &str,
    release_sha: &str,
    ed: &iroh::SecretKey,
    seed: &MlDsa65Seed,
) -> Result<BusMessage, BusV4Error> {
    use crate::release_sync::{self, CURRENT_TARGET_TRIPLE, ReleaseManifestV1};
    if release_sha.len() != 40
        || !release_sha
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || host.trim().is_empty()
        || host.chars().any(char::is_control)
    {
        return Err(BusV4Error::Malformed);
    }
    let sha256 = hex::encode(release_sync::compute_sha256_bytes(host.as_bytes()));
    let manifest = ReleaseManifestV1 {
        schema: release_sync::RELEASE_MANIFEST_SCHEMA.into(),
        binary: "chinwag".into(),
        target_triple: CURRENT_TARGET_TRIPLE.into(),
        git_commit: release_sha.into(),
        commit_epoch: ts_unix,
        built_at_ms: ts_unix.checked_mul(1000).ok_or(BusV4Error::Malformed)?,
        artifact_key: release_sync::expected_artifact_key(
            "chinwag",
            CURRENT_TARGET_TRIPLE,
            &sha256,
        ),
        sha256,
        blake3: blake3::hash(host.as_bytes()).to_hex().to_string(),
        size_bytes: host.len() as u64,
        rollback: false,
    };
    let actor = ActorAddress::parse(&sender.into()).map_err(|_| BusV4Error::InvalidActor)?;
    match KeyBijectionValidator::load_configured() {
        Ok(registry) if !registry.verify(actor.seat(), ed.public().as_bytes()) => {}
        Err(TrustAnchorError::Missing) => {}
        _ => return Err(BusV4Error::WitnessMismatch),
    }
    let mut msg = release_sync::sign_release_manifest(
        &actor,
        &manifest,
        &ed25519_dalek::SigningKey::from_bytes(&ed.to_bytes()),
        seq,
        ts_unix,
        ts_iso.into(),
    )
    .map_err(|_| BusV4Error::Malformed)?;
    msg.sig_verified = false;
    dual_sign_release_manifest(msg, seed)
}

#[cfg(test)]
mod policy_fixture {
    use super::*;

    /// The sender that `bus_wait_cli.rs` hard-codes in its own fixture messages.
    const WAIT_SENDER: &str = "INFRAJR";

    /// Exercise real environment selection in isolated children. Test threads
    /// never race on process-global configuration or access the operator's keys.
    pub(crate) enum PolicyCases {
        Wait,
        Publisher,
        Receiver,
    }

    pub(crate) fn run_policy_cases(cases: PolicyCases) -> Option<std::path::PathBuf> {
        use chinwag_pqc::slhdsa::SlhDsa192sSigningKey;
        use chinwag_pqc::trust::{
            HostAuthorityV2, OfflineRosterBundleV2, RootTrustPinFile, RosterEntryV2,
        };
        use std::{fs, process::Command};
        if let Some(dir) = std::env::var_os("CHINWAG_TEST_POLICY_DIR") {
            return Some(dir.into());
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let root = SlhDsa192sSigningKey::generate().unwrap();
        let pin = RootTrustPinFile::new(&root.verifying_key(), None, 2, 3).unwrap();
        fs::write(dir.join("pin"), serde_json::to_vec(&pin).unwrap()).unwrap();
        let now = crate::release_sync::now_unix_ms() / 1000;
        let mut entries = vec![];
        let sender = match cases {
            PolicyCases::Wait => WAIT_SENDER,
            _ => "RELEASER",
        };
        for (seat, role, name) in [
            (sender, BUS_SIGNING_ROLE, "bus.seed"),
            (sender, RELEASE_SIGNING_ROLE, "release.seed"),
            ("OWNER", "enrollment_authority", "owner.seed"),
        ] {
            let seed = MlDsa65Seed::generate().unwrap();
            seed.write_new_0600_file_nofollow(&dir.join(name)).unwrap();
            entries.push(
                RosterEntryV2::new(seat, role, 1, &seed.verifying_key(), now - 1, now + 3600)
                    .unwrap(),
            );
        }
        let (_, roster) = OfflineRosterBundleV2::sign_new(
            &root,
            2,
            2,
            now - 1,
            now + 3600,
            None,
            None,
            entries.clone(),
            vec![],
        )
        .unwrap();
        fs::write(dir.join("roster"), roster).unwrap();
        if matches!(cases, PolicyCases::Wait) {
            entries.retain(|entry| entry.role == "enrollment_authority");
            let (_, revoked) = OfflineRosterBundleV2::sign_new(
                &root,
                3,
                2,
                now - 1,
                now + 3600,
                None,
                None,
                entries,
                vec![],
            )
            .unwrap();
            fs::write(dir.join("sender-removed"), revoked).unwrap();
            let authority = HostAuthorityV2::sign_new(&root, 3, vec![], vec![]).unwrap();
            fs::write(
                dir.join("authority"),
                serde_json::to_vec(&authority).unwrap(),
            )
            .unwrap();
        }
        let policies: &[&str] = match cases {
            PolicyCases::Receiver => &["unset"],
            PolicyCases::Publisher => &["dual_transition", "strict_pqc", "missing_transition"],
            PolicyCases::Wait => &["dual_transition", "strict_pqc"],
        };
        for &policy in policies {
            let home = dir.join(policy);
            fs::create_dir(&home).unwrap();
            let mut child = Command::new(std::env::current_exe().unwrap());
            child
                .args(["--exact", std::thread::current().name().unwrap()])
                .env("HOME", &home)
                .env("CHINWAG_TEST_POLICY_DIR", &dir)
                .env("CHINWAG_PQC_ROOT_PIN", dir.join("pin"))
                .env("CHINWAG_PQC_ROSTER", dir.join("roster"))
                .env_remove("CHINWAG_RELEASE_MLDSA65_SEED")
                .env_remove(crate::seat_pubkey_registry::ALLOWED_SIGNERS_ENV)
                .env_remove("CHINWAG_RELEASE_SIG_POLICY")
                .env_remove("CHINWAG_RELEASE_TRANSITION_SHA");
            match cases {
                PolicyCases::Wait => {
                    let roster = home.join("roster");
                    fs::copy(dir.join("roster"), &roster).unwrap();
                    child
                        .env("CHINWAG_PQC_ROSTER", roster)
                        .env("CHINWAG_BUS_SIG_POLICY", policy);
                }
                PolicyCases::Publisher => {
                    child
                        .env("CHINWAG_RELEASE_MLDSA65_SEED", home.join("publisher.seed"))
                        .env("CHINWAG_RELEASE_COHORT", r#"{"studio":"RELEASER"}"#);
                    if policy == "missing_transition" {
                        child.env("CHINWAG_RELEASE_SIG_POLICY", "strict_pqc");
                    } else {
                        child.env("CHINWAG_RELEASE_SIG_POLICY", policy).env(
                            "CHINWAG_RELEASE_TRANSITION_SHA",
                            "525acf5de04899824bf55fffcab561247ba94e1c",
                        );
                    }
                }
                PolicyCases::Receiver => {}
            }
            let output = child.output().unwrap();
            let log = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && log.contains("1 passed"),
                "{policy}: {log} {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        None
    }
}
#[cfg(test)]
pub(crate) use policy_fixture::{PolicyCases, run_policy_cases};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus_federation::{
        BoundedIngress, FederationEffects, FederationSink, IngressError, IngressLimits,
        IngressOutcome, SinkDisposition, same_immutable_original,
    };
    use crate::bus_wait_core::Cursor;
    use crate::bus_wait_grant::{Authority, HostGrant, owner_payload};
    use crate::bus_wait_message::hex as hex_encode;
    use chinwag_pqc::mldsa::MlDsa65PublicKey;
    use chinwag_pqc::slhdsa::SlhDsa192sSigningKey;
    use chinwag_pqc::trust::{OfflineRosterBundleV2, RosterEntryV2};
    use iroh::SecretKey;
    use std::collections::BTreeMap;

    const TEST_NOW: u64 = 1_798_000_500;

    fn make_verified_roster(
        entries: Vec<(&str, &MlDsa65PublicKey, u64, u64)>,
        bundle_expires: u64,
    ) -> VerifiedOfflineRoster {
        let root = SlhDsa192sSigningKey::kat_keygen_internal(&[0x11; 24], &[0x22; 24], &[0x33; 24])
            .unwrap();
        let roster_entries: Vec<RosterEntryV2> = entries
            .into_iter()
            .map(|(seat, pk, nb, na)| {
                RosterEntryV2::new(seat.to_uppercase(), BUS_SIGNING_ROLE, 1, pk, nb, na).unwrap()
            })
            .collect();
        let (_bundle, raw_bytes) = OfflineRosterBundleV2::sign_new(
            &root,
            1,
            1,
            1_798_000_000,
            bundle_expires,
            None,
            None,
            roster_entries,
            vec![],
        )
        .unwrap();
        OfflineRosterBundleV2::verify_bytes(&raw_bytes, &root.verifying_key(), 1, None, TEST_NOW)
            .unwrap()
    }

    fn sample_v4_message(seq: u64, body: String, seed: &MlDsa65Seed) -> BusMessage {
        let mut msg = BusMessage {
            id: "placeholder".to_owned(),
            seq,
            ts_unix: 1_798_000_000 + seq,
            ts_iso: "2026-12-24T20:00:00Z".into(),
            room: "#eng".into(),
            sender: "PLANNER-1#5b7a79c5635207d8287ece79686f4ec2".into(),
            sender_cast: "PLANNER-1".into(),
            sender_endpoint_id: "e00880a1a3660000111122223333444455556666777788889999aaaabbbbcccc"
                .into(),
            to: Some(
                "@BUILDER#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444,@REVIEWER#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad445"
                    .into(),
            ),
            task_id: Some("CHWG-PQC-01".into()),
            body,
            digest_sha256: String::new(),
            pubkey_ed25519: None,
            signature_ed25519: None,
            sig_version: None,
            sender_key_id_mldsa65: None,
            signature_mldsa65_b64url: None,
            sig_verified: false,
        };
        sign_bus_message_v4(&mut msg, seed).unwrap();
        msg
    }

    struct MemSink {
        next_seq: u64,
        stored: BTreeMap<String, (u64, BusMessage)>,
    }
    impl FederationSink for MemSink {
        type Error = &'static str;
        fn persist_if_absent(
            &mut self,
            message: &BusMessage,
        ) -> Result<SinkDisposition, Self::Error> {
            if let Some((seq, prev)) = self.stored.get(&message.id) {
                if same_immutable_original(prev, message) {
                    return Ok(SinkDisposition::ExactReplay {
                        local_sequence: *seq,
                    });
                }
                return Ok(SinkDisposition::Conflict);
            }
            self.next_seq += 1;
            let seq = self.next_seq;
            self.stored
                .insert(message.id.clone(), (seq, message.clone()));
            Ok(SinkDisposition::Stored {
                local_sequence: seq,
            })
        }
        fn verify_exact_replay(
            &mut self,
            message: &BusMessage,
            expected_sequence: u64,
        ) -> Result<bool, Self::Error> {
            Ok(self.stored.get(&message.id).is_some_and(|(seq, prev)| {
                *seq == expected_sequence && same_immutable_original(prev, message)
            }))
        }
    }

    struct NoopEffects;
    impl FederationEffects for NoopEffects {
        type Error = &'static str;
        fn on_stored(&mut self, _message: &BusMessage) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    #[test]
    fn check_07_verified_roster_expiry_endpoint_binding_and_anti_downgrade() {
        let seed = MlDsa65Seed::from_bytes([0x42; 32]).unwrap();
        let pk = seed.verifying_key();
        let roster = make_verified_roster(
            vec![("PLANNER-1", &pk, 1_798_000_000, 1_798_001_000)],
            1_798_002_000,
        );

        let msg = sample_v4_message(1, "hello PQC bus v4".into(), &seed);
        // Valid inside window
        verify_bus_message_policy(&msg, &roster, BusV4Policy::StrictPqcOnly, TEST_NOW).unwrap();
        verify_bus_message_policy(&msg, &roster, BusV4Policy::DualTransition, TEST_NOW).unwrap();

        // H-1: key expiry & bundle expiry MUST fail closed!
        assert_eq!(
            verify_bus_message_v4_with_roster(
                &msg,
                &roster,
                BusV4Policy::StrictPqcOnly,
                1_798_001_001
            ),
            Err(BusV4Error::KeyExpiredOrNotYetValid)
        );
        assert_eq!(
            verify_bus_message_v4_with_roster(
                &msg,
                &roster,
                BusV4Policy::StrictPqcOnly,
                1_798_002_001
            ),
            Err(BusV4Error::RosterExpired)
        );

        // H-2: MITM mutating sender_endpoint_id + recomputing digest/id MUST fail signature!
        let mut spoofed_ep = msg.clone();
        spoofed_ep.sender_endpoint_id = "f".repeat(64);
        spoofed_ep.digest_sha256 = message_digest(&spoofed_ep);
        spoofed_ep.id = format!(
            "bus-{}-{}",
            spoofed_ep.ts_unix,
            &spoofed_ep.digest_sha256[..8]
        );
        assert_eq!(
            verify_bus_message_v4_with_roster(
                &spoofed_ep,
                &roster,
                BusV4Policy::StrictPqcOnly,
                TEST_NOW
            ),
            Err(BusV4Error::InvalidSignature)
        );

        // H-2 dual-mode closure: stuffing forged/unverified Ed25519 fields onto a valid v4 message
        // MUST fail closed in BOTH StrictPqcOnly AND DualTransition!
        let mut with_legacy = msg.clone();
        with_legacy.pubkey_ed25519 = Some("a".repeat(64));
        with_legacy.signature_ed25519 = Some("b".repeat(128));
        assert_eq!(
            verify_bus_message_policy(&with_legacy, &roster, BusV4Policy::StrictPqcOnly, TEST_NOW),
            Err(BusV4Error::LegacyRejectedInStrictMode)
        );
        assert_eq!(
            verify_bus_message_policy(&with_legacy, &roster, BusV4Policy::DualTransition, TEST_NOW),
            Err(BusV4Error::WitnessMismatch)
        );

        // M-1: Anti-downgrade: corrupted v4 signature on a dual-signed message MUST NOT fall back to v2!
        let mut corrupted_v4 = with_legacy;
        let mut sig_bytes = corrupted_v4
            .signature_mldsa65_b64url
            .clone()
            .unwrap()
            .into_bytes();
        sig_bytes[0] = if sig_bytes[0] == b'A' { b'B' } else { b'A' };
        corrupted_v4.signature_mldsa65_b64url = Some(String::from_utf8(sig_bytes).unwrap());
        assert!(
            verify_bus_message_policy(
                &corrupted_v4,
                &roster,
                BusV4Policy::DualTransition,
                TEST_NOW
            )
            .is_err()
        );

        // OriginalWitnesses conflict detection
        let limits = IngressLimits::try_new(64, 1024 * 1024, 128 * 1024).unwrap();
        let mut ingress = BoundedIngress::new(limits);
        let mut sink = MemSink {
            next_seq: 0,
            stored: BTreeMap::new(),
        };
        let mut effects = NoopEffects;
        assert_eq!(
            ingress.ingest(&msg, &mut sink, &mut effects).unwrap(),
            IngressOutcome::Stored { local_sequence: 1 }
        );
        let mut tampered_sig = msg.clone();
        tampered_sig.signature_mldsa65_b64url = Some("A".repeat(ML_DSA_65_SIG_B64URL_LEN));
        assert_eq!(
            ingress.ingest(&tampered_sig, &mut sink, &mut effects),
            Err(IngressError::ConflictingOriginal)
        );
    }

    #[test]
    fn check_07_exact_64k_96k_128k_signed_objects_and_plus_one_refusal() {
        let seed = MlDsa65Seed::from_bytes([0x55; 32]).unwrap();
        let pk = seed.verifying_key();
        let roster = make_verified_roster(
            vec![("PLANNER-1", &pk, 1_798_000_000, 1_900_000_000)],
            1_900_000_000,
        );

        // 1. Construct a REAL signed Unicode/quoted multi-recipient BusMessage whose exact
        // serialized binary frame is EXACTLY 65,536 bytes!
        let prefix = "日本語 \"quotes\" \\backslash\\ |pipes| 🦀 — ";
        let probe = sample_v4_message(10, prefix.to_owned(), &seed);
        let probe_len = serde_json::to_vec(&probe).unwrap().len();
        let pad_needed = MAX_V4_BINARY_FRAME_BYTES - probe_len;
        let exact_64k_msg =
            sample_v4_message(10, format!("{prefix}{}", "z".repeat(pad_needed)), &seed);
        let exact_64k_bytes = serde_json::to_vec(&exact_64k_msg).unwrap();
        assert_eq!(
            exact_64k_bytes.len(),
            MAX_V4_BINARY_FRAME_BYTES,
            "signed BusMessage binary frame must hit exact 65,536 B"
        );
        verify_bus_message_policy(
            &exact_64k_msg,
            &roster,
            BusV4Policy::StrictPqcOnly,
            TEST_NOW,
        )
        .unwrap();

        // +1 B signed BusMessage (65,537 B) MUST fail closed with BinaryFrameTooLarge!
        let over_64k_msg =
            sample_v4_message(10, format!("{prefix}{}", "z".repeat(pad_needed + 1)), &seed);
        assert_eq!(
            serde_json::to_vec(&over_64k_msg).unwrap().len(),
            MAX_V4_BINARY_FRAME_BYTES + 1
        );
        assert_eq!(
            BusEnvelopeV4::from_signed_message(&over_64k_msg),
            Err(BusV4Error::BinaryFrameTooLarge)
        );

        // 2. Construct a valid BusEnvelopeV4 wrapping the exact 64 KiB signed message and hitting
        // EXACTLY 98,304 bytes (96 KiB), plus exact +1 B (98,305 B) refusal!
        let kid = exact_64k_msg.sender_key_id_mldsa65.as_deref().unwrap();
        let base_env = BusEnvelopeV4::from_binary_frame_with_note(
            &exact_64k_msg.room,
            kid,
            &exact_64k_bytes,
            Some(String::new()),
        )
        .unwrap();
        let env_pad_needed = MAX_V4_JSON_ENVELOPE_BYTES - base_env.len();
        let exact_96k_env = BusEnvelopeV4::from_binary_frame_with_note(
            &exact_64k_msg.room,
            kid,
            &exact_64k_bytes,
            Some("e".repeat(env_pad_needed)),
        )
        .unwrap();
        assert_eq!(exact_96k_env.len(), MAX_V4_JSON_ENVELOPE_BYTES);
        let (_parsed_env, verified_msg) = BusEnvelopeV4::parse_and_verify_message(
            &exact_96k_env,
            &roster,
            BusV4Policy::StrictPqcOnly,
            TEST_NOW,
        )
        .unwrap();
        assert_eq!(verified_msg.id, exact_64k_msg.id);

        // Envelope metadata tampering (wrong room) MUST fail closed!
        let mut wrong_room_env = exact_96k_env.clone();
        let env_str = String::from_utf8(wrong_room_env)
            .unwrap()
            .replacen("#eng", "#ops", 1);
        wrong_room_env = env_str.into_bytes();
        assert_eq!(
            BusEnvelopeV4::parse_and_verify_message(
                &wrong_room_env,
                &roster,
                BusV4Policy::StrictPqcOnly,
                TEST_NOW
            )
            .unwrap_err(),
            BusV4Error::EnvelopeMetadataMismatch
        );

        // Exact +1 B JSON envelope (98,305 B) MUST fail closed!
        assert_eq!(
            BusEnvelopeV4::from_binary_frame_with_note(
                &exact_64k_msg.room,
                kid,
                &exact_64k_bytes,
                Some("e".repeat(env_pad_needed + 1)),
            ),
            Err(BusV4Error::JsonEnvelopeTooLarge)
        );

        // 3. Construct a valid JSONL journal row wrapping the exact 96 KiB envelope and hitting
        // EXACTLY 131,072 bytes (128 KiB INCLUDING trailing `\n`), plus exact +1 B (131,073 B) refusal!
        let base_row =
            BusJournalRowV4::encode_jsonl_line_with_note(10, &exact_96k_env, Some(String::new()))
                .unwrap();
        let row_pad_needed = MAX_V4_JOURNAL_ROW_BYTES - base_row.len();
        let exact_128k_row = BusJournalRowV4::encode_jsonl_line_with_note(
            10,
            &exact_96k_env,
            Some("r".repeat(row_pad_needed)),
        )
        .unwrap();
        assert_eq!(exact_128k_row.len(), MAX_V4_JOURNAL_ROW_BYTES);
        assert!(exact_128k_row.ends_with(b"\n"));
        let (parsed_row, decoded_raw) = BusJournalRowV4::parse_jsonl_line(&exact_128k_row).unwrap();
        assert_eq!(parsed_row.seq, 10);
        assert_eq!(decoded_raw, exact_64k_bytes);

        // Exact +1 B JSONL row (131,073 B) MUST fail closed!
        assert_eq!(
            BusJournalRowV4::encode_jsonl_line_with_note(
                10,
                &exact_96k_env,
                Some("r".repeat(row_pad_needed + 1)),
            ),
            Err(BusV4Error::JournalRowTooLarge)
        );

        eprintln!(
            "CHECK_07_EXACT_BOUNDARIES_OK bin={} env={} row_with_lf={}",
            exact_64k_bytes.len(),
            exact_96k_env.len(),
            exact_128k_row.len()
        );
    }

    #[test]
    fn check_07_production_cursor_scan_v4_policy_and_check_10_release_transition_gate() {
        let sender_seed = MlDsa65Seed::from_bytes([0x77; 32]).unwrap();
        let sender_pk = sender_seed.verifying_key();
        let roster = make_verified_roster(
            vec![("PLANNER-1", &sender_pk, 1_798_000_000, 1_900_000_000)],
            1_900_000_000,
        );

        // Build valid HostGrant
        let owner = SecretKey::generate();
        let recipient = "BUILDER#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444";
        let mut authority = Authority {
            schema: "chinwag.host.authority.v1".into(),
            min_authority_epoch: 1,
            revoked_grant_ids: vec![],
            issuer_pubkey_ed25519: owner.public().to_string(),
            issuer_signature_ed25519: String::new(),
        };
        authority.issuer_signature_ed25519 = hex_encode(
            &owner
                .sign(&owner_payload("chinwag-host-authority-v1|", &authority).unwrap())
                .to_bytes(),
        );
        let mut grant = HostGrant {
            schema: "chinwag.host.enrollment.v3".into(),
            grant_id: "grant-check-07-v4-prod".into(),
            authority_epoch: 1,
            actor: recipient.into(),
            host_kind: "codex_app_server".into(),
            host_version: "0.1.0".into(),
            host_node: Some("node-2".into()),
            conversation_id: "01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444".into(),
            supports_idempotent_admission_lookup: true,
            allow_legacy_plaintext: false,
            owner: owner.public().to_string(),
            granted_capabilities: vec!["bus_wait".into(), "same_chat_wake".into()],
            allowed_rooms: vec!["#eng".into()],
            allowed_tasks: vec!["CHWG-PQC-01".into()],
            max_turns_quota: 32,
            enrolled_at_unix: 1_700_000_000,
            expires_at_unix: 1_900_000_000,
            issuer_pubkey_ed25519: owner.public().to_string(),
            issuer_signature_ed25519: String::new(),
        };
        grant.issuer_signature_ed25519 = hex_encode(
            &owner
                .sign(&owner_payload("chinwag-host-enrollment-v3|", &grant).unwrap())
                .to_bytes(),
        );
        grant
            .verify(&authority, owner.public(), recipient, TEST_NOW)
            .unwrap();

        // 16 small + 6 large (52 KiB) PQ messages verified via PRODUCTION Cursor::scan_with_v4_policy!
        let mut rows = Vec::new();
        for i in 1..=22u64 {
            let text = if i <= 16 {
                format!("small-v4-{i}")
            } else {
                format!("large-v4-{i}-{}", "X".repeat(52_000))
            };
            let body = serde_json::json!({
                "event_kind": "chat_message",
                "reply_policy": "ReplyRequired",
                "schema": "chinwag.bus.body.v1",
                "text": text,
            })
            .to_string();
            let mut m = BusMessage {
                id: "placeholder".to_owned(),
                seq: i,
                ts_unix: 1_798_000_000 + i,
                ts_iso: "2026-12-24T20:00:00Z".into(),
                room: "#eng".into(),
                sender: "PLANNER-1#5b7a79c5635207d8287ece79686f4ec2".into(),
                sender_cast: "PLANNER-1".into(),
                sender_endpoint_id: "e".repeat(64),
                to: Some(recipient.to_owned()),
                task_id: Some("CHWG-PQC-01".into()),
                body,
                digest_sha256: String::new(),
                pubkey_ed25519: None,
                signature_ed25519: None,
                sig_version: None,
                sender_key_id_mldsa65: None,
                signature_mldsa65_b64url: None,
                sig_verified: false,
            };
            sign_bus_message_v4(&mut m, &sender_seed).unwrap();
            rows.push(m);
        }

        let mut cursor = Cursor::new(&grant, "grant-digest-07".into(), "drain_all".into());
        let mut delivered_ids = BTreeSet::new();
        let mut batches_observed = 0usize;

        for step in 0..10u64 {
            let changed = cursor
                .scan_with_v4_policy(
                    &rows,
                    &grant,
                    &roster,
                    BusV4Policy::StrictPqcOnly,
                    TEST_NOW + step,
                )
                .unwrap();
            if !changed {
                break;
            }
            let persisted = serde_json::to_vec(&cursor).unwrap();
            cursor = serde_json::from_slice(&persisted).unwrap();

            while !cursor.pending_deliveries.is_empty() {
                batches_observed += 1;
                for m in &cursor.pending_deliveries[0].messages {
                    assert!(delivered_ids.insert(m.id.clone()));
                }
                let adm = format!("adm-{batches_observed}");
                let turn = format!("turn-{batches_observed}");
                cursor
                    .reserve(0, format!("tok-hash-{batches_observed}"))
                    .unwrap();
                cursor
                    .acknowledge(0, "HOST_ADMITTED", Some(&adm), None, TEST_NOW + 10 + step)
                    .unwrap();
                cursor
                    .acknowledge(
                        0,
                        "HOST_TURN_STARTED",
                        Some(&adm),
                        Some(&turn),
                        TEST_NOW + 11 + step,
                    )
                    .unwrap();
                cursor
                    .acknowledge(
                        0,
                        "PROCESSED",
                        Some(&adm),
                        Some(&turn),
                        TEST_NOW + 12 + step,
                    )
                    .unwrap();
            }
        }
        assert_eq!(delivered_ids.len(), 22);
        assert!(batches_observed >= 3);

        // Check #10 ReleaseTransitionGate (N-2 per-host seat binding): HELD until node-1-studio
        // (RELEASER) AND node-2-macbook (BUILDER) each sign with their OWN distinct roster key!
        let node2_seed = MlDsa65Seed::from_bytes([0x78; 32]).unwrap();
        let node2_pk = node2_seed.verifying_key();
        let cohort_roster = make_verified_roster(
            vec![
                ("RELEASER", &sender_pk, 1_798_000_000, 1_900_000_000),
                ("BUILDER", &node2_pk, 1_798_000_000, 1_900_000_000),
            ],
            1_900_000_000,
        );
        let target_sha = "925dbcea57ddae4195f97373bb8515ec0dcab11d";
        let gate = ReleaseTransitionGate::new(
            target_sha,
            &[("node-1-studio", "RELEASER"), ("node-2-macbook", "BUILDER")],
        );

        let mut r1 = BusMessage {
            id: "placeholder".into(),
            seq: 101,
            ts_unix: TEST_NOW,
            ts_iso: "2026-12-24T20:08:00Z".into(),
            room: "#all".into(),
            sender: "RELEASER#5b7a79c5635207d8287ece79686f4ec2".into(),
            sender_cast: "RELEASER".into(),
            sender_endpoint_id: "e".repeat(64),
            to: Some("@ALL".into()),
            task_id: Some("CHWG-PQC-01".into()),
            body: format!("event=RELEASE_INSTALLED\nhost=node-1-studio\nrelease_sha={target_sha}"),
            digest_sha256: String::new(),
            pubkey_ed25519: None,
            signature_ed25519: None,
            sig_version: None,
            sender_key_id_mldsa65: None,
            signature_mldsa65_b64url: None,
            sig_verified: false,
        };
        sign_bus_message_v4(&mut r1, &sender_seed).unwrap();

        // N-2 attack: Studio (RELEASER) signing host=node-2-macbook MUST HOLD!
        let mut r2_spoof_host = r1.clone();
        r2_spoof_host.seq = 102;
        r2_spoof_host.ts_unix = TEST_NOW + 1;
        r2_spoof_host.body =
            format!("event=RELEASE_INSTALLED\nhost=node-2-macbook\nrelease_sha={target_sha}");
        sign_bus_message_v4(&mut r2_spoof_host, &sender_seed).unwrap();
        assert_eq!(
            gate.verify_strict_pqc_ready(
                &[r1.clone(), r2_spoof_host],
                &cohort_roster,
                TEST_NOW + 2
            ),
            Err(BusV4Error::CohortNotReady)
        );

        // Genuine Node 2 (BUILDER) receipt -> READY!
        let mut r2 = r1.clone();
        r2.seq = 103;
        r2.ts_unix = TEST_NOW + 2;
        r2.sender = "BUILDER#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444".into();
        r2.sender_cast = "BUILDER".into();
        r2.body = format!("event=RELEASE_INSTALLED\nhost=node-2-macbook\nrelease_sha={target_sha}");
        sign_bus_message_v4(&mut r2, &node2_seed).unwrap();

        gate.verify_strict_pqc_ready(&[r1, r2], &cohort_roster, TEST_NOW + 3)
            .unwrap();

        eprintln!(
            "CHECK_07_PROD_CATCHUP_AND_CHECK_10_GATE_OK delivered={} batches={} gate=READY",
            delivered_ids.len(),
            batches_observed
        );
    }

    #[test]
    fn check_11_h2_ed25519_strip_no_poisoning_and_dual_release_built() {
        let ed_sk = SecretKey::from_bytes(&[0x55; 32]);
        let pqc_seed = MlDsa65Seed::from_bytes([0x66; 32]).unwrap();
        let pqc_pk = pqc_seed.verifying_key();
        let roster = make_verified_roster(
            vec![("RELEASER", &pqc_pk, 1_798_000_000, 1_900_000_000)],
            1_900_000_000,
        );

        let dual_msg = emit_dual_signed_release_built(
            201,
            TEST_NOW,
            "2026-12-24T20:15:00Z",
            "RELEASER#5b7a79c5635207d8287ece79686f4ec2",
            "node-1-studio",
            "e683469b34b57d8889080baaa3e729002984ad35",
            &ed_sk,
            &pqc_seed,
        )
        .unwrap();
        assert!(crate::release_sync::is_release_built_candidate(&dual_msg));
        assert!(dual_msg.pubkey_ed25519.is_some());
        assert!(dual_msg.signature_ed25519.is_some());
        assert_eq!(dual_msg.sig_version.as_deref(), Some(BUS_SIG_V4_DOMAIN));
        // Explicitly verify the legacy Ed25519 transition signature too!
        let ed_sig_bytes: [u8; 64] = hex::decode(dual_msg.signature_ed25519.as_deref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let ed_payload = crate::bus_wait_message::signing_payload(&dual_msg);
        ed_sk
            .public()
            .verify(
                ed_payload.as_bytes(),
                &iroh::Signature::from_bytes(&ed_sig_bytes),
            )
            .unwrap();

        // On-path relay strips legacy Ed25519 fields from the dual-signed v4 message:
        let mut stripped_v4 = dual_msg.clone();
        stripped_v4.pubkey_ed25519 = None;
        stripped_v4.signature_ed25519 = None;

        // Stripped v4 still passes StrictPqcOnly AND DualTransition!
        verify_bus_message_policy(&stripped_v4, &roster, BusV4Policy::StrictPqcOnly, TEST_NOW)
            .unwrap();
        verify_bus_message_policy(&stripped_v4, &roster, BusV4Policy::DualTransition, TEST_NOW)
            .unwrap();

        // Strip closure: ingesting stripped_v4 first and then genuine dual_msg
        // (or vice versa) MUST collapse cleanly to ExactReplay — ZERO ConflictingOriginal poisoning!
        assert!(same_immutable_original(&stripped_v4, &dual_msg));
        assert!(same_immutable_original(&dual_msg, &stripped_v4));

        let mut ingress = BoundedIngress::new(IngressLimits::default());
        let mut sink = MemSink {
            next_seq: 0,
            stored: BTreeMap::new(),
        };
        let mut effects = NoopEffects;
        let first = ingress
            .ingest(&stripped_v4, &mut sink, &mut effects)
            .unwrap();
        assert_eq!(first, IngressOutcome::Stored { local_sequence: 1 });
        let second = ingress.ingest(&dual_msg, &mut sink, &mut effects).unwrap();
        assert_eq!(second, IngressOutcome::ExactReplay { local_sequence: 1 });

        // Forged v4 signature on the same ID MUST STILL produce ConflictingOriginal!
        let mut forged_v4 = stripped_v4.clone();
        let mut sig = forged_v4.signature_mldsa65_b64url.unwrap().into_bytes();
        sig[0] = if sig[0] == b'A' { b'B' } else { b'A' };
        forged_v4.signature_mldsa65_b64url = Some(String::from_utf8(sig).unwrap());
        assert!(!same_immutable_original(&stripped_v4, &forged_v4));
        assert_eq!(
            ingress.ingest(&forged_v4, &mut sink, &mut effects),
            Err(IngressError::ConflictingOriginal)
        );
        eprintln!("CHECK_11_H2_STRIP_AND_DUAL_RELEASE_BUILT_OK");
    }

    #[test]
    fn release_key_signs_only_releases_and_bus_key_never_authorizes_one() {
        let seeds = [0x71, 0x72].map(|b| MlDsa65Seed::from_bytes([b; 32]).unwrap());
        let [bus, release] = &seeds;
        let bus_pk = bus.verifying_key();
        let mut roster = make_verified_roster(
            vec![("RELEASER", &bus_pk, 1_798_000_000, 1_900_000_000)],
            1_900_000_000,
        );
        let mut key = roster.active_keys[&bus_pk.key_id()].clone();
        key.role = RELEASE_SIGNING_ROLE.into();
        key.pubkey = release.verifying_key();
        key.key_id = key.pubkey.key_id();
        roster.active_keys.insert(key.key_id, key);
        let built = |seed: &MlDsa65Seed| {
            emit_dual_signed_release_built(
                1,
                TEST_NOW,
                "fixture",
                "RELEASER#fixture",
                "host-a",
                "e683469b34b57d8889080baaa3e729002984ad35",
                &SecretKey::from_bytes(&[0x73; 32]),
                seed,
            )
            .unwrap()
        };
        let admit = |msg: &BusMessage| {
            verify_bus_message_v4_with_roster(msg, &roster, BusV4Policy::DualTransition, TEST_NOW)
        };
        for seed in &seeds {
            assert_eq!(admit(&built(seed)), Ok(()));
        }
        assert_eq!(
            verify_release_authority_v4(&built(release), &roster, TEST_NOW),
            Ok(())
        );
        assert_eq!(
            verify_release_authority_v4(&built(bus), &roster, TEST_NOW),
            Err(BusV4Error::UnpinnedSender)
        );
        let mut chat = built(release);
        chat.body = "ordinary chat".into();
        sign_bus_message_v4(&mut chat, release).unwrap();
        assert_eq!(admit(&chat), Err(BusV4Error::UnpinnedSender));
        sign_bus_message_v4(&mut chat, bus).unwrap();
        assert_eq!(admit(&chat), Ok(()));
    }
}
