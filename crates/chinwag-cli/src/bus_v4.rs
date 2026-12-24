// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Post-Quantum Bus Wire Signing & Framing (`chinwag-bus-sig-v4`, `ML-DSA-65`)
//! (`CHWG-PQC-01` Wave 2 Check #7 reader/sizing scaffolding — authoritative writer
//! activation remains gated on WORKHORSE Check #2 candidate reconciliation).
//!
//! Exact reconciled byte caps (`CHWG-PQC-01-sizing.csv`):
//! - Binary v4 frame: `<= 64 KiB` (`65,536 B`) -> unpadded `base64url` `<= 87,382 B`.
//! - Encoded JSON envelope (`BusEnvelopeV4`): `<= 96 KiB` (`98,304 B`, `10,922 B` wrapper space).
//! - Complete JSONL journal row **including trailing `\n`**: `<= 128 KiB` (`131,072 B`, `32,768 B` headroom).

#![forbid(unsafe_code)]

use crate::agent_instance::{self, ActorAddress};
use crate::bus_federation::BusMessage;
use crate::bus_wait_message::message_digest;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chinwag_pqc::mldsa::{ML_DSA_65_SIG_B64URL_LEN, MlDsa65Seed, MlDsa65Signature};
use chinwag_pqc::trust::OfflineRosterBundleV2;
use serde::{Deserialize, Serialize};
use std::fmt;
use subtle::ConstantTimeEq;

pub const BUS_SIG_V4_DOMAIN: &str = "chinwag-bus-sig-v4";
pub const BUS_ENVELOPE_V4_SCHEMA: &str = "chinwag.bus.envelope.v4";
pub const BUS_JOURNAL_ROW_V4_SCHEMA: &str = "chinwag.bus.journal-row.v4";
pub const BUS_SIGNING_ROLE: &str = "bus_signing";

/// Hard ceiling (`64 KiB`) on a raw binary v4 bus frame.
pub const MAX_V4_BINARY_FRAME_BYTES: usize = 64 * 1024;
/// Unpadded `base64url` length of `65,536` bytes (`87,382 B`).
pub const MAX_V4_FRAME_B64URL_BYTES: usize = 87_382;
/// Hard ceiling (`96 KiB`) on a serialized `BusEnvelopeV4` JSON object (`10,922 B` wrapper headroom).
pub const MAX_V4_JSON_ENVELOPE_BYTES: usize = 96 * 1024;
/// Hard ceiling (`128 KiB`) on a complete JSONL journal row **including trailing LF (`\n`)**.
pub const MAX_V4_JOURNAL_ROW_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusV4Policy {
    /// Transition cohort: verify `chinwag-bus-sig-v4` when present; allow legacy v2 only if explicitly verified by caller.
    DualTransition,
    /// Strict PQ cohort: every live authority decision MUST carry a valid `chinwag-bus-sig-v4` `ML-DSA-65` signature.
    StrictPqcOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BusV4Error {
    BinaryFrameTooLarge,
    JsonEnvelopeTooLarge,
    JournalRowTooLarge,
    Malformed,
    InvalidActor,
    WitnessMismatch,
    LegacyRejectedInStrictMode,
    UnpinnedSender,
    InvalidSignature,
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
            Self::InvalidActor => "invalid sender or recipient actor address",
            Self::WitnessMismatch => "message digest or witness mismatch",
            Self::LegacyRejectedInStrictMode => {
                "legacy Ed25519-only message confers zero authority under StrictPqcOnly"
            }
            Self::UnpinnedSender => {
                "sender ML-DSA-65 key_id not authorized in verified OfflineRosterBundleV2"
            }
            Self::InvalidSignature => "ML-DSA-65 signature invalid",
        })
    }
}

impl std::error::Error for BusV4Error {}

/// Unambiguous 7-field length-prefixed canonical signing payload for `chinwag-bus-sig-v4`.
pub fn canonical_signing_payload_v4(msg: &BusMessage) -> String {
    let to = msg.to.as_deref().unwrap_or("");
    let task = msg.task_id.as_deref().unwrap_or("");
    let ts = msg.ts_unix.to_string();
    format!(
        "{BUS_SIG_V4_DOMAIN}|{}:{}|{}:{}|{}:{}|{}:{}|{}:{}|{}:{}|{}:{}",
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
        msg.body
    )
}

/// Populates additive `chinwag-bus-sig-v4` (`ML-DSA-65`) fields on `msg` without removing
/// any co-existing dual-sign `Ed25519` fields during Wave 2–5 transition.
pub fn sign_bus_message_v4(msg: &mut BusMessage, seed: &MlDsa65Seed) -> Result<(), BusV4Error> {
    ActorAddress::parse(&msg.sender).map_err(|_| BusV4Error::InvalidActor)?;
    if let Some(to) = msg.to.as_deref() {
        agent_instance::parse_recipients(to).map_err(|_| BusV4Error::InvalidActor)?;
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
/// `OfflineRosterBundleV2` (ignoring untrusted `msg.sig_verified`).
pub fn verify_bus_message_v4_with_roster(
    msg: &BusMessage,
    roster: &OfflineRosterBundleV2,
    policy: BusV4Policy,
) -> Result<(), BusV4Error> {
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
    if sig_b64.len() != ML_DSA_65_SIG_B64URL_LEN {
        return Err(BusV4Error::Malformed);
    }
    if roster
        .revoked_key_ids_sha256_hex
        .iter()
        .any(|rev| bool::from(rev.as_bytes().ct_eq(key_id_hex.as_bytes())))
    {
        return Err(BusV4Error::UnpinnedSender);
    }

    let base_seat = msg
        .sender
        .split('#')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    let entry = roster
        .entries
        .iter()
        .find(|e| {
            e.seat.eq_ignore_ascii_case(&base_seat)
                && e.role == BUS_SIGNING_ROLE
                && e.key_id_sha256_hex == key_id_hex
        })
        .ok_or(BusV4Error::UnpinnedSender)?;

    let (pk, computed_id) = entry
        .verify_and_decode()
        .map_err(|_| BusV4Error::UnpinnedSender)?;
    if !bool::from(
        hex::encode(computed_id)
            .as_bytes()
            .ct_eq(key_id_hex.as_bytes()),
    ) {
        return Err(BusV4Error::UnpinnedSender);
    }
    let sig = MlDsa65Signature::from_b64url(sig_b64).map_err(|_| BusV4Error::InvalidSignature)?;
    let payload = canonical_signing_payload_v4(msg);
    pk.verify_raw(payload.as_bytes(), &sig)
        .map_err(|_| BusV4Error::InvalidSignature)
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
}

impl BusEnvelopeV4 {
    pub fn from_binary_frame(
        room: &str,
        sender_key_id_mldsa65: &str,
        binary_frame: &[u8],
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
        };
        let encoded = serde_json::to_vec(&env).map_err(|_| BusV4Error::Malformed)?;
        if encoded.len() > MAX_V4_JSON_ENVELOPE_BYTES {
            return Err(BusV4Error::JsonEnvelopeTooLarge);
        }
        Ok(encoded)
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
}

/// Complete JSONL journal row (`<= 128 KiB` **including trailing LF `\n`**).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BusJournalRowV4 {
    pub schema: String,
    pub seq: u64,
    pub envelope: BusEnvelopeV4,
}

impl BusJournalRowV4 {
    pub fn encode_jsonl_line(seq: u64, envelope_json_bytes: &[u8]) -> Result<Vec<u8>, BusV4Error> {
        let (envelope, _raw) = BusEnvelopeV4::parse_and_decode(envelope_json_bytes)?;
        let row = Self {
            schema: BUS_JOURNAL_ROW_V4_SCHEMA.to_owned(),
            seq,
            envelope,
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

    fn make_roster_with(seat: &str, pk: &MlDsa65PublicKey) -> OfflineRosterBundleV2 {
        let root = SlhDsa192sSigningKey::kat_keygen_internal(&[0x11; 24], &[0x22; 24], &[0x33; 24])
            .unwrap();
        let entry = RosterEntryV2::new(
            seat.to_uppercase(),
            BUS_SIGNING_ROLE,
            1,
            pk,
            1_700_000_000,
            1_900_000_000,
        )
        .unwrap();
        let (bundle, _bytes) = OfflineRosterBundleV2::sign_new(
            &root,
            1,
            1,
            1_798_000_000,
            1_900_000_000,
            None,
            None,
            vec![entry],
            vec![],
        )
        .unwrap();
        bundle
    }

    fn sample_v4_message(seq: u64, id: &str, body: String, seed: &MlDsa65Seed) -> BusMessage {
        let mut msg = BusMessage {
            id: id.to_owned(),
            seq,
            ts_unix: 1_798_000_000 + seq,
            ts_iso: "2026-12-24T20:00:00Z".into(),
            room: "#eng".into(),
            sender: "GEMINI-PM#5b7a79c5635207d8287ece79686f4ec2".into(),
            sender_cast: "■".into(),
            sender_endpoint_id: "a".repeat(64),
            to: Some(
                "@WORKHORSE#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444,@ALISTAIR#11111111111111111111111111111111"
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
        msg.digest_sha256 = message_digest(&msg);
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
    fn check_07_exact_64k_96k_128k_boundaries_unicode_quotes_and_plus_one_refusal() {
        let seed = MlDsa65Seed::from_bytes([0x21u8; 32]).unwrap();
        let pk = seed.verifying_key();
        let roster = make_roster_with("GEMINI-PM", &pk);

        // Unicode + escaped quotes + multi-recipient verified under v4
        let rich_body = r#"{"schema":"chinwag.bus.body.v1","event_kind":"chat_message","reply_policy":"ReplyRequired","text":"Unicode 🚀 漢字 \"quoted\" \\backslash\\"}"#.to_owned();
        let msg = sample_v4_message(1, "bus-1798000001-deadbeef", rich_body, &seed);
        verify_bus_message_v4_with_roster(&msg, &roster, BusV4Policy::StrictPqcOnly).unwrap();

        // Exact 64 KiB binary frame passes; 64 KiB + 1 byte fails closed!
        let exact_64k = vec![0x5au8; MAX_V4_BINARY_FRAME_BYTES];
        let env_json =
            BusEnvelopeV4::from_binary_frame("#eng", &hex::encode(pk.key_id()), &exact_64k)
                .unwrap();
        assert!(env_json.len() <= MAX_V4_JSON_ENVELOPE_BYTES);
        let (_env, decoded_64k) = BusEnvelopeV4::parse_and_decode(&env_json).unwrap();
        assert_eq!(decoded_64k.len(), MAX_V4_BINARY_FRAME_BYTES);

        let over_64k = vec![0x5au8; MAX_V4_BINARY_FRAME_BYTES + 1];
        assert_eq!(
            BusEnvelopeV4::from_binary_frame("#eng", &hex::encode(pk.key_id()), &over_64k),
            Err(BusV4Error::BinaryFrameTooLarge)
        );

        // Exact 96 KiB + 1 byte JSON envelope refused!
        assert_eq!(
            BusEnvelopeV4::parse_and_decode(&vec![b' '; MAX_V4_JSON_ENVELOPE_BYTES + 1]),
            Err(BusV4Error::JsonEnvelopeTooLarge)
        );

        // Journal row encoding at max 64 KiB frame fits strictly <= 128 KiB incl. LF; +1 byte refused!
        let row_line = BusJournalRowV4::encode_jsonl_line(42, &env_json).unwrap();
        assert!(row_line.ends_with(b"\n"));
        assert!(row_line.len() <= MAX_V4_JOURNAL_ROW_BYTES);
        let (parsed_row, decoded_from_row) = BusJournalRowV4::parse_jsonl_line(&row_line).unwrap();
        assert_eq!(parsed_row.seq, 42);
        assert_eq!(decoded_from_row, exact_64k);

        let mut over_128k = vec![b' '; MAX_V4_JOURNAL_ROW_BYTES];
        over_128k.push(b'\n');
        assert_eq!(over_128k.len(), MAX_V4_JOURNAL_ROW_BYTES + 1);
        assert_eq!(
            BusJournalRowV4::parse_jsonl_line(&over_128k),
            Err(BusV4Error::JournalRowTooLarge)
        );

        // Legacy Ed25519-only message confers ZERO authority in StrictPqcOnly
        let mut legacy = msg.clone();
        legacy.sig_version = None;
        legacy.sender_key_id_mldsa65 = None;
        legacy.signature_mldsa65_b64url = None;
        assert_eq!(
            verify_bus_message_v4_with_roster(&legacy, &roster, BusV4Policy::StrictPqcOnly),
            Err(BusV4Error::LegacyRejectedInStrictMode)
        );

        eprintln!(
            "CHECK_07_SIZING_OK binary_64k={} env_json_bytes={} (cap={}) row_with_lf_bytes={} (cap={})",
            exact_64k.len(),
            env_json.len(),
            MAX_V4_JSON_ENVELOPE_BYTES,
            row_line.len(),
            MAX_V4_JOURNAL_ROW_BYTES
        );
    }

    #[test]
    fn check_07_original_witnesses_detects_tampered_pqc_fields_as_conflict() {
        let seed = MlDsa65Seed::from_bytes([0x22u8; 32]).unwrap();
        let original = sample_v4_message(
            7,
            "bus-1798000007-cafebabe",
            "hello PQC witness".into(),
            &seed,
        );
        let mut tampered_sig = original.clone();
        let mut chars: Vec<char> = tampered_sig
            .signature_mldsa65_b64url
            .as_ref()
            .unwrap()
            .chars()
            .collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        tampered_sig.signature_mldsa65_b64url = Some(chars.into_iter().collect());

        assert!(!same_immutable_original(&original, &tampered_sig));

        let limits = IngressLimits::try_new(64, 1024 * 1024, 128 * 1024).unwrap();
        let mut ingress = BoundedIngress::new(limits);
        let mut sink = MemSink {
            next_seq: 0,
            stored: BTreeMap::new(),
        };
        let mut fx = NoopEffects;
        assert_eq!(
            ingress.ingest(&original, &mut sink, &mut fx).unwrap(),
            IngressOutcome::Stored { local_sequence: 1 }
        );
        assert_eq!(
            ingress.ingest(&original, &mut sink, &mut fx).unwrap(),
            IngressOutcome::ExactReplay { local_sequence: 1 }
        );
        assert_eq!(
            ingress.ingest(&tampered_sig, &mut sink, &mut fx),
            Err(IngressError::ConflictingOriginal)
        );
    }

    #[test]
    fn check_07_bus_wait_core_bounded_backpressure_16_small_and_multi_large_pq_across_restart() {
        let sender_seed = MlDsa65Seed::from_bytes([0x23u8; 32]).unwrap();
        let roster = make_roster_with("GEMINI-PM", &sender_seed.verifying_key());

        let owner = SecretKey::generate();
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
            grant_id: "grant-check07".into(),
            authority_epoch: 1,
            actor: "WORKHORSE#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444".into(),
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

        // Build 16 small PQ v4 messages + 6 large (~52 KiB each -> > 250 KiB total!) PQ v4 messages
        let mut rows = Vec::new();
        for i in 1..=22u64 {
            let text = if i <= 16 {
                format!("small PQ v4 wake #{i}")
            } else {
                format!("large PQ v4 wake #{i}: {}", "L".repeat(52_000))
            };
            let body = serde_json::json!({
                "schema": "chinwag.bus.body.v1",
                "event_kind": "chat_message",
                "reply_policy": "ReplyRequired",
                "text": text,
            })
            .to_string();
            let mut m = BusMessage {
                id: format!("bus-17980000{i:02}-{i:08x}"),
                seq: i,
                ts_unix: 1_798_000_000 + i,
                ts_iso: "2026-12-24T20:00:00Z".into(),
                room: "#eng".into(),
                sender: "GEMINI-PM#5b7a79c5635207d8287ece79686f4ec2".into(),
                sender_cast: "■".into(),
                sender_endpoint_id: "a".repeat(64),
                to: Some("WORKHORSE#01a2a8a8-ad6c-7fa1-9bf5-0410ee7ad444".into()),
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
            m.digest_sha256 = message_digest(&m);
            sign_bus_message_v4(&mut m, &sender_seed).unwrap();
            rows.push(m);
        }

        let mut cursor = Cursor::new(&grant, "grant-digest-07".into(), "drain_all".into());
        let mut delivered_ids = std::collections::BTreeSet::new();
        let mut batches_observed = 0usize;

        for step in 0..10u64 {
            let changed = cursor
                .scan_with_verifier(&rows, &grant, 1_798_000_100 + step, |m| {
                    verify_bus_message_v4_with_roster(m, &roster, BusV4Policy::StrictPqcOnly)
                        .is_ok()
                })
                .unwrap();
            if !changed {
                break;
            }
            // Persist & reload Cursor JSON to simulate host restart mid-catch-up!
            let persisted = serde_json::to_vec(&cursor).unwrap();
            cursor = serde_json::from_slice(&persisted).unwrap();

            while !cursor.pending_deliveries.is_empty() {
                batches_observed += 1;
                let msgs = cursor.pending_deliveries[0].messages.clone();
                for m in &msgs {
                    assert!(
                        delivered_ids.insert(m.id.clone()),
                        "duplicate delivery of {}",
                        m.id
                    );
                }
                let adm = format!("adm-{batches_observed}");
                let turn = format!("turn-{batches_observed}");
                cursor
                    .reserve(0, format!("tok-hash-{batches_observed}"))
                    .unwrap();
                cursor
                    .acknowledge(0, "HOST_ADMITTED", Some(&adm), None, 1_798_000_199 + step)
                    .unwrap();
                cursor
                    .acknowledge(
                        0,
                        "HOST_TURN_STARTED",
                        Some(&adm),
                        Some(&turn),
                        1_798_000_200 + step,
                    )
                    .unwrap();
                cursor
                    .acknowledge(
                        0,
                        "PROCESSED",
                        Some(&adm),
                        Some(&turn),
                        1_798_000_201 + step,
                    )
                    .unwrap();
            }
        }

        assert_eq!(delivered_ids.len(), 22);
        assert!(
            batches_observed >= 3,
            "expected bounded batching to split 16 small + 6x52KiB large PQ deliveries across >=3 batches, got {batches_observed}"
        );

        eprintln!(
            "CHECK_07_CATCHUP_OK total_delivered={} batches={} last_scanned_seq={}",
            delivered_ids.len(),
            batches_observed,
            cursor.last_scanned_seq
        );
    }
}
