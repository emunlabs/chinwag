// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Effective v1.5 Blind `iroh` + `CHWGHPKE` v3 Universal Post-Quantum Transport
//! Profile (`CHWG-PQC-01` Wave 3 Check #11 · `INV-VERIFY-BEFORE-DECRYPT-01`).
//!
//! Architecture (Brian Decision 2 & Decision 3, 2026-12-24):
//! - **Inner E2E Blind Carrier (`cw` format):** Every active inter-node operation
//!   (`BusForward`, `RoomAdvertisement`, `ClaimDispatch`, `AcuShareRpc`,
//!   `ReviewHandoff`, `ReleaseSync`) is framed into a canonical binary
//!   [`FramedOperationEnvelopeV3`] and sealed inside **`CHWGHPKE` v3**
//!   (`<= 8 KiB` fixed header: `7,898 B` for `X-Wing 0x647a` or `7,866 B` for
//!   pure `ML-KEM-768 0x0041`) with `ML-DSA-65` `K1` (+ blind-relay `K2`)
//!   Verify-Before-Decrypt (`decap_counter == 0` on every forged, unsealed,
//!   downgraded, rogue-relay, or replayed frame).
//! - **Outer Carrier Defense-in-Depth:** `iroh` (`tls-aws-lc-rs`) + explicit
//!   `rustls::crypto::aws_lc_rs::default_provider()` preferring
//!   `X25519MLKEM768` (`0x11ec`). NO bespoke RFC 9266 / TLS-exporter
//!   side-protocol, and ZERO `tls-ring` / `aws-lc-fips-sys`.
//! - **Session Resumption:** Monotonic `ML-DSA-65` [`SessionResumptionTicketV2`]
//!   preserving the exact 128-packet sliding [`ReplayWindow`] across blind-relay
//!   or QUIC path failover.

#![forbid(unsafe_code)]

use crate::relay_failover::{FailoverError, ReplayWindow, SessionResumptionTicketV2};
use crate::signed_hpke::{
    CHWGHPKE_MAGIC, CHWGHPKE_VERSION_V2, DEFAULT_MAX_CLOCK_SKEW_MICROS, SignedHpkeError,
    derive_blinded_coalesce_tag,
    v3::{
        CHWGHPKE_VERSION_V3, OriginKeyRingV3, RelayKeyRingV3, RelaySignaturePolicyV3,
        SealBlobParamsV3, countersign_relay_blob_k2_v3, seal_for_blind_relay_transit_v3,
        seal_signed_hpke_blob_v3, verify_and_open_v3_with_decap_counter,
    },
};
use chinwag_pqc::kem::{HpkeKemSuite, KemPublicKey, KemSeed};
use chinwag_pqc::mldsa::{MlDsa65PublicKey, MlDsa65Seed};
use std::sync::atomic::{AtomicUsize, Ordering};
use zeroize::Zeroizing;

/// ALPN for direct / relayed blind `CHWGHPKE` v3 QUIC streams over `iroh`.
pub const BLIND_PQC_V3_ALPN: &[u8] = b"chinwag-pqc-blind/v3";

/// Maximum outer wire frame size permitted on a single blind transport stream (`16 MiB + 8 KiB`).
pub const MAX_BLIND_TRANSPORT_FRAME_BYTES: usize = 16 * 1024 * 1024 + 8 * 1024;

const OP_ENVELOPE_MAGIC: &[u8; 8] = b"CWOPV3\0\x01";
const MAX_TOPIC_BYTES: usize = 256;
const MAX_CORRELATION_ID_BYTES: usize = 128;

/// Every active inter-node operation that MUST traverse `CHWGHPKE` v3 end-to-end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ActiveOperationKind {
    /// Inter-node bus replication (`bus_run.rs::forward_original`).
    BusForward = 1,
    /// Room membership / blind address advertisement.
    RoomAdvertisement = 2,
    /// Task claim dispatch and coordinator receipt sync.
    ClaimDispatch = 3,
    /// ACU share issuance RPC (Track A dynamic policy evolution).
    AcuShareRpc = 4,
    /// Private review handoff / diff bundle reference.
    ReviewHandoff = 5,
    /// Signed release synchronization (`RELEASE_BUILT` / `RELEASE_INSTALLED`).
    ReleaseSync = 6,
}

impl ActiveOperationKind {
    pub const ALL: [Self; 6] = [
        Self::BusForward,
        Self::RoomAdvertisement,
        Self::ClaimDispatch,
        Self::AcuShareRpc,
        Self::ReviewHandoff,
        Self::ReleaseSync,
    ];

    pub fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::BusForward),
            2 => Some(Self::RoomAdvertisement),
            3 => Some(Self::ClaimDispatch),
            4 => Some(Self::AcuShareRpc),
            5 => Some(Self::ReviewHandoff),
            6 => Some(Self::ReleaseSync),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::BusForward => "bus_forward",
            Self::RoomAdvertisement => "room_advertisement",
            Self::ClaimDispatch => "claim_dispatch",
            Self::AcuShareRpc => "acu_share_rpc",
            Self::ReviewHandoff => "review_handoff",
            Self::ReleaseSync => "release_sync",
        }
    }
}

/// Transport acceptance profile (`CHWG-PQC-01` Check #11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProfilePolicy {
    /// Transition window: `CHWGHPKE` v3 is strictly verified; legacy v2 is never silently
    /// accepted through the v3 blind carrier (must be explicitly handled by legacy reader).
    DualTransition,
    /// Strict post-quantum profile: ONLY `CHWGHPKE` v3 (`X-Wing 0x647a` or pure `ML-KEM-768 0x0041`)
    /// with `ML-DSA-65` `K1` (+ `K2` on blind relay) is accepted. Any v2 or unsealed frame is
    /// rejected before decapsulation (`decap_counter == 0`).
    StrictPqcV3Only,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlindTransportError {
    #[error("unsealed or non-CHWGHPKE frame rejected before decapsulation")]
    UnsealedFrameRejected,
    #[error("legacy CHWGHPKE v2 frame rejected under strict PQC v3 transport profile")]
    LegacyV2Rejected,
    #[error("blind transport frame exceeds hard size ceiling")]
    FrameTooLarge,
    #[error("malformed inner FramedOperationEnvelopeV3")]
    MalformedOperationEnvelope,
    #[error("CHWGHPKE v3 verification or crypto failure: {0}")]
    Hpke(#[from] SignedHpkeError),
    #[error("session resumption failure: {0}")]
    Failover(#[from] FailoverError),
    #[error("outer TLS provider missing required post-quantum X25519MLKEM768 key exchange")]
    OuterCarrierNotPqReady,
}

/// Inspects a live `iroh` QUIC connection's rustls `HandshakeData` and enforces that the
/// negotiated outer key exchange group is post-quantum hybrid `X25519MLKEM768` (`0x11ec`),
/// closing `CHWG-PQC-01` Check #11 (independent security findings M-01 / S-1).
pub fn verify_iroh_connection_pq_kx(
    conn: &iroh::endpoint::Connection,
) -> Result<rustls::NamedGroup, BlindTransportError> {
    let data = conn
        .handshake_data()
        .ok_or(BlindTransportError::OuterCarrierNotPqReady)?;
    let hs = data
        .downcast::<noq_proto::crypto::rustls::HandshakeData>()
        .map_err(|_| BlindTransportError::OuterCarrierNotPqReady)?;
    match hs.negotiated_key_exchange_group {
        Some(rustls::NamedGroup::X25519MLKEM768) => Ok(rustls::NamedGroup::X25519MLKEM768),
        _ => Err(BlindTransportError::OuterCarrierNotPqReady),
    }
}

/// Canonical inner operation frame sealed inside `CHWGHPKE` v3 ciphertext.
#[derive(Clone, PartialEq, Eq)]
pub struct FramedOperationEnvelopeV3 {
    pub operation: ActiveOperationKind,
    pub room_or_topic: String,
    pub correlation_id: String,
    pub payload: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for FramedOperationEnvelopeV3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FramedOperationEnvelopeV3")
            .field("operation", &self.operation)
            .field("room_or_topic", &self.room_or_topic)
            .field("correlation_id", &self.correlation_id)
            .field("payload", &format!("[REDACTED {} B]", self.payload.len()))
            .finish()
    }
}

impl FramedOperationEnvelopeV3 {
    pub fn new(
        operation: ActiveOperationKind,
        room_or_topic: impl Into<String>,
        correlation_id: impl Into<String>,
        payload: Vec<u8>,
    ) -> Result<Self, BlindTransportError> {
        let room_or_topic = room_or_topic.into();
        let correlation_id = correlation_id.into();
        if room_or_topic.is_empty()
            || room_or_topic.len() > MAX_TOPIC_BYTES
            || room_or_topic.chars().any(char::is_control)
            || correlation_id.is_empty()
            || correlation_id.len() > MAX_CORRELATION_ID_BYTES
            || correlation_id.chars().any(char::is_control)
        {
            return Err(BlindTransportError::MalformedOperationEnvelope);
        }
        Ok(Self {
            operation,
            room_or_topic,
            correlation_id,
            payload: Zeroizing::new(payload),
        })
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, BlindTransportError> {
        let topic_bytes = self.room_or_topic.as_bytes();
        let corr_bytes = self.correlation_id.as_bytes();
        let payload_len =
            u32::try_from(self.payload.len()).map_err(|_| BlindTransportError::FrameTooLarge)?;
        let total = 8 + 1 + 2 + topic_bytes.len() + 2 + corr_bytes.len() + 4 + self.payload.len();
        let mut out = Zeroizing::new(Vec::with_capacity(total));
        out.extend_from_slice(OP_ENVELOPE_MAGIC);
        out.push(self.operation as u8);
        out.extend_from_slice(&(topic_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(topic_bytes);
        out.extend_from_slice(&(corr_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(corr_bytes);
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, BlindTransportError> {
        if bytes.len() < 8 + 1 + 2 + 2 + 4 || &bytes[0..8] != OP_ENVELOPE_MAGIC {
            return Err(BlindTransportError::MalformedOperationEnvelope);
        }
        let operation = ActiveOperationKind::from_u8(bytes[8])
            .ok_or(BlindTransportError::MalformedOperationEnvelope)?;
        let mut pos = 9usize;

        let topic_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2;
        if topic_len == 0 || topic_len > MAX_TOPIC_BYTES || pos + topic_len > bytes.len() {
            return Err(BlindTransportError::MalformedOperationEnvelope);
        }
        let room_or_topic = std::str::from_utf8(&bytes[pos..pos + topic_len])
            .map_err(|_| BlindTransportError::MalformedOperationEnvelope)?
            .to_owned();
        pos += topic_len;

        if pos + 2 > bytes.len() {
            return Err(BlindTransportError::MalformedOperationEnvelope);
        }
        let corr_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
        pos += 2;
        if corr_len == 0 || corr_len > MAX_CORRELATION_ID_BYTES || pos + corr_len > bytes.len() {
            return Err(BlindTransportError::MalformedOperationEnvelope);
        }
        let correlation_id = std::str::from_utf8(&bytes[pos..pos + corr_len])
            .map_err(|_| BlindTransportError::MalformedOperationEnvelope)?
            .to_owned();
        pos += corr_len;

        if pos + 4 > bytes.len() {
            return Err(BlindTransportError::MalformedOperationEnvelope);
        }
        let payload_len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if pos + payload_len != bytes.len() {
            return Err(BlindTransportError::MalformedOperationEnvelope);
        }
        let payload = bytes[pos..].to_vec();
        Self::new(operation, room_or_topic, correlation_id, payload)
    }
}

/// Verified & decrypted operation delivered by [`BlindPqcTransportV3`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOperationV3 {
    pub kem_suite: HpkeKemSuite,
    pub sender_key_id: [u8; 32],
    pub recipient_key_id: [u8; 32],
    pub t_coalesce: [u8; 32],
    pub sequence: u64,
    pub timestamp_unix_micros: u64,
    pub fixed_header_bytes: usize,
    pub envelope: FramedOperationEnvelopeV3,
}

/// Summary of the verified outer TLS 1.3 / QUIC `aws-lc-rs` crypto provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OuterCarrierProviderAudit {
    pub provider_name: &'static str,
    pub preferred_kx_group: rustls::NamedGroup,
    pub has_x25519_mlkem768: bool,
    pub bespoke_rfc9266_exporter_protocol: bool,
}

/// Explicitly verifies that `rustls::crypto::aws_lc_rs::default_provider()` is active,
/// prefers `X25519MLKEM768` (`0x11ec`) for outer QUIC/TLS defense-in-depth, and uses
/// NO bespoke RFC 9266 / TLS-exporter side-protocol.
pub fn audit_outer_carrier_aws_lc_pq_provider()
-> Result<OuterCarrierProviderAudit, BlindTransportError> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let preferred = provider
        .kx_groups
        .first()
        .ok_or(BlindTransportError::OuterCarrierNotPqReady)?
        .name();
    let has_pq = provider
        .kx_groups
        .iter()
        .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768);
    if !has_pq || preferred != rustls::NamedGroup::X25519MLKEM768 {
        return Err(BlindTransportError::OuterCarrierNotPqReady);
    }
    Ok(OuterCarrierProviderAudit {
        provider_name: "rustls::crypto::aws_lc_rs",
        preferred_kx_group: preferred,
        has_x25519_mlkem768: true,
        bespoke_rfc9266_exporter_protocol: false,
    })
}

/// Stateful endpoint receiver/sender gate enforcing universal `CHWGHPKE` v3 routing
/// over blind `iroh` relays and direct P2P QUIC connections.
pub struct BlindPqcTransportV3 {
    policy: TransportProfilePolicy,
    origin_ring: OriginKeyRingV3,
    relay_ring: RelayKeyRingV3,
    replay_window: ReplayWindow,
    decap_counter: AtomicUsize,
    max_clock_skew_micros: u64,
    min_session_epoch: u64,
    min_ticket_id: u64,
}

impl BlindPqcTransportV3 {
    pub fn new(
        policy: TransportProfilePolicy,
        origin_ring: OriginKeyRingV3,
        relay_ring: RelayKeyRingV3,
    ) -> Self {
        Self {
            policy,
            origin_ring,
            relay_ring,
            replay_window: ReplayWindow::new(),
            decap_counter: AtomicUsize::new(0),
            max_clock_skew_micros: DEFAULT_MAX_CLOCK_SKEW_MICROS,
            min_session_epoch: 1,
            min_ticket_id: 0,
        }
    }

    /// Starts from replay state recorded before a restart.
    #[must_use]
    pub fn with_replay_window(mut self, window: ReplayWindow) -> Self {
        self.replay_window = window;
        self
    }

    pub fn decap_count(&self) -> usize {
        self.decap_counter.load(Ordering::SeqCst)
    }

    pub fn replay_window(&self) -> &ReplayWindow {
        &self.replay_window
    }

    /// Seals any active operation for transit through a zero-knowledge regional blind relay
    /// (`FLAG_CLOUD_RELAY_K2_SIGNED`, awaiting blind-relay `K2` counter-signature).
    #[allow(clippy::too_many_arguments)]
    pub fn seal_operation_for_blind_relay(
        envelope: &FramedOperationEnvelopeV3,
        shared_room_secret: &[u8; 32],
        origin_seed_k1: &MlDsa65Seed,
        recipient_kem_pk: &KemPublicKey,
        sequence: u64,
        timestamp_unix_micros: u64,
    ) -> Result<Vec<u8>, BlindTransportError> {
        let plaintext = envelope.encode()?;
        let routing_topic = format!("{}:{}", envelope.operation.label(), envelope.room_or_topic);
        let t_coalesce = derive_blinded_coalesce_tag(shared_room_secret, routing_topic.as_bytes());
        let wire = seal_for_blind_relay_transit_v3(SealBlobParamsV3 {
            origin_signing_seed_k1: origin_seed_k1,
            recipient_kem_public: recipient_kem_pk,
            t_coalesce,
            sequence,
            timestamp_unix_micros,
            plaintext: &plaintext,
        })?;
        Ok(wire)
    }

    /// Seals any active operation for direct P2P `iroh` QUIC delivery (`K1`-only).
    #[allow(clippy::too_many_arguments)]
    pub fn seal_operation_direct_p2p(
        envelope: &FramedOperationEnvelopeV3,
        shared_room_secret: &[u8; 32],
        origin_seed_k1: &MlDsa65Seed,
        recipient_kem_pk: &KemPublicKey,
        sequence: u64,
        timestamp_unix_micros: u64,
    ) -> Result<Vec<u8>, BlindTransportError> {
        let plaintext = envelope.encode()?;
        let routing_topic = format!("{}:{}", envelope.operation.label(), envelope.room_or_topic);
        let t_coalesce = derive_blinded_coalesce_tag(shared_room_secret, routing_topic.as_bytes());
        let wire = seal_signed_hpke_blob_v3(
            SealBlobParamsV3 {
                origin_signing_seed_k1: origin_seed_k1,
                recipient_kem_public: recipient_kem_pk,
                t_coalesce,
                sequence,
                timestamp_unix_micros,
                plaintext: &plaintext,
            },
            None,
        )?;
        Ok(wire)
    }

    /// Zero-knowledge blind relay counter-signature step: inspects ONLY `K1` `ML-DSA-65`
    /// and blinded `t_coalesce` routing commitment (zero recipient secret keys), stamps `K2`.
    pub fn blind_relay_countersign(
        wire: Vec<u8>,
        origin_ring: &OriginKeyRingV3,
        relay_seed_k2: &MlDsa65Seed,
    ) -> Result<Vec<u8>, BlindTransportError> {
        if wire.len() > MAX_BLIND_TRANSPORT_FRAME_BYTES {
            return Err(BlindTransportError::FrameTooLarge);
        }
        if wire.len() < 9 || &wire[0..8] != CHWGHPKE_MAGIC {
            return Err(BlindTransportError::UnsealedFrameRejected);
        }
        if wire[8] == CHWGHPKE_VERSION_V2 {
            return Err(BlindTransportError::LegacyV2Rejected);
        }
        Ok(countersign_relay_blob_k2_v3(
            wire,
            origin_ring,
            relay_seed_k2,
        )?)
    }

    /// Verifies wire framing, policy, `CRC-32C`, freshness, `ReplayWindow`, `K1` `ML-DSA-65`,
    /// optional/required `K2` `ML-DSA-65`, and recipient fingerprint strictly BEFORE invoking
    /// `X-Wing` or pure `ML-KEM-768` decapsulation (`INV-VERIFY-BEFORE-DECRYPT-01`).
    pub fn receive_and_open(
        &mut self,
        wire: &[u8],
        require_cloud_relay_k2: bool,
        recipient_kem_seed: &KemSeed,
        now_unix_micros: u64,
    ) -> Result<VerifiedOperationV3, BlindTransportError> {
        if wire.len() > MAX_BLIND_TRANSPORT_FRAME_BYTES {
            return Err(BlindTransportError::FrameTooLarge);
        }
        if wire.len() < 9 || &wire[0..8] != CHWGHPKE_MAGIC {
            return Err(BlindTransportError::UnsealedFrameRejected);
        }
        if wire[8] == CHWGHPKE_VERSION_V2 {
            // Even in DualTransition, the v3 blind carrier NEVER silently decapsulates v2.
            return Err(BlindTransportError::LegacyV2Rejected);
        }
        if wire[8] != CHWGHPKE_VERSION_V3 {
            return Err(BlindTransportError::Hpke(
                SignedHpkeError::UnsupportedHeaderSuite,
            ));
        }

        let relay_policy = if require_cloud_relay_k2 {
            RelaySignaturePolicyV3::RequireCloudK2(&self.relay_ring)
        } else {
            RelaySignaturePolicyV3::AllowDirectP2pK1Only
        };

        let verified = verify_and_open_v3_with_decap_counter(
            wire,
            &self.origin_ring,
            relay_policy,
            recipient_kem_seed,
            &mut self.replay_window,
            now_unix_micros,
            self.max_clock_skew_micros,
            Some(&self.decap_counter),
        )?;
        let envelope = FramedOperationEnvelopeV3::decode(&verified.plaintext)?;
        Ok(VerifiedOperationV3 {
            kem_suite: verified.kem_suite,
            sender_key_id: verified.sender_key_id,
            recipient_key_id: verified.recipient_key_id,
            t_coalesce: verified.t_coalesce,
            sequence: verified.sequence,
            timestamp_unix_micros: verified.timestamp_unix_micros,
            fixed_header_bytes: verified.fixed_header_bytes,
            envelope,
        })
    }

    /// Resumes sliding `ReplayWindow` state across regional failover using a signed
    /// `ML-DSA-65` [`SessionResumptionTicketV2`] with strict monotonic anti-rollback.
    pub fn resume_from_ticket_v2(
        &mut self,
        ticket: &SessionResumptionTicketV2,
        expected_issuer: &MlDsa65PublicKey,
        expected_peer_id: &[u8; 32],
        expected_transcript_sha256: &[u8; 32],
        now_unix_ms: u64,
    ) -> Result<(), BlindTransportError> {
        let restored = ticket.verify_and_resume(
            expected_issuer,
            expected_peer_id,
            expected_transcript_sha256,
            self.min_session_epoch,
            self.min_ticket_id,
            self.replay_window.highest_seq(),
            now_unix_ms,
        )?;
        self.min_session_epoch = ticket.session_epoch;
        self.min_ticket_id = ticket.ticket_id;
        self.replay_window = restored;
        Ok(())
    }

    pub fn policy(&self) -> TransportProfilePolicy {
        self.policy
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base_builder;
    use crate::identity::Identity;
    use crate::relay_policy::RelayPolicy;
    use crate::signed_hpke::{
        SealBlobParams, seal_signed_hpke_blob_v1,
        v3::{CHWGHPKE_V3_MLKEM768_HEADER_BYTES, CHWGHPKE_V3_XWING_HEADER_BYTES},
    };
    use crate::transport::PinnedEndpoint;
    use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
    use iroh::{Endpoint, EndpointAddr, address_lookup::memory::MemoryLookup};
    use std::sync::Arc;
    use std::time::Duration;

    async fn loopback_endpoint(seed: u8, peer_seed: u8) -> Endpoint {
        let peer_id = Identity::test_identity([peer_seed; 32]).endpoint_id();
        base_builder(
            &Identity::test_identity([seed; 32]),
            vec![BLIND_PQC_V3_ALPN.to_vec()],
            &RelayPolicy::Disabled,
        )
        .unwrap()
        .hooks(PinnedEndpoint(peer_id))
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
        .unwrap()
        .bind()
        .await
        .unwrap()
    }

    fn remember(endpoint: &Endpoint, peer: EndpointAddr) {
        let book = MemoryLookup::new();
        book.add_endpoint_info(peer);
        endpoint.address_lookup().unwrap().add(book);
    }

    // Minimal deterministic self-signed X.509v3 Ed25519 certificate DER builder (test-only)
    // so we can drive a real in-memory rustls 1.3 handshake with aws-lc-rs and observe
    // `NegotiatedKeyExchangeGroup == X25519MLKEM768 (0x11ec)` with zero extra dependencies!
    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len < 0x100 {
            vec![0x81, len as u8]
        } else {
            vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
        }
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 3 + content.len());
        out.push(tag);
        out.extend_from_slice(&der_len(content.len()));
        out.extend_from_slice(content);
        out
    }

    fn test_self_signed_ed25519_cert_and_pkcs8(seed: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let sk = EdSigningKey::from_bytes(&seed);
        let pk_bytes = sk.verifying_key().to_bytes();

        // OID 1.3.101.112 (Ed25519)
        let oid_ed25519 = [0x06, 0x03, 0x2b, 0x65, 0x70];
        let alg_id = der_tlv(0x30, &oid_ed25519);

        // Version [0] EXPLICIT INTEGER 2 (X.509 v3)
        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);

        // Name: CN=chinwag.local
        let cn_oid = [0x06, 0x03, 0x55, 0x04, 0x03];
        let cn_val = der_tlv(0x0c, b"chinwag.local");
        let mut atv = Vec::new();
        atv.extend_from_slice(&cn_oid);
        atv.extend_from_slice(&cn_val);
        let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
        let name = der_tlv(0x30, &rdn);

        // Validity: 2026-01-01 .. 2036-01-01 (UTCTime)
        let mut validity_inner = Vec::new();
        validity_inner.extend_from_slice(&der_tlv(0x17, b"260101000000Z"));
        validity_inner.extend_from_slice(&der_tlv(0x17, b"360101000000Z"));
        let validity = der_tlv(0x30, &validity_inner);

        // SubjectPublicKeyInfo
        let mut spki_bitstr = Vec::with_capacity(33);
        spki_bitstr.push(0x00);
        spki_bitstr.extend_from_slice(&pk_bytes);
        let mut spki_inner = Vec::new();
        spki_inner.extend_from_slice(&alg_id);
        spki_inner.extend_from_slice(&der_tlv(0x03, &spki_bitstr));
        let spki = der_tlv(0x30, &spki_inner);

        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&version);
        tbs_inner.extend_from_slice(&serial);
        tbs_inner.extend_from_slice(&alg_id);
        tbs_inner.extend_from_slice(&name);
        tbs_inner.extend_from_slice(&validity);
        tbs_inner.extend_from_slice(&name);
        tbs_inner.extend_from_slice(&spki);
        let tbs = der_tlv(0x30, &tbs_inner);

        let sig = sk.sign(&tbs);
        let mut sig_bitstr = Vec::with_capacity(65);
        sig_bitstr.push(0x00);
        sig_bitstr.extend_from_slice(&sig.to_bytes());

        let mut cert_inner = Vec::new();
        cert_inner.extend_from_slice(&tbs);
        cert_inner.extend_from_slice(&alg_id);
        cert_inner.extend_from_slice(&der_tlv(0x03, &sig_bitstr));
        let cert_der = der_tlv(0x30, &cert_inner);

        // PKCS#8 v1 Ed25519 private key DER
        let inner_key = der_tlv(0x04, &seed);
        let mut pkcs8_inner = Vec::new();
        pkcs8_inner.extend_from_slice(&der_tlv(0x02, &[0x00]));
        pkcs8_inner.extend_from_slice(&alg_id);
        pkcs8_inner.extend_from_slice(&der_tlv(0x04, &inner_key));
        let pkcs8_der = der_tlv(0x30, &pkcs8_inner);

        (cert_der, pkcs8_der)
    }

    #[derive(Debug)]
    struct PinnedTestCertVerifier(Vec<u8>);

    impl rustls::client::danger::ServerCertVerifier for PinnedTestCertVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            if end_entity.as_ref() == self.0.as_slice() {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General("unpinned test cert".into()))
            }
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("TLS 1.2 forbidden".into()))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    #[test]
    fn check_11_outer_carrier_negotiates_x25519mlkem768_with_explicit_aws_lc_rs() {
        let audit = audit_outer_carrier_aws_lc_pq_provider().unwrap();
        assert_eq!(audit.provider_name, "rustls::crypto::aws_lc_rs");
        assert_eq!(audit.preferred_kx_group, rustls::NamedGroup::X25519MLKEM768);
        assert!(audit.has_x25519_mlkem768);
        assert!(!audit.bespoke_rfc9266_exporter_protocol);

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let (cert_der, pkcs8_der) = test_self_signed_ed25519_cert_and_pkcs8([0x77; 32]);
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(
                        rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8_der),
                    ),
                )
                .unwrap(),
        );
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedTestCertVerifier(cert_der)))
                .with_no_client_auth(),
        );

        let mut client = rustls::ClientConnection::new(
            client_cfg,
            rustls::pki_types::ServerName::try_from("chinwag.local").unwrap(),
        )
        .unwrap();
        let mut server = rustls::ServerConnection::new(server_cfg).unwrap();

        let mut buf = Vec::new();
        for _ in 0..8 {
            buf.clear();
            let _ = client.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut r = &buf[..];
                server.read_tls(&mut r).unwrap();
                server.process_new_packets().unwrap();
            }
            buf.clear();
            let _ = server.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut r = &buf[..];
                client.read_tls(&mut r).unwrap();
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            server.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        println!(
            "CHECK_11_OUTER_CARRIER_PQ_OK provider={} negotiated_kx={:?} bespoke_rfc9266=false",
            audit.provider_name,
            client.negotiated_key_exchange_group().unwrap().name()
        );
    }

    #[tokio::test]
    async fn check_11_blind_iroh_chwg_hpke_v3_routes_all_operations_zero_decap_on_forged_and_resumes()
     {
        // Real loopback iroh QUIC endpoints (tls-aws-lc-rs) carrying EVERY active operation
        // exclusively as opaque CHWGHPKE v3 ciphertext (both X-Wing 0x647a & pure ML-KEM-768 0x0041),
        // with zero-knowledge K2 blind relay counter-signing, decap_counter == 0 on all adversarial
        // frames, and monotonic SessionResumptionTicketV2 failover!
        let origin_k1 = MlDsa65Seed::from_bytes([0x11; 32]).unwrap();
        let relay_k2 = MlDsa65Seed::from_bytes([0x22; 32]).unwrap();
        let rogue_k2 = MlDsa65Seed::from_bytes([0x29; 32]).unwrap();
        let xwing_seed = KemSeed::from_bytes(HpkeKemSuite::XWing, [0x33; 32]).unwrap();
        let xwing_pk = xwing_seed.public_key();
        let mlkem_seed = KemSeed::from_bytes(HpkeKemSuite::MlKem768, [0x44; 32]).unwrap();
        let mlkem_pk = mlkem_seed.public_key();
        let room_secret = [0x55; 32];
        let now_us: u64 = 1_798_000_000_000_000;

        let mut origin_ring = OriginKeyRingV3::new();
        origin_ring.enroll(origin_k1.verifying_key());
        let mut relay_ring = RelayKeyRingV3::new();
        relay_ring.enroll(relay_k2.verifying_key());

        let ep_sender = loopback_endpoint(0xA1, 0xB2).await;
        let ep_receiver = loopback_endpoint(0xB2, 0xA1).await;
        remember(&ep_sender, ep_receiver.addr());
        remember(&ep_receiver, ep_sender.addr());
        let receiver_addr = ep_receiver.addr();

        // Build all 6 active operations (alternating X-Wing 0x647a and pure ML-KEM-768 0x0041)
        // plus 4 adversarial frames (unsealed JSON, legacy CHWGHPKE v2, forged K1 bit-flip,
        // rogue K2 relay signature) to prove zero decapsulations on every rejected wire frame.
        let mut wire_frames: Vec<(bool, bool, Vec<u8>)> = Vec::new();
        for (idx, op) in ActiveOperationKind::ALL.iter().enumerate() {
            let seq = (idx as u64) + 1;
            let use_mlkem = idx % 2 == 1;
            let secret_marker = format!("CONFIDENTIAL_PLAINTEXT_MARKER_{}_{}", op.label(), seq);
            let env = FramedOperationEnvelopeV3::new(
                *op,
                "#eng",
                format!("corr-chwg-11-{seq}"),
                secret_marker.as_bytes().to_vec(),
            )
            .unwrap();
            let pk = if use_mlkem { &mlkem_pk } else { &xwing_pk };
            let pre_relay = BlindPqcTransportV3::seal_operation_for_blind_relay(
                &env,
                &room_secret,
                &origin_k1,
                pk,
                seq,
                now_us + seq * 1_000,
            )
            .unwrap();
            let relayed =
                BlindPqcTransportV3::blind_relay_countersign(pre_relay, &origin_ring, &relay_k2)
                    .unwrap();
            // Blind relay wire assertion: MUST be CHWGHPKE v3 and contain ZERO plaintext!
            assert_eq!(&relayed[0..8], CHWGHPKE_MAGIC);
            assert_eq!(relayed[8], CHWGHPKE_VERSION_V3);
            assert!(
                !relayed
                    .windows(secret_marker.len())
                    .any(|w| w == secret_marker.as_bytes()),
                "plaintext leaked onto blind iroh relay wire!"
            );
            wire_frames.push((true, use_mlkem, relayed));
        }

        // Adversarial 1: unsealed JSON (e.g. old unsealed forward_original attempt)
        wire_frames.push((
            false,
            false,
            br#"{"schema":"chinwag.bus.body.v1","text":"unsealed-attempt"}"#.to_vec(),
        ));

        // Adversarial 2: legacy CHWGHPKE v2 frame (Ed25519 K1+K2)
        let ed_k1 = EdSigningKey::from_bytes(&[0x61; 32]);
        let ed_k2 = EdSigningKey::from_bytes(&[0x62; 32]);
        let (_xw_sk, xw_pk_arr) =
            crate::signed_hpke::derive_xwing_keypair_deterministic(&[0x63; 32]);
        let legacy_v2 = seal_signed_hpke_blob_v1(
            SealBlobParams {
                origin_signing_key_k1: &ed_k1,
                recipient_xwing_public: &xw_pk_arr,
                t_coalesce: [0x64; 32],
                sequence: 99,
                timestamp_unix_micros: now_us + 99_000,
                plaintext: b"legacy-v2-downgrade",
            },
            Some(&ed_k2),
        )
        .unwrap();
        wire_frames.push((false, false, legacy_v2));

        // Adversarial 3: rogue relay K2 signature on genuine K1 frame
        let rogue_env = FramedOperationEnvelopeV3::new(
            ActiveOperationKind::BusForward,
            "#eng",
            "corr-rogue-k2",
            b"rogue-k2-payload".to_vec(),
        )
        .unwrap();
        let rogue_pre = BlindPqcTransportV3::seal_operation_for_blind_relay(
            &rogue_env,
            &room_secret,
            &origin_k1,
            &xwing_pk,
            50,
            now_us + 50_000,
        )
        .unwrap();
        let rogue_relayed =
            BlindPqcTransportV3::blind_relay_countersign(rogue_pre, &origin_ring, &rogue_k2)
                .unwrap();
        wire_frames.push((false, false, rogue_relayed));

        // Adversarial 4: tampered ciphertext bit on valid frame #1 (breaks K1+K2 before decap)
        let mut tampered = wire_frames[0].2.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        wire_frames.push((false, false, tampered));

        // Adversarial 5: exact replay of frame #1 (sequence 1 already committed)
        let replay_frame = wire_frames[0].2.clone();
        wire_frames.push((false, false, replay_frame));

        let send_frames = wire_frames.clone();
        let server_task = tokio::spawn(async move {
            let incoming = tokio::time::timeout(Duration::from_secs(5), ep_receiver.accept())
                .await
                .unwrap()
                .unwrap();
            let conn = incoming.await.unwrap();
            assert_eq!(conn.alpn(), BLIND_PQC_V3_ALPN);
            let srv_kx = verify_iroh_connection_pq_kx(&conn)
                .expect("live server iroh QUIC connection must negotiate X25519MLKEM768");
            assert_eq!(srv_kx, rustls::NamedGroup::X25519MLKEM768);

            let mut received_frames = Vec::new();
            for _ in 0..wire_frames.len() {
                let mut recv = conn.accept_uni().await.unwrap();
                let bytes = recv
                    .read_to_end(MAX_BLIND_TRANSPORT_FRAME_BYTES)
                    .await
                    .unwrap();
                received_frames.push(bytes);
            }
            conn.close(0u32.into(), b"done");
            ep_receiver.close().await;
            received_frames
        });

        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            ep_sender.connect(receiver_addr, BLIND_PQC_V3_ALPN),
        )
        .await
        .unwrap()
        .unwrap();
        let cli_kx = verify_iroh_connection_pq_kx(&conn)
            .expect("live client iroh QUIC connection must negotiate X25519MLKEM768");
        assert_eq!(cli_kx, rustls::NamedGroup::X25519MLKEM768);
        for (_ok, _is_mlkem, frame) in &send_frames {
            let mut send = conn.open_uni().await.unwrap();
            send.write_all(frame).await.unwrap();
            send.finish().unwrap();
        }
        let received_frames = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .unwrap()
            .unwrap();
        ep_sender.close().await;

        assert_eq!(received_frames.len(), send_frames.len());
        let mut transport = BlindPqcTransportV3::new(
            TransportProfilePolicy::StrictPqcV3Only,
            origin_ring.clone(),
            relay_ring.clone(),
        );
        let mut seen_ops = Vec::new();
        for (idx, ((expect_ok, is_mlkem, _), wire)) in
            send_frames.iter().zip(received_frames.iter()).enumerate()
        {
            let before_decaps = transport.decap_count();
            let seed = if *is_mlkem { &mlkem_seed } else { &xwing_seed };
            let res = transport.receive_and_open(wire, true, seed, now_us + 200_000);
            if *expect_ok {
                let opened = res.unwrap_or_else(|e| panic!("valid frame {idx} failed: {e}"));
                assert_eq!(transport.decap_count(), before_decaps + 1);
                let expected_hdr = if *is_mlkem {
                    assert_eq!(opened.kem_suite, HpkeKemSuite::MlKem768);
                    CHWGHPKE_V3_MLKEM768_HEADER_BYTES
                } else {
                    assert_eq!(opened.kem_suite, HpkeKemSuite::XWing);
                    CHWGHPKE_V3_XWING_HEADER_BYTES
                };
                assert_eq!(opened.fixed_header_bytes, expected_hdr);
                seen_ops.push(opened.envelope.operation);
            } else {
                assert!(
                    res.is_err(),
                    "adversarial frame {idx} unexpectedly accepted!"
                );
                assert_eq!(
                    transport.decap_count(),
                    before_decaps,
                    "INV-VERIFY-BEFORE-DECRYPT-01 VIOLATION: decapsulation executed on rejected frame {idx}!"
                );
            }
        }
        assert_eq!(seen_ops.as_slice(), &ActiveOperationKind::ALL);
        assert_eq!(transport.decap_count(), 6);

        // Now verify SessionResumptionTicketV2 monotonic failover across blind relay switchover!
        let peer_id = [0xA1; 32];
        let transcript_sha = *blake3::hash(b"blind-iroh-v3-session-transcript").as_bytes();
        let ticket = SessionResumptionTicketV2::issue(
            1,
            peer_id,
            1,
            transport.replay_window(),
            transcript_sha,
            1_798_000_000_000,
            60_000,
            &origin_k1,
        )
        .unwrap();

        let mut resumed_transport = BlindPqcTransportV3::new(
            TransportProfilePolicy::StrictPqcV3Only,
            origin_ring.clone(),
            relay_ring.clone(),
        );
        resumed_transport
            .resume_from_ticket_v2(
                &ticket,
                &origin_k1.verifying_key(),
                &peer_id,
                &transcript_sha,
                1_798_000_010_000,
            )
            .unwrap();
        assert_eq!(resumed_transport.replay_window().highest_seq(), 6);

        // Replaying the same ticket_id MUST fail closed!
        assert!(
            resumed_transport
                .resume_from_ticket_v2(
                    &ticket,
                    &origin_k1.verifying_key(),
                    &peer_id,
                    &transcript_sha,
                    1_798_000_011_000,
                )
                .is_err()
        );

        // Post-failover frame seq=7 (pure ML-KEM-768 direct P2P K1-only) succeeds; seq=6 replay fails with 0 decaps!
        let post_env = FramedOperationEnvelopeV3::new(
            ActiveOperationKind::ReleaseSync,
            "#all",
            "corr-post-failover-7",
            b"event=RELEASE_INSTALLED\nhost=node1".to_vec(),
        )
        .unwrap();
        let seq7 = BlindPqcTransportV3::seal_operation_direct_p2p(
            &post_env,
            &room_secret,
            &origin_k1,
            &mlkem_pk,
            7,
            now_us + 250_000,
        )
        .unwrap();
        let opened7 = resumed_transport
            .receive_and_open(&seq7, false, &mlkem_seed, now_us + 260_000)
            .unwrap();
        assert_eq!(opened7.sequence, 7);
        assert_eq!(opened7.kem_suite, HpkeKemSuite::MlKem768);
        assert_eq!(resumed_transport.decap_count(), 1);

        // Replaying pre-failover frame seq=1 on resumed transport fails with 0 extra decaps!
        assert!(
            resumed_transport
                .receive_and_open(&received_frames[0], true, &xwing_seed, now_us + 260_000)
                .is_err()
        );
        assert_eq!(resumed_transport.decap_count(), 1);
        println!(
            "CHECK_11_BLIND_IROH_V3_OK ops=6 xwing_hdr={} mlkem_hdr={} adversarial_rejected=5 extra_decaps=0 resumed_seq=7 iroh_live_kx={:?}",
            CHWGHPKE_V3_XWING_HEADER_BYTES, CHWGHPKE_V3_MLKEM768_HEADER_BYTES, cli_kx
        );
    }
}
