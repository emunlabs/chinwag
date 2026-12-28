//! Room discovery v2 records: ML-DSA-65 auth, advertisement and storage receipt.
//!
//! Wire actor and coordinator IDs are the plain SHA-256 of the raw verifying key. They are not
//! the domain-separated roster key IDs returned by [`MlDsa65PublicKey::key_id`].

use super::{
    Error, MAX_ADDRESSES, MAX_SAFE, ROOM, ValidatedRoomMessage, canonical_addresses_profile,
    canonical_text, check_fresh, encode_hex, is_id, push_line,
};
use crate::{relay_policy::RelayPolicy, room_binding::DaemonRoomIdentityV2};
use chinwag_pqc::mldsa::{MlDsa65PublicKey, MlDsa65Signature};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, net::SocketAddr};

pub const PATH_CHALLENGE_V2: &str = "/room/genesis/v2/challenge";
pub const PATH_WS_V2: &str = "/room/genesis/v2/ws";
pub const PATH_PEER_V2: &str = "/room/genesis/v2/peer";
pub const AUTH_DOMAIN_V2: &str = "chinwag-do-auth/v2";
pub const AD_DOMAIN_V2: &str = "chinwag-room-peer/v2";
pub const RECEIPT_DOMAIN_V2: &str = "chinwag-peer-stored/v2";
pub const MAX_V2_CHALLENGE_BODY_BYTES: usize = 1_024;
pub const MAX_V2_ROOM_FRAME_BYTES: usize = 24_576;
pub const MAX_V2_PQC_PEER_KEM_BYTES: usize = 12_288;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeV2 {
    pub v: u8,
    pub room: String,
    pub actor_id: String,
    pub operation: String,
    pub session_id: String,
    pub nonce: String,
    pub expiry_unix: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvertisementV2 {
    pub v: u8,
    pub room: String,
    pub actor_id: String,
    pub session_id: String,
    pub challenge_nonce: String,
    pub revision: u64,
    pub expiry_unix: u64,
    pub node_id: String,
    pub direct_addresses: Vec<String>,
    pub pqc_peer_kem_json: String,
    pub signature_mldsa65_b64u: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptV2 {
    pub v: u8,
    pub domain: String,
    pub actor_id: String,
    pub session_id: String,
    pub challenge_nonce: String,
    pub revision: u64,
    pub expiry_unix: u64,
    pub advertisement_sha256: String,
    pub coordinator_key_id: String,
    pub signature_mldsa65_b64u: String,
}

/// The only server-to-client frame. The receipt is mandatory in v2.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum ServerMessageV2 {
    #[serde(rename = "peer_advertisement_v2")]
    PeerAdvertisementV2 {
        advertisement: AdvertisementV2,
        receipt: ReceiptV2,
    },
}

/// `sha256_hex(raw ML-DSA-65 verifying key)`, as used in every v2 room record.
#[must_use]
pub fn room_key_id(key: &MlDsa65PublicKey) -> String {
    encode_hex(&Sha256::digest(key.as_bytes()))
}

pub fn validate_challenge(
    ch: &ChallengeV2,
    actor: &MlDsa65PublicKey,
    operation: &str,
    session: Option<&str>,
    now: u64,
) -> Result<(), Error> {
    if ch.v != 2
        || ch.room != ROOM
        || ch.operation != operation
        || !is_id(&ch.actor_id)
        || !is_id(&ch.session_id)
        || !is_id(&ch.nonce)
    {
        return Err(Error::Malformed);
    }
    let session_matches = match operation {
        "attach" => session.is_none(),
        "advertise" => session == Some(ch.session_id.as_str()),
        _ => return Err(Error::Malformed),
    };
    if !session_matches || ch.actor_id != room_key_id(actor) {
        return Err(Error::Pin);
    }
    check_fresh(ch.expiry_unix, now)
}

fn auth_preimage(ch: &ChallengeV2) -> String {
    format!(
        "{AUTH_DOMAIN_V2}\nroom={ROOM}\nactor={}\noperation={}\nsession={}\nnonce={}\nexpiry={}\n",
        ch.actor_id, ch.operation, ch.session_id, ch.nonce, ch.expiry_unix
    )
}

/// The caller must already have applied [`validate_challenge`]. The actor pin is rechecked here.
pub fn auth_headers(
    identity: &DaemonRoomIdentityV2<'_>,
    ch: &ChallengeV2,
) -> Result<Vec<(&'static str, String)>, Error> {
    if ch.v != 2
        || ch.room != ROOM
        || !matches!(ch.operation.as_str(), "attach" | "advertise")
        || !is_id(&ch.session_id)
        || !is_id(&ch.nonce)
    {
        return Err(Error::Malformed);
    }
    if ch.actor_id != room_key_id(identity.public_key()) {
        return Err(Error::Pin);
    }
    let signature = sign(identity, &auth_preimage(ch))?;
    Ok(vec![
        ("chinwag-room", ROOM.to_owned()),
        ("chinwag-actor", ch.actor_id.clone()),
        ("chinwag-operation", ch.operation.clone()),
        ("chinwag-session", ch.session_id.clone()),
        ("chinwag-nonce", ch.nonce.clone()),
        ("chinwag-expiry", ch.expiry_unix.to_string()),
        ("chinwag-signature", signature),
    ])
}

/// Direct addresses may be empty only when the policy selects a relay.
pub fn sign_advertisement(
    identity: &DaemonRoomIdentityV2<'_>,
    ch: &ChallengeV2,
    revision: u64,
    addresses: &[SocketAddr],
    pqc_peer_kem_json: &str,
    now: u64,
    policy: &RelayPolicy,
) -> Result<AdvertisementV2, Error> {
    validate_challenge(
        ch,
        identity.public_key(),
        "advertise",
        Some(&ch.session_id),
        now,
    )?;
    if addresses.len() > MAX_ADDRESSES {
        return Err(Error::Malformed);
    }
    let mut wire = AdvertisementV2 {
        v: 2,
        room: ROOM.to_owned(),
        actor_id: ch.actor_id.clone(),
        session_id: ch.session_id.clone(),
        challenge_nonce: ch.nonce.clone(),
        revision,
        expiry_unix: ch.expiry_unix,
        node_id: encode_hex(identity.endpoint_id().as_bytes()),
        direct_addresses: addresses
            .iter()
            .map(|address| canonical_text(*address))
            .collect::<Result<_, _>>()?,
        pqc_peer_kem_json: pqc_peer_kem_json.to_owned(),
        signature_mldsa65_b64u: String::new(),
    };
    let (message, _) = advertisement_preimage(&wire, policy)?;
    wire.signature_mldsa65_b64u = sign(identity, &message)?;
    Ok(wire)
}

/// Checks the peer's signature, carrier endpoint and freshness. The KEM descriptor is bound by
/// hash but still opaque here: the caller must verify it against its own roster.
pub fn verify_advertisement(
    wire: &AdvertisementV2,
    actor: &MlDsa65PublicKey,
    endpoint: EndpointId,
    now: u64,
    policy: &RelayPolicy,
) -> Result<Vec<SocketAddr>, Error> {
    let (message, addresses) = advertisement_preimage(wire, policy)?;
    if wire.actor_id != room_key_id(actor) || wire.node_id != encode_hex(endpoint.as_bytes()) {
        return Err(Error::Pin);
    }
    verify(actor, &message, &wire.signature_mldsa65_b64u)?;
    check_fresh(wire.expiry_unix, now)?;
    Ok(addresses)
}

/// Binds every receipt field to this advertisement and to the pinned coordinator key.
pub fn verify_receipt(
    receipt: &ReceiptV2,
    coordinator: &MlDsa65PublicKey,
    wire: &AdvertisementV2,
    policy: &RelayPolicy,
) -> Result<(), Error> {
    if receipt.coordinator_key_id != room_key_id(coordinator) {
        return Err(Error::Pin);
    }
    let (message, _) = advertisement_preimage(wire, policy)?;
    if receipt.v != 2
        || receipt.domain != RECEIPT_DOMAIN_V2
        || receipt.actor_id != wire.actor_id
        || receipt.session_id != wire.session_id
        || receipt.challenge_nonce != wire.challenge_nonce
        || receipt.revision != wire.revision
        || receipt.expiry_unix != wire.expiry_unix
        || receipt.advertisement_sha256 != encode_hex(&Sha256::digest(message.as_bytes()))
    {
        return Err(Error::Receipt);
    }
    verify(
        coordinator,
        &receipt_preimage(receipt),
        &receipt.signature_mldsa65_b64u,
    )
}

fn advertisement_preimage(
    wire: &AdvertisementV2,
    policy: &RelayPolicy,
) -> Result<(String, Vec<SocketAddr>), Error> {
    if wire.v != 2
        || wire.room != ROOM
        || !is_id(&wire.actor_id)
        || !is_id(&wire.session_id)
        || !is_id(&wire.challenge_nonce)
        || !is_id(&wire.node_id)
        || wire.revision == 0
        || wire.revision > MAX_SAFE
        || wire.expiry_unix == 0
        || wire.expiry_unix > MAX_SAFE
        || wire.pqc_peer_kem_json.is_empty()
        || wire.pqc_peer_kem_json.len() > MAX_V2_PQC_PEER_KEM_BYTES
        || serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(
            &wire.pqc_peer_kem_json,
        )
        .is_err()
    {
        return Err(Error::Malformed);
    }
    let addresses = canonical_addresses_profile(&wire.direct_addresses, policy.has_relay())?;
    if addresses.iter().collect::<BTreeSet<_>>().len() != addresses.len() {
        return Err(Error::Malformed);
    }
    let mut out = format!(
        "{AD_DOMAIN_V2}\nv=2\nroom={ROOM}\nactor={}\nsession={}\nnonce={}\nrevision={}\nexpiry={}\nnode_id={}\naddresses_count={}\n",
        wire.actor_id,
        wire.session_id,
        wire.challenge_nonce,
        wire.revision,
        wire.expiry_unix,
        wire.node_id,
        addresses.len()
    );
    for address in &wire.direct_addresses {
        push_line(&mut out, &format!("addr={address}"));
    }
    let kem = encode_hex(&Sha256::digest(wire.pqc_peer_kem_json.as_bytes()));
    push_line(&mut out, &format!("pqc_peer_kem_sha256={kem}"));
    Ok((out, addresses))
}

fn receipt_preimage(receipt: &ReceiptV2) -> String {
    format!(
        "{RECEIPT_DOMAIN_V2}\nv=2\nroom={ROOM}\nactor={}\nsession={}\nnonce={}\nrevision={}\nexpiry={}\nadvertisement_sha256={}\ncoordinator_key_id={}\n",
        receipt.actor_id,
        receipt.session_id,
        receipt.challenge_nonce,
        receipt.revision,
        receipt.expiry_unix,
        receipt.advertisement_sha256,
        receipt.coordinator_key_id
    )
}

fn sign(identity: &DaemonRoomIdentityV2<'_>, message: &str) -> Result<String, Error> {
    Ok(identity
        .sign_validated_room_message(&ValidatedRoomMessage(message.as_bytes()))
        .map_err(|_| Error::Signature)?
        .to_b64url())
}

fn verify(key: &MlDsa65PublicKey, message: &str, signature: &str) -> Result<(), Error> {
    let signature = MlDsa65Signature::from_b64url(signature).map_err(|_| Error::Signature)?;
    key.verify_raw(message.as_bytes(), &signature)
        .map_err(|_| Error::Signature)
}

#[cfg(test)]
pub(crate) fn receipt_for_test(
    coordinator: &chinwag_pqc::mldsa::MlDsa65Seed,
    wire: &AdvertisementV2,
    policy: &RelayPolicy,
) -> ReceiptV2 {
    let (message, _) = advertisement_preimage(wire, policy).unwrap();
    let mut receipt = ReceiptV2 {
        v: 2,
        domain: RECEIPT_DOMAIN_V2.into(),
        actor_id: wire.actor_id.clone(),
        session_id: wire.session_id.clone(),
        challenge_nonce: wire.challenge_nonce.clone(),
        revision: wire.revision,
        expiry_unix: wire.expiry_unix,
        advertisement_sha256: encode_hex(&Sha256::digest(message.as_bytes())),
        coordinator_key_id: room_key_id(&coordinator.verifying_key()),
        signature_mldsa65_b64u: String::new(),
    };
    receipt.signature_mldsa65_b64u = coordinator
        .sign_raw(receipt_preimage(&receipt).as_bytes())
        .unwrap()
        .to_b64url();
    receipt
}

#[cfg(test)]
#[path = "v2_tests.rs"]
mod tests;
