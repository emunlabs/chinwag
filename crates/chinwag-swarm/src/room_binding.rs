//! Ordinary room transport membership. Stored-peer receipts do not confer a
//! mesh ticket, production K2 license, task admission or message processing.
#![forbid(unsafe_code)]

use crate::{
    identity::Identity,
    relay_policy::RelayPolicy,
    room_wire::{
        self, Advertisement, Receipt, ValidatedRoomMessage,
        v2::{AdvertisementV2, ReceiptV2},
    },
};
use chinwag_pqc::mldsa::{MlDsa65PublicKey, MlDsa65Seed, MlDsa65Signature};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, SecretKey, Signature,
    endpoint::{AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks},
};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

// Finite per-owner retention, including the initial own advertisement. Never
// discard an old nonce while the same session can still authorize renewals.
const MAX_OWN_PRESENCE_NONCES: usize = 4096;

#[derive(serde::Serialize)]
pub struct BindingPosture {
    pub phase: &'static str,
    pub own_revision: Option<u64>,
    pub own_expiry_unix: Option<u64>,
    pub peer_revision: Option<u64>,
    pub peer_expiry_unix: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("ordinary daemon room binding unavailable")]
pub enum BindingError {
    Configuration,
    Endpoint,
    Unavailable,
    Receipt,
    Replay,
    Expired,
    Revoked,
    Time,
    #[error("the room peer KEM descriptor was refused ({0})")]
    PeerKem(&'static str),
}

fn same_endpoint(left: EndpointId, right: EndpointId) -> bool {
    bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}
mod signer_seal {
    pub trait Sealed {}
}
/// Sealed signers accept only a message validated by the existing room codec.
/// The nonconstructible message type prevents a general raw signing API.
pub trait RoomSigner: signer_seal::Sealed {
    fn endpoint_id(&self) -> EndpointId;
    #[doc(hidden)]
    fn sign_validated_room_message(&self, message: &ValidatedRoomMessage<'_>) -> Signature;
}
impl signer_seal::Sealed for Identity {}
impl RoomSigner for Identity {
    fn endpoint_id(&self) -> EndpointId {
        Identity::endpoint_id(self)
    }
    fn sign_validated_room_message(&self, message: &ValidatedRoomMessage<'_>) -> Signature {
        self.secret_key().sign(message.bytes())
    }
}
/// An opaque already-owned daemon key joined to the actual bound endpoint.
/// This identity does not assert SSH provenance or room/coordinator approval.
pub struct DaemonRoomIdentity {
    key: SecretKey,
    endpoint: EndpointId,
}
impl DaemonRoomIdentity {
    pub fn for_endpoint(key: SecretKey, endpoint: &Endpoint) -> Result<Self, BindingError> {
        if !same_endpoint(key.public(), endpoint.id()) {
            return Err(BindingError::Endpoint);
        }
        Ok(Self {
            key,
            endpoint: endpoint.id(),
        })
    }
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint
    }
}
impl signer_seal::Sealed for DaemonRoomIdentity {}
impl RoomSigner for DaemonRoomIdentity {
    fn endpoint_id(&self) -> EndpointId {
        self.endpoint
    }
    fn sign_validated_room_message(&self, message: &ValidatedRoomMessage<'_>) -> Signature {
        self.key.sign(message.bytes())
    }
}

/// The daemon's ML-DSA-65 room actor joined to its bound carrier endpoint. Like the v1 signers,
/// it signs only messages that the room codec has validated.
pub struct DaemonRoomIdentityV2<'a> {
    seed: &'a MlDsa65Seed,
    public: MlDsa65PublicKey,
    endpoint: EndpointId,
}
impl<'a> DaemonRoomIdentityV2<'a> {
    pub fn new(seed: &'a MlDsa65Seed, endpoint: EndpointId) -> Self {
        Self {
            seed,
            public: seed.verifying_key(),
            endpoint,
        }
    }
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint
    }
    pub fn public_key(&self) -> &MlDsa65PublicKey {
        &self.public
    }
    pub(crate) fn sign_validated_room_message(
        &self,
        message: &ValidatedRoomMessage<'_>,
    ) -> Result<MlDsa65Signature, BindingError> {
        self.seed
            .sign_raw(message.bytes())
            .map_err(|_| BindingError::Configuration)
    }
}

/// Independently selected ML-DSA-65 keys for room discovery v2.
#[derive(Clone)]
pub struct RoomPqcConfig {
    pub coordinator: MlDsa65PublicKey,
    pub local: MlDsa65PublicKey,
    pub peer: MlDsa65PublicKey,
}

/// A gate accepts records of exactly one room version, chosen at construction.
#[derive(Clone)]
enum RoomPins {
    V1(EndpointId),
    V2(Box<RoomPqcConfig>),
}

/// Checks a peer's opaque KEM descriptor against the local roster before admission.
/// Arguments are the peer endpoint, the exact signed JSON and the current Unix time.
pub type PeerKemValidator<'a> =
    dyn Fn(EndpointId, &str, u64) -> Result<(), &'static str> + Send + Sync + 'a;

/// Selected configuration data only. Parsing pins or matching relay strings
/// never installs a peer. ROOT's selected-config loader owns its provenance.
#[derive(Clone)]
pub struct DaemonPairConfig {
    configuration_id: String,
    generation: u64,
    local: EndpointId,
    peer: EndpointId,
    pins: RoomPins,
    policy: Arc<RelayPolicy>,
}
impl DaemonPairConfig {
    pub fn try_new(
        configuration_id: String,
        generation: u64,
        local: EndpointId,
        peer: EndpointId,
        coordinator: EndpointId,
        policy: Arc<RelayPolicy>,
    ) -> Result<Self, BindingError> {
        if same_endpoint(local, coordinator) || same_endpoint(peer, coordinator) {
            return Err(BindingError::Configuration);
        }
        let pins = RoomPins::V1(coordinator);
        Self::with_pins(configuration_id, generation, local, peer, pins, policy)
    }

    /// Room discovery v2. All three ML-DSA-65 keys must differ.
    pub fn try_new_v2(
        configuration_id: String,
        generation: u64,
        local: EndpointId,
        peer: EndpointId,
        keys: RoomPqcConfig,
        policy: Arc<RelayPolicy>,
    ) -> Result<Self, BindingError> {
        if keys.local == keys.peer
            || keys.local == keys.coordinator
            || keys.peer == keys.coordinator
        {
            return Err(BindingError::Configuration);
        }
        let pins = RoomPins::V2(Box::new(keys));
        Self::with_pins(configuration_id, generation, local, peer, pins, policy)
    }

    fn with_pins(
        configuration_id: String,
        generation: u64,
        local: EndpointId,
        peer: EndpointId,
        pins: RoomPins,
        policy: Arc<RelayPolicy>,
    ) -> Result<Self, BindingError> {
        if configuration_id.is_empty()
            || configuration_id.len() > 128
            || !configuration_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
            || generation == 0
            || generation > 9_007_199_254_740_991
            || same_endpoint(local, peer)
            || policy.relay_mode().is_err()
        {
            return Err(BindingError::Configuration);
        }
        Ok(Self {
            configuration_id,
            generation,
            local,
            peer,
            pins,
            policy,
        })
    }
    pub fn configuration_id(&self) -> &str {
        &self.configuration_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn local_endpoint_id(&self) -> EndpointId {
        self.local
    }
    pub fn peer_endpoint_id(&self) -> EndpointId {
        self.peer
    }
    /// The v1 Ed25519 coordinator pin. A v2 configuration has none.
    pub fn coordinator_endpoint_id(&self) -> Option<EndpointId> {
        match &self.pins {
            RoomPins::V1(coordinator) => Some(*coordinator),
            RoomPins::V2(_) => None,
        }
    }
    pub fn room_pqc(&self) -> Option<&RoomPqcConfig> {
        match &self.pins {
            RoomPins::V1(_) => None,
            RoomPins::V2(keys) => Some(keys),
        }
    }
    fn coordinator_v1(&self) -> Result<EndpointId, BindingError> {
        self.coordinator_endpoint_id()
            .ok_or(BindingError::Configuration)
    }
    pub fn relay_policy(&self) -> &RelayPolicy {
        &self.policy
    }
}

trait Clock: Send + Sync {
    fn now(&self) -> Result<(u64, Instant), BindingError>;
}
struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> Result<(u64, Instant), BindingError> {
        Ok((
            crate::room::now_unix().map_err(|_| BindingError::Time)?,
            Instant::now(),
        ))
    }
}
enum Evidence {
    V1(Box<(Advertisement, Receipt)>),
    V2 { pqc_peer_kem_json: String },
}
/// One advertisement whose signature and matching storage receipt were both verified.
pub struct PresenceRecord {
    pub actor_id: String,
    pub node_id: String,
    pub session_id: String,
    pub challenge_nonce: String,
    pub revision: u64,
    pub expiry_unix: u64,
    pub direct_addresses: Vec<String>,
    /// Taken from the verified storage receipt.
    pub advertisement_sha256: String,
    evidence: Evidence,
}
impl PresenceRecord {
    fn v1(ad: Advertisement, receipt: Receipt) -> Self {
        Self {
            actor_id: ad.actor_id.clone(),
            node_id: ad.node_id.clone(),
            session_id: ad.session_id.clone(),
            challenge_nonce: ad.challenge_nonce.clone(),
            revision: ad.revision,
            expiry_unix: ad.expiry_unix,
            direct_addresses: ad.direct_addresses.clone(),
            advertisement_sha256: receipt.advertisement_sha256.clone(),
            evidence: Evidence::V1(Box::new((ad, receipt))),
        }
    }
    fn v2(ad: AdvertisementV2, receipt: ReceiptV2) -> Self {
        Self {
            actor_id: ad.actor_id,
            node_id: ad.node_id,
            session_id: ad.session_id,
            challenge_nonce: ad.challenge_nonce,
            revision: ad.revision,
            expiry_unix: ad.expiry_unix,
            direct_addresses: ad.direct_addresses,
            advertisement_sha256: receipt.advertisement_sha256,
            evidence: Evidence::V2 {
                pqc_peer_kem_json: ad.pqc_peer_kem_json,
            },
        }
    }
}
struct OwnJoin {
    advertisement: PresenceRecord,
    session: String,
    origin: String,
    deadline: Instant,
    refresh_at: Instant,
}
/// A single renewal of the exact current own transport advertisement. Merely
/// preparing or retaining this ticket grants no additional time or authority.
pub(crate) struct OwnRenewal {
    previous: Arc<OwnJoin>,
}
impl OwnRenewal {
    pub(crate) fn advertisement(&self) -> &PresenceRecord {
        &self.previous.advertisement
    }
    pub(crate) fn next_revision(&self) -> Result<u64, BindingError> {
        self.previous
            .advertisement
            .revision
            .checked_add(1)
            .filter(|revision| *revision <= 9_007_199_254_740_991)
            .ok_or(BindingError::Replay)
    }
}
struct PeerJoin {
    advances_revision: bool,
    advertisement: PresenceRecord,
    address: EndpointAddr,
    deadline: Instant,
    generation: u64,
}
struct RetainedPeerLease {
    session_id: String,
    revision: u64,
    advertisement_sha256: String,
    expiry_unix: u64,
    deadline: Instant,
}
struct State {
    started: bool,
    active_owner: bool,
    reconnect_armed: bool,
    closed: bool,
    generation: u64,
    own: Option<Arc<OwnJoin>>,
    own_nonces: Vec<String>,
    peer: Option<Arc<PeerJoin>>,
    active_peer_session: Option<String>,
    last_peer_lease: Option<RetainedPeerLease>,
    seen_peer_sessions: BTreeMap<String, u64>,
}
struct Shared {
    config: DaemonPairConfig,
    state: Mutex<State>,
    clock: Arc<dyn Clock>,
}
/// A cloneable pending/live gate. Construction starts deny-all. Only the
/// original verified RoomSession owner can install its private proof state.
#[derive(Clone)]
pub struct DaemonPeerGate {
    shared: Arc<Shared>,
}
impl DaemonPeerGate {
    pub fn pending(config: DaemonPairConfig) -> Self {
        Self::with_clock(config, Arc::new(SystemClock))
    }
    fn with_clock(config: DaemonPairConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            shared: Arc::new(Shared {
                config,
                clock,
                state: Mutex::new(State {
                    started: false,
                    active_owner: false,
                    reconnect_armed: false,
                    closed: false,
                    generation: 0,
                    own: None,
                    own_nonces: Vec::new(),
                    peer: None,
                    active_peer_session: None,
                    last_peer_lease: None,
                    seen_peer_sessions: BTreeMap::new(),
                }),
            }),
        }
    }
    pub fn configuration(&self) -> &DaemonPairConfig {
        &self.shared.config
    }
    /// Sanitized observation only; no session, nonce, signature or task grant.
    pub fn posture(&self) -> Result<BindingPosture, BindingError> {
        let state = self
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        let (now, instant) = self.shared.clock.now()?;
        let own_expired = state.own.as_ref().is_some_and(|own| {
            check_time(own.advertisement.expiry_unix, own.deadline, now, instant).is_err()
        });
        let phase = if state.closed || own_expired {
            "HELD"
        } else if state.own.is_none() || state.peer.is_none() {
            "PENDING"
        } else if check_live(&state, now, instant).is_ok() {
            "LIVE_AT_OBSERVATION"
        } else {
            "HELD"
        };
        Ok(BindingPosture {
            phase,
            own_revision: state.own.as_ref().map(|own| own.advertisement.revision),
            own_expiry_unix: state.own.as_ref().map(|own| own.advertisement.expiry_unix),
            peer_revision: state.peer.as_ref().map(|peer| peer.advertisement.revision),
            peer_expiry_unix: state
                .peer
                .as_ref()
                .map(|peer| peer.advertisement.expiry_unix),
        })
    }
    pub fn hooks(&self) -> DaemonPeerHooks {
        DaemonPeerHooks { gate: self.clone() }
    }
    pub fn current_peer(&self) -> Result<VerifiedDaemonPeer, BindingError> {
        let state = self
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        let (now, instant) = self.shared.clock.now()?;
        check_live(&state, now, instant)?;
        let peer = state
            .peer
            .as_ref()
            .ok_or(BindingError::Unavailable)?
            .clone();
        Ok(VerifiedDaemonPeer {
            shared: Arc::downgrade(&self.shared),
            own: state.own.as_ref().ok_or(BindingError::Unavailable)?.clone(),
            peer,
        })
    }
    pub fn check_peer(&self, actual: EndpointId) -> Result<(), BindingError> {
        self.current_peer()?.revalidate_for(actual).map(|_| ())
    }
    /// Revocation only reduces access and is terminal for this gate/owner.
    /// A fresh selected configuration/session needs a fresh pending gate.
    pub fn revoke(&self) -> Result<(), BindingError> {
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        state.closed = true;
        state.active_owner = false;
        state.reconnect_armed = false;
        state.peer = None;
        state.own = None;
        Ok(())
    }
    pub(crate) fn begin_owner(
        &self,
        actual: EndpointId,
        coordinator: EndpointId,
        policy: &RelayPolicy,
        origin: &str,
    ) -> Result<DaemonRoomOwner, BindingError> {
        self.check_coordinator_v1(coordinator)?;
        self.claim_owner(actual, policy, origin, false)
    }
    /// Reopen an already-started, non-revoked gate after a transient room
    /// transport disconnect (`code 1000` / DO hibernation / EOF) whose previous
    /// owner explicitly suspended itself. Preserves all prior own nonces and
    /// retired peer session watermarks so no historical challenge or retired
    /// session can ever re-enter.
    pub(crate) fn reopen_owner(
        &self,
        actual: EndpointId,
        coordinator: EndpointId,
        policy: &RelayPolicy,
        origin: &str,
    ) -> Result<DaemonRoomOwner, BindingError> {
        self.check_coordinator_v1(coordinator)?;
        self.claim_owner(actual, policy, origin, true)
    }
    /// The v2 counterpart of [`Self::begin_owner`] and [`Self::reopen_owner`].
    pub(crate) fn owner_v2(
        &self,
        actual: EndpointId,
        coordinator: &MlDsa65PublicKey,
        policy: &RelayPolicy,
        origin: &str,
        reopen: bool,
    ) -> Result<DaemonRoomOwner, BindingError> {
        if self
            .shared
            .config
            .room_pqc()
            .is_none_or(|keys| &keys.coordinator != coordinator)
        {
            return Err(BindingError::Configuration);
        }
        self.claim_owner(actual, policy, origin, reopen)
    }
    fn check_coordinator_v1(&self, coordinator: EndpointId) -> Result<(), BindingError> {
        if same_endpoint(coordinator, self.shared.config.coordinator_v1()?) {
            Ok(())
        } else {
            Err(BindingError::Configuration)
        }
    }
    fn claim_owner(
        &self,
        actual: EndpointId,
        policy: &RelayPolicy,
        origin: &str,
        reopen: bool,
    ) -> Result<DaemonRoomOwner, BindingError> {
        let config = &self.shared.config;
        if !same_endpoint(actual, config.local) || policy != &*config.policy || origin.is_empty() {
            return Err(BindingError::Configuration);
        }
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        // Only a started gate whose last owner suspended itself may be reopened.
        if state.closed
            || state.active_owner
            || state.started != reopen
            || (reopen && !state.reconnect_armed)
        {
            return Err(BindingError::Revoked);
        }
        state.started = true;
        state.reconnect_armed = false;
        state.active_owner = true;
        Ok(DaemonRoomOwner {
            gate: self.clone(),
            origin: origin.into(),
            suspended_for_reconnect: false,
            first_peer_cutoff: None,
        })
    }
}
fn check_time(
    expiry: u64,
    deadline: Instant,
    now: u64,
    instant: Instant,
) -> Result<(), BindingError> {
    if now == 0
        || expiry <= now
        || expiry > now.checked_add(120).ok_or(BindingError::Time)?
        || instant >= deadline
    {
        return Err(BindingError::Expired);
    }
    Ok(())
}
fn check_live(state: &State, now: u64, instant: Instant) -> Result<(), BindingError> {
    if state.closed {
        return Err(BindingError::Revoked);
    }
    let own = state.own.as_ref().ok_or(BindingError::Unavailable)?;
    check_time(own.advertisement.expiry_unix, own.deadline, now, instant)?;
    let peer = state.peer.as_ref().ok_or(BindingError::Unavailable)?;
    if peer.generation != state.generation {
        return Err(BindingError::Revoked);
    }
    check_time(peer.advertisement.expiry_unix, peer.deadline, now, instant)
}
fn deadline(expiry: u64, now: u64, instant: Instant) -> Result<Instant, BindingError> {
    let remaining = expiry
        .checked_sub(now)
        .filter(|seconds| *seconds > 0 && *seconds <= 120)
        .ok_or(BindingError::Expired)?;
    instant
        .checked_add(Duration::from_secs(remaining))
        .ok_or(BindingError::Time)
}

/// Immutable verified facts plus a live owner join. Clone is not renewal:
/// every later frame/dial must revalidate against the original live gate.
#[derive(Clone)]
pub struct VerifiedDaemonPeer {
    shared: Weak<Shared>,
    own: Arc<OwnJoin>,
    peer: Arc<PeerJoin>,
}
impl VerifiedDaemonPeer {
    /// True only for a strictly increasing signed revision in a known session.
    /// A first record or a cached, still-valid record cannot reset backoff.
    /// This historical bit grants no authority to send a frame.
    pub fn advances_peer_revision(&self) -> bool {
        self.peer.advances_revision
    }

    pub fn peer_advertisement(&self) -> &PresenceRecord {
        &self.peer.advertisement
    }
    /// The same record, read for its receipt-bound `advertisement_sha256`.
    pub fn peer_storage_receipt(&self) -> &PresenceRecord {
        &self.peer.advertisement
    }
    /// The KEM descriptor accepted by the validator for this update. `None` for a v1 room.
    pub fn pqc_peer_kem_json(&self) -> Option<&str> {
        match &self.peer.advertisement.evidence {
            Evidence::V1(_) => None,
            Evidence::V2 { pqc_peer_kem_json } => Some(pqc_peer_kem_json),
        }
    }
    pub fn revalidate_for(&self, actual: EndpointId) -> Result<EndpointAddr, BindingError> {
        self.with_current(Some(actual), |_, _, peer| peer.address.clone())
    }
    fn with_current<T>(
        &self,
        actual: Option<EndpointId>,
        read: impl FnOnce(&Shared, &OwnJoin, &PeerJoin) -> T,
    ) -> Result<T, BindingError> {
        let shared = self.shared.upgrade().ok_or(BindingError::Revoked)?;
        if actual.is_some_and(|actual| !same_endpoint(actual, shared.config.peer)) {
            return Err(BindingError::Endpoint);
        }
        let state = shared.state.lock().map_err(|_| BindingError::Revoked)?;
        let (now, instant) = shared.clock.now()?;
        check_live(&state, now, instant)?;
        if !state
            .peer
            .as_ref()
            .is_some_and(|peer| Arc::ptr_eq(peer, &self.peer))
        {
            return Err(BindingError::Revoked);
        }
        let own = state.own.as_ref().ok_or(BindingError::Unavailable)?;
        if !Arc::ptr_eq(own, &self.own) {
            return Err(BindingError::Revoked);
        }
        Ok(read(&shared, own, &self.peer))
    }
    pub fn local_session_id(&self) -> Result<String, BindingError> {
        self.with_current(None, |_, own, _| own.session.clone())
    }
    pub fn configuration_id(&self) -> Result<String, BindingError> {
        self.with_current(None, |shared, _, _| shared.config.configuration_id.clone())
    }
    pub fn configuration_generation(&self) -> Result<u64, BindingError> {
        self.with_current(None, |shared, _, _| shared.config.generation)
    }
    /// Original v1 records. A v2 room has no v1 evidence and returns `Configuration`.
    pub fn own_advertisement_and_receipt(&self) -> Result<(Advertisement, Receipt), BindingError> {
        self.with_current(None, |_, own, _| match &own.advertisement.evidence {
            Evidence::V1(records) => Ok((**records).clone()),
            Evidence::V2 { .. } => Err(BindingError::Configuration),
        })?
    }
    pub fn control_plane_origin(&self) -> Result<String, BindingError> {
        self.with_current(None, |_, own, _| own.origin.clone())
    }
}

/// Optional endpoint adapter. ROOT keeps its local ephemeral publisher path
/// separate; installing these hooks gates remote daemon identities only.
#[derive(Clone)]
pub struct DaemonPeerHooks {
    gate: DaemonPeerGate,
}
impl std::fmt::Debug for DaemonPeerHooks {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DaemonPeerHooks")
    }
}
impl EndpointHooks for DaemonPeerHooks {
    async fn before_connect<'a>(
        &'a self,
        remote: &'a EndpointAddr,
        _alpn: &'a [u8],
    ) -> BeforeConnectOutcome {
        if self.gate.check_peer(remote.id).is_ok() {
            BeforeConnectOutcome::Accept
        } else {
            BeforeConnectOutcome::Reject
        }
    }
    async fn after_handshake<'a>(&'a self, connection: &'a Connection) -> AfterHandshakeOutcome {
        if self.gate.check_peer(connection.remote_id()).is_ok() {
            AfterHandshakeOutcome::Accept
        } else {
            AfterHandshakeOutcome::Reject {
                error_code: 0x403u32.into(),
                reason: b"ordinary_room_peer_unavailable".to_vec(),
            }
        }
    }
}

/// Original nonclone session owner; cancellation/drop revokes every issued
/// snapshot and hook unless explicitly suspended for transient reconnect.
/// It cannot mint proof from a public RoomProof boolean.
pub(crate) struct DaemonRoomOwner {
    gate: DaemonPeerGate,
    origin: String,
    suspended_for_reconnect: bool,
    first_peer_cutoff: Option<(u64, Instant)>,
}
impl DaemonRoomOwner {
    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }
    /// Clear active own/peer admissions and invalidate issued snapshots so the
    /// gate remains deny-all while reconnecting, without permanently revoking
    /// a healthy configuration on clean WebSocket `1000` / DO hibernation.
    /// Arms a single-use reconnect lease (`reconnect_armed`) consumed by `reopen_owner`.
    pub(crate) fn suspend_for_reconnect(&mut self) -> Result<(), BindingError> {
        if self.suspended_for_reconnect {
            return Ok(());
        }
        let mut state = self
            .gate
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        if state.closed || !state.active_owner {
            return Err(BindingError::Revoked);
        }
        state.own = None;
        state.peer = None;
        state.active_owner = false;
        state.reconnect_armed = true;
        state.generation = state
            .generation
            .checked_add(1)
            .ok_or(BindingError::Revoked)?;
        self.suspended_for_reconnect = true;
        Ok(())
    }
    /// Record an in-flight renewal challenge nonce whose commit crossed lease
    /// expiry and atomically suspend the owner for a fresh-session reconnect,
    /// keeping admission closed without permanently revoking the gate.
    pub(crate) fn record_retired_nonce_and_suspend(
        &mut self,
        attempted_nonce: &str,
    ) -> Result<(), BindingError> {
        let mut state = self
            .gate
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        if state.closed || (!state.active_owner && !self.suspended_for_reconnect) {
            return Err(BindingError::Revoked);
        }
        let already_recorded = state
            .own_nonces
            .iter()
            .fold(subtle::Choice::from(0u8), |used, nonce| {
                used | nonce.as_bytes().ct_eq(attempted_nonce.as_bytes())
            });
        if !bool::from(already_recorded) {
            if state.own_nonces.len() >= MAX_OWN_PRESENCE_NONCES {
                state.closed = true;
                state.active_owner = false;
                state.reconnect_armed = false;
                state.own = None;
                state.peer = None;
                return Err(BindingError::Replay);
            }
            state.own_nonces.push(attempted_nonce.to_owned());
        }
        if !self.suspended_for_reconnect {
            state.own = None;
            state.peer = None;
            state.active_owner = false;
            state.reconnect_armed = true;
            state.generation = state
                .generation
                .checked_add(1)
                .ok_or(BindingError::Revoked)?;
            self.suspended_for_reconnect = true;
        }
        Ok(())
    }
    pub(crate) fn renewal_wait(&self) -> Result<Duration, BindingError> {
        let ticket = self.prepare_renewal()?;
        let (_, instant) = self.gate.shared.clock.now()?;
        Ok(ticket
            .previous
            .refresh_at
            .saturating_duration_since(instant))
    }
    pub(crate) fn prepare_renewal(&self) -> Result<OwnRenewal, BindingError> {
        let state = self
            .gate
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        let (now, instant) = self.gate.shared.clock.now()?;
        if state.closed {
            return Err(BindingError::Revoked);
        }
        let own = state.own.as_ref().ok_or(BindingError::Unavailable)?;
        check_time(own.advertisement.expiry_unix, own.deadline, now, instant)?;
        let ticket = OwnRenewal {
            previous: own.clone(),
        };
        ticket.next_revision()?;
        Ok(ticket)
    }
    pub(crate) fn commit_renewal(
        &mut self,
        ticket: OwnRenewal,
        advertisement: Advertisement,
        receipt: Receipt,
    ) -> Result<(), BindingError> {
        let record = self.verified_own_v1(advertisement, receipt)?;
        self.install_renewal(ticket, record)
    }
    pub(crate) fn commit_renewal_v2(
        &mut self,
        ticket: OwnRenewal,
        advertisement: AdvertisementV2,
        receipt: ReceiptV2,
    ) -> Result<(), BindingError> {
        let record = self.verified_own_v2(advertisement, receipt)?;
        self.install_renewal(ticket, record)
    }
    fn verified_own_v1(
        &self,
        advertisement: Advertisement,
        receipt: Receipt,
    ) -> Result<PresenceRecord, BindingError> {
        let config = &self.gate.shared.config;
        let (now, _) = self.gate.shared.clock.now()?;
        room_wire::verify_daemon_advertisement(&advertisement, config.local, now, &config.policy)
            .map_err(|_| BindingError::Receipt)?;
        room_wire::verify_receipt(&receipt, config.coordinator_v1()?, &advertisement)
            .map_err(|_| BindingError::Receipt)?;
        Ok(PresenceRecord::v1(advertisement, receipt))
    }
    fn verified_own_v2(
        &self,
        advertisement: AdvertisementV2,
        receipt: ReceiptV2,
    ) -> Result<PresenceRecord, BindingError> {
        let config = &self.gate.shared.config;
        let keys = config.room_pqc().ok_or(BindingError::Configuration)?;
        let (now, _) = self.gate.shared.clock.now()?;
        room_wire::v2::verify_advertisement(
            &advertisement,
            &keys.local,
            config.local,
            now,
            &config.policy,
        )
        .map_err(|_| BindingError::Receipt)?;
        room_wire::v2::verify_receipt(&receipt, &keys.coordinator, &advertisement, &config.policy)
            .map_err(|_| BindingError::Receipt)?;
        Ok(PresenceRecord::v2(advertisement, receipt))
    }
    fn install_renewal(
        &mut self,
        ticket: OwnRenewal,
        advertisement: PresenceRecord,
    ) -> Result<(), BindingError> {
        let (now, instant) = self.gate.shared.clock.now()?;
        let old = ticket.advertisement();
        if advertisement.revision != ticket.next_revision()?
            || advertisement.actor_id != old.actor_id
            || advertisement.node_id != old.node_id
            || advertisement.session_id != old.session_id
            || advertisement.direct_addresses != old.direct_addresses
            || advertisement.expiry_unix <= old.expiry_unix
        {
            return Err(BindingError::Replay);
        }
        let expires = deadline(advertisement.expiry_unix, now, instant)?;
        let refresh_at = instant
            .checked_add(expires.saturating_duration_since(instant) / 2)
            .ok_or(BindingError::Time)?;
        let mut state = self
            .gate
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        let (now, instant) = self.gate.shared.clock.now()?;
        if state.closed
            || !state
                .own
                .as_ref()
                .is_some_and(|own| Arc::ptr_eq(own, &ticket.previous))
        {
            return Err(BindingError::Revoked);
        }
        // The old authorization must still be live when its successor commits.
        // A valid new signature cannot resurrect a timed out or revoked owner.
        check_time(old.expiry_unix, ticket.previous.deadline, now, instant)?;
        check_time(advertisement.expiry_unix, expires, now, instant)?;
        if state.own_nonces.len() >= MAX_OWN_PRESENCE_NONCES {
            // No eviction/reset/reconnect can silently re-admit an old nonce.
            state.closed = true;
            state.own = None;
            state.peer = None;
            return Err(BindingError::Replay);
        }
        let reused = state
            .own_nonces
            .iter()
            .fold(subtle::Choice::from(0u8), |used, nonce| {
                used | nonce
                    .as_bytes()
                    .ct_eq(advertisement.challenge_nonce.as_bytes())
            });
        if bool::from(reused) {
            return Err(BindingError::Replay);
        }
        // Record only after all validation succeeds, under the same commit lock.
        state.own_nonces.push(advertisement.challenge_nonce.clone());
        state.own = Some(Arc::new(OwnJoin {
            advertisement,
            session: ticket.previous.session.clone(),
            origin: ticket.previous.origin.clone(),
            deadline: expires,
            refresh_at,
        }));
        Ok(())
    }
    // HTTP renewal races the WebSocket receive. Recomputing the wait after
    // each renewal must never move the peer's earlier cutoff. A new socket
    // starts with the original local attachment budget until a peer arrives.
    pub(crate) fn peer_receive_wait(&self) -> Result<Duration, BindingError> {
        let state = self
            .gate
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        let (now, instant) = self.gate.shared.clock.now()?;
        if state.closed || !state.active_owner || self.suspended_for_reconnect {
            return Err(BindingError::Revoked);
        }
        let remaining = |expiry: u64, deadline: Instant| {
            check_time(expiry, deadline, now, instant)?;
            Ok::<_, BindingError>(
                Duration::from_secs(expiry - now).min(deadline.saturating_duration_since(instant)),
            )
        };
        let own = state.own.as_ref().ok_or(BindingError::Unavailable)?;
        let own_wait = remaining(own.advertisement.expiry_unix, own.deadline)?;
        let (expiry, deadline) = match &state.peer {
            Some(peer) if peer.generation == state.generation => {
                (peer.advertisement.expiry_unix, peer.deadline)
            }
            Some(_) => return Err(BindingError::Revoked),
            None => self.first_peer_cutoff.ok_or(BindingError::Unavailable)?,
        };
        Ok(own_wait.min(remaining(expiry, deadline)?))
    }

    pub(crate) fn remaining_validity(&self) -> Result<Duration, BindingError> {
        let state = self
            .gate
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        let (now, instant) = self.gate.shared.clock.now()?;
        if state.closed {
            return Err(BindingError::Revoked);
        }
        let own = state.own.as_ref().ok_or(BindingError::Unavailable)?;
        check_time(own.advertisement.expiry_unix, own.deadline, now, instant)?;
        Ok(Duration::from_secs(own.advertisement.expiry_unix - now)
            .min(own.deadline.saturating_duration_since(instant)))
    }
    pub(crate) fn gate(&self) -> &DaemonPeerGate {
        &self.gate
    }
    pub(crate) fn bind_own(
        &mut self,
        advertisement: Advertisement,
        receipt: Receipt,
        session: &str,
    ) -> Result<(), BindingError> {
        let record = self.verified_own_v1(advertisement, receipt)?;
        self.install_own(record, session)
    }
    pub(crate) fn bind_own_v2(
        &mut self,
        advertisement: AdvertisementV2,
        receipt: ReceiptV2,
        session: &str,
    ) -> Result<(), BindingError> {
        let record = self.verified_own_v2(advertisement, receipt)?;
        self.install_own(record, session)
    }
    fn install_own(
        &mut self,
        advertisement: PresenceRecord,
        session: &str,
    ) -> Result<(), BindingError> {
        let (now, instant) = self.gate.shared.clock.now()?;
        if advertisement.session_id != session {
            return Err(BindingError::Receipt);
        }
        let expires = deadline(advertisement.expiry_unix, now, instant)?;
        let refresh_at = instant
            .checked_add(expires.saturating_duration_since(instant) / 2)
            .ok_or(BindingError::Time)?;
        let mut state = self
            .gate
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        if state.closed || state.own.is_some() || !state.active_owner {
            return Err(BindingError::Revoked);
        }
        let (now, instant) = self.gate.shared.clock.now()?;
        check_time(advertisement.expiry_unix, expires, now, instant)?;
        if state.own_nonces.len() >= MAX_OWN_PRESENCE_NONCES {
            state.closed = true;
            state.active_owner = false;
            state.own = None;
            state.peer = None;
            return Err(BindingError::Replay);
        }
        let reused = state
            .own_nonces
            .iter()
            .fold(subtle::Choice::from(0u8), |used, nonce| {
                used | nonce
                    .as_bytes()
                    .ct_eq(advertisement.challenge_nonce.as_bytes())
            });
        if bool::from(reused) {
            return Err(BindingError::Replay);
        }
        state.own_nonces.push(advertisement.challenge_nonce.clone());
        self.first_peer_cutoff = Some((advertisement.expiry_unix, expires));
        state.own = Some(Arc::new(OwnJoin {
            advertisement,
            session: session.into(),
            origin: self.origin.clone(),
            deadline: expires,
            refresh_at,
        }));
        Ok(())
    }
    pub(crate) fn clear_peer(&mut self) -> Result<(), BindingError> {
        let mut state = self
            .gate
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        state.peer = None;
        state.generation = state
            .generation
            .checked_add(1)
            .ok_or(BindingError::Revoked)?;
        Ok(())
    }
    pub(crate) fn bind_peer(
        &mut self,
        advertisement: &Advertisement,
        receipt: &Receipt,
    ) -> Result<(), BindingError> {
        let config = &self.gate.shared.config;
        let (now, _) = self.gate.shared.clock.now()?;
        let addresses =
            room_wire::verify_daemon_advertisement(advertisement, config.peer, now, &config.policy)
                .map_err(|_| BindingError::Receipt)?;
        room_wire::verify_receipt(receipt, config.coordinator_v1()?, advertisement)
            .map_err(|_| BindingError::Receipt)?;
        let record = PresenceRecord::v1(advertisement.clone(), receipt.clone());
        self.install_peer(record, addresses, |_| Ok(())).map(|_| ())
    }
    /// Admits a v2 peer. The validator is the last check before admission, so it sees only a
    /// fresh, correctly signed, non-replayed update, and its refusal leaves the gate unchanged.
    pub(crate) fn bind_peer_v2(
        &mut self,
        advertisement: AdvertisementV2,
        receipt: ReceiptV2,
        validate_kem: &PeerKemValidator<'_>,
    ) -> Result<EndpointAddr, BindingError> {
        let config = &self.gate.shared.config;
        let keys = config.room_pqc().ok_or(BindingError::Configuration)?;
        let peer = config.peer;
        let (now, _) = self.gate.shared.clock.now()?;
        room_wire::v2::verify_receipt(&receipt, &keys.coordinator, &advertisement, &config.policy)
            .map_err(|_| BindingError::Receipt)?;
        let addresses = room_wire::v2::verify_advertisement(
            &advertisement,
            &keys.peer,
            peer,
            now,
            &config.policy,
        )
        .map_err(|_| BindingError::Receipt)?;
        let kem = advertisement.pqc_peer_kem_json.clone();
        let record = PresenceRecord::v2(advertisement, receipt);
        self.install_peer(record, addresses, |now| {
            validate_kem(peer, &kem, now).map_err(BindingError::PeerKem)
        })
    }
    fn install_peer(
        &mut self,
        advertisement: PresenceRecord,
        addresses: Vec<SocketAddr>,
        validate: impl FnOnce(u64) -> Result<(), BindingError>,
    ) -> Result<EndpointAddr, BindingError> {
        let config = &self.gate.shared.config;
        let (now, instant) = self.gate.shared.clock.now()?;
        let address = config
            .policy
            .attach_verified_peer(
                addresses
                    .into_iter()
                    .fold(EndpointAddr::new(config.peer), |address, ip| {
                        address.with_ip_addr(ip)
                    }),
                config.peer,
            )
            .map_err(|_| BindingError::Configuration)?;
        let expires = deadline(advertisement.expiry_unix, now, instant)?;
        let mut state = self
            .gate
            .shared
            .state
            .lock()
            .map_err(|_| BindingError::Revoked)?;
        if state.closed || !state.active_owner {
            return Err(BindingError::Revoked);
        }
        let (now, instant) = self.gate.shared.clock.now()?;
        check_time(advertisement.expiry_unix, expires, now, instant)?;
        let own = state.own.as_ref().ok_or(BindingError::Unavailable)?;
        check_time(own.advertisement.expiry_unix, own.deadline, now, instant)?;
        let mut effective_deadline = expires;
        let mut advances_revision = false;
        if let Some(&previous) = state.seen_peer_sessions.get(&advertisement.session_id) {
            if state.active_peer_session.as_deref() != Some(advertisement.session_id.as_str()) {
                return Err(BindingError::Replay);
            }
            let retained_unchanged = if state.peer.is_none() && advertisement.revision == previous {
                state.last_peer_lease.as_ref().and_then(|lease| {
                    let hash_matches = bool::from(
                        lease
                            .advertisement_sha256
                            .as_bytes()
                            .ct_eq(advertisement.advertisement_sha256.as_bytes()),
                    );
                    if lease.session_id == advertisement.session_id
                        && lease.revision == previous
                        && lease.expiry_unix == advertisement.expiry_unix
                        && hash_matches
                    {
                        Some(lease.deadline)
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            if let Some(original_deadline) = retained_unchanged {
                // Enforce the original monotonic cutoff so reconnecting with an
                // unchanged surviving peer advertisement can never extend its lifetime.
                check_time(advertisement.expiry_unix, original_deadline, now, instant)?;
                effective_deadline = expires.min(original_deadline);
            } else if advertisement.revision <= previous {
                return Err(BindingError::Replay);
            } else {
                advances_revision = true;
            }
        } else if state.seen_peer_sessions.len() >= MAX_OWN_PRESENCE_NONCES {
            return Err(BindingError::Replay);
        }
        let generation = state
            .generation
            .checked_add(1)
            .ok_or(BindingError::Revoked)?;
        validate(now)?;
        state.active_peer_session = Some(advertisement.session_id.clone());
        state.last_peer_lease = Some(RetainedPeerLease {
            session_id: advertisement.session_id.clone(),
            revision: advertisement.revision,
            advertisement_sha256: advertisement.advertisement_sha256.clone(),
            expiry_unix: advertisement.expiry_unix,
            deadline: effective_deadline,
        });
        state
            .seen_peer_sessions
            .insert(advertisement.session_id.clone(), advertisement.revision);
        state.generation = generation;
        state.peer = Some(Arc::new(PeerJoin {
            advances_revision,
            advertisement,
            address: address.clone(),
            deadline: effective_deadline,
            generation,
        }));
        Ok(address)
    }
}
impl Drop for DaemonRoomOwner {
    fn drop(&mut self) {
        if !self.suspended_for_reconnect {
            let _ = self.gate.revoke();
        }
    }
}

#[cfg(test)]
#[path = "room/binding_tests.rs"]
mod binding_tests;
