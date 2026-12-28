//! Native daemon route selection. Configuration and path observations are not
//! processing, task-start, mesh-license or production K2 authority.
#![forbid(unsafe_code)]

use crate::bus_pqc_ingress::BusSecurityPolicy;
use chinwag_swarm::transport_pqc::BLIND_PQC_V3_ALPN;
use chinwag_swarm::{
    relay_policy::RelayPolicy,
    room::{RoomClient, v2::RoomClientV2},
    room_binding::{DaemonPairConfig, DaemonPeerGate, RoomPqcConfig},
    room_wire::v2::room_key_id,
};
use iroh::{
    EndpointAddr, EndpointId, TransportAddr,
    endpoint::{AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks},
};
use serde::Serialize;
use std::sync::Arc;
use subtle::ConstantTimeEq;

fn same_endpoint(left: EndpointId, right: EndpointId) -> bool {
    bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

/// A selection uses one room version. The v2 keys come from the verified roster.
#[derive(Clone)]
enum RoomAuth {
    V1(EndpointId),
    V2(Box<RoomPqcConfig>),
}

#[derive(Clone)]
pub struct NetworkSelection {
    origin: String,
    room: RoomAuth,
    peer: EndpointId,
    policy: Arc<RelayPolicy>,
    relay_only: bool,
    configuration: String,
    generation: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkUnavailable;
impl std::fmt::Display for NetworkUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native bus network unavailable or refused")
    }
}
impl std::error::Error for NetworkUnavailable {}
impl NetworkSelection {
    /// These are explicit local selections, not approved pins manufactured by
    /// matching strings. Only genuine current room records can open the gate.
    #[allow(clippy::too_many_arguments)] // Explicit selected origin, identity and generation fields.
    pub fn try_new(
        origin: String,
        coordinator: &str,
        peer: &str,
        relay_origin: &str,
        expected_relay_origin: &str,
        configuration: String,
        generation: u64,
        relay_only: bool,
    ) -> Result<Self, NetworkUnavailable> {
        let coordinator: EndpointId = coordinator.parse().map_err(|_| NetworkUnavailable)?;
        if peer
            .parse()
            .is_ok_and(|peer| same_endpoint(coordinator, peer))
        {
            return Err(NetworkUnavailable);
        }
        Self::with_room(
            origin,
            RoomAuth::V1(coordinator),
            peer,
            relay_origin,
            expected_relay_origin,
            configuration,
            generation,
            relay_only,
        )
    }

    /// Room discovery v2. No Ed25519 coordinator key is involved.
    #[allow(clippy::too_many_arguments)]
    pub fn try_new_v2(
        origin: String,
        keys: RoomPqcConfig,
        peer: &str,
        relay_origin: &str,
        expected_relay_origin: &str,
        configuration: String,
        generation: u64,
        relay_only: bool,
    ) -> Result<Self, NetworkUnavailable> {
        Self::with_room(
            origin,
            RoomAuth::V2(Box::new(keys)),
            peer,
            relay_origin,
            expected_relay_origin,
            configuration,
            generation,
            relay_only,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_room(
        origin: String,
        room: RoomAuth,
        peer: &str,
        relay_origin: &str,
        expected_relay_origin: &str,
        configuration: String,
        generation: u64,
        relay_only: bool,
    ) -> Result<Self, NetworkUnavailable> {
        let peer = peer.parse().map_err(|_| NetworkUnavailable)?;
        let policy = Arc::new(
            RelayPolicy::from_local_manifest(Some(relay_origin), Some(expected_relay_origin))
                .map_err(|_| NetworkUnavailable)?,
        );
        if origin.len() > 2048
            || configuration.is_empty()
            || configuration.len() > 128
            || !configuration
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
            || generation == 0
            || generation > 9_007_199_254_740_991
        {
            return Err(NetworkUnavailable);
        }
        let selection = Self {
            origin,
            room,
            peer,
            policy,
            relay_only,
            configuration,
            generation,
        };
        match selection.room {
            RoomAuth::V1(_) => selection.client().map(|_| ())?,
            RoomAuth::V2(_) => selection.client_v2().map(|_| ())?,
        }
        Ok(selection)
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
    /// `Some` only when this selection uses room discovery v2.
    pub fn room_pqc(&self) -> Option<&RoomPqcConfig> {
        match &self.room {
            RoomAuth::V1(_) => None,
            RoomAuth::V2(keys) => Some(keys),
        }
    }
    pub fn relay_only(&self) -> bool {
        self.relay_only
    }
    pub fn peer(&self) -> EndpointId {
        self.peer
    }
    pub fn configuration_id(&self) -> &str {
        &self.configuration
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn posture(&self, gate: &DaemonPeerGate) -> serde_json::Value {
        let (version, pin, coordinator_key_id, peer_pqc_key_id) = match &self.room {
            RoomAuth::V1(pin) => ("v1-ed25519", Some(pin.to_string()), None, None),
            RoomAuth::V2(keys) => (
                "v2-mldsa65",
                None,
                Some(room_key_id(&keys.coordinator)),
                Some(hex::encode(keys.peer.key_id())),
            ),
        };
        serde_json::json!({
            "room_auth_version": version, "coordinator_key_id": coordinator_key_id,
            "peer_pqc_key_id": peer_pqc_key_id,
            "mode": if self.relay_only { "SELECTED_RELAY_ONLY" } else { "SELECTED_RELAY_OR_DIRECT" },
            "coordinator_origin": self.origin, "coordinator_pin": pin,
            "local_endpoint_id": gate.configuration().local_endpoint_id().to_string(),
            "peer_endpoint_id": self.peer.to_string(), "relay_only": self.relay_only,
            "selected_relay_origin": self.policy.relay_url().map(ToString::to_string),
            "configuration_id": self.configuration, "configuration_generation": self.generation,
            "binding": gate.posture().map(|posture| serde_json::to_value(posture).unwrap_or_default())
                .unwrap_or_else(|_| serde_json::json!({"phase":"HELD"})),
            "renewal_policy":"FRESH_SIGNED_OWN_PRESENCE_ON_SAME_SESSION_BEFORE_EXPIRY",
            "task_deadline_renewal": false, "automatic_original_retry": false,
        })
    }
    pub fn policy(&self) -> &Arc<RelayPolicy> {
        &self.policy
    }
    pub fn client(&self) -> Result<RoomClient, NetworkUnavailable> {
        let RoomAuth::V1(coordinator) = self.room else {
            return Err(NetworkUnavailable);
        };
        RoomClient::new(&self.origin, coordinator, self.policy.clone())
            .map_err(|_| NetworkUnavailable)
    }
    pub fn client_v2(&self) -> Result<RoomClientV2, NetworkUnavailable> {
        let keys = self.room_pqc().ok_or(NetworkUnavailable)?;
        RoomClientV2::new(&self.origin, keys.coordinator.clone(), self.policy.clone())
            .map_err(|_| NetworkUnavailable)
    }
    pub fn pending_gate(
        &self,
        actual_local: EndpointId,
    ) -> Result<DaemonPeerGate, NetworkUnavailable> {
        let (configuration, policy) = (self.configuration.clone(), self.policy.clone());
        let config = match &self.room {
            RoomAuth::V1(coordinator) => DaemonPairConfig::try_new(
                configuration,
                self.generation,
                actual_local,
                self.peer,
                *coordinator,
                policy,
            ),
            RoomAuth::V2(keys) => DaemonPairConfig::try_new_v2(
                configuration,
                self.generation,
                actual_local,
                self.peer,
                (**keys).clone(),
                policy,
            ),
        }
        .map_err(|_| NetworkUnavailable)?;
        Ok(DaemonPeerGate::pending(config))
    }
    pub fn current_address(
        &self,
        gate: &DaemonPeerGate,
    ) -> Result<EndpointAddr, NetworkUnavailable> {
        let peer = gate.current_peer().map_err(|_| NetworkUnavailable)?;
        let mut address = peer
            .revalidate_for(self.peer)
            .map_err(|_| NetworkUnavailable)?;
        if self.relay_only {
            address
                .addrs
                .retain(|address| matches!(address, TransportAddr::Relay(_)));
        }
        if address.addrs.is_empty() {
            return Err(NetworkUnavailable);
        }
        Ok(address)
    }
    pub fn remote_path(
        &self,
        connection: &Connection,
        gate: &DaemonPeerGate,
    ) -> Result<PathObservation, NetworkUnavailable> {
        gate.check_peer(connection.remote_id())
            .map_err(|_| NetworkUnavailable)?;
        if !same_endpoint(connection.remote_id(), self.peer)
            || !matches!(connection.alpn(), LEGACY_BUS_ALPN | BLIND_PQC_V3_ALPN)
        {
            return Err(NetworkUnavailable);
        }
        let observation = selected_path(connection)?;
        match &observation.address {
            TransportAddr::Relay(url) if Some(url) == self.policy.relay_url() => {}
            TransportAddr::Ip(_) if !self.relay_only => {}
            _ => return Err(NetworkUnavailable),
        }
        Ok(observation)
    }
}

/// Derived from the actual connection's selected path, never cached discovery.
#[derive(Debug, Clone, Serialize)]
pub struct PathObservation {
    pub peer_endpoint_id: String,
    pub selected_transport: &'static str,
    pub remote_address: String,
    #[serde(skip)]
    address: TransportAddr,
}
fn selected_path(connection: &Connection) -> Result<PathObservation, NetworkUnavailable> {
    let paths = connection.paths();
    let mut selected = paths.iter().filter(|path| path.is_selected());
    let path = selected.next().ok_or(NetworkUnavailable)?;
    if selected.next().is_some() {
        return Err(NetworkUnavailable);
    }
    let address = path.remote_addr().clone();
    let selected_transport = match &address {
        TransportAddr::Relay(_) => "relay",
        TransportAddr::Ip(_) => "direct",
        _ => return Err(NetworkUnavailable),
    };
    Ok(PathObservation {
        peer_endpoint_id: connection.remote_id().to_string(),
        selected_transport,
        remote_address: address.to_string(),
        address,
    })
}

/// Local publishers have their existing ephemeral transport identity and still
/// require the existing seat signature. They enter only over actual loopback.
/// This exception cannot authorize a remote Federation frame.
pub fn local_publisher_path(connection: &Connection) -> bool {
    loopback_path(connection).is_some()
}

pub fn loopback_path(connection: &Connection) -> Option<PathObservation> {
    selected_path(connection).ok().filter(|path| {
        matches!(path.address,
        TransportAddr::Ip(socket) if socket.ip().is_loopback())
    })
}

const LEGACY_BUS_ALPN: &[u8] = b"chinwag/bus/1";

/// Which ALPNs a networked daemon may dial or serve. Under `StrictPqcOnly` this also stops the
/// legacy forwarder from sending plaintext bus frames.
fn alpn_permitted(policy: Option<BusSecurityPolicy>, alpn: &[u8]) -> bool {
    match policy {
        None => alpn == LEGACY_BUS_ALPN,
        Some(BusSecurityPolicy::DualTransition) => {
            alpn == LEGACY_BUS_ALPN || alpn == BLIND_PQC_V3_ALPN
        }
        Some(BusSecurityPolicy::StrictPqcOnly) => alpn == BLIND_PQC_V3_ALPN,
    }
}

#[derive(Clone)]
pub struct NativeBusHooks {
    selection: NetworkSelection,
    gate: DaemonPeerGate,
    policy: Option<BusSecurityPolicy>,
}
impl NativeBusHooks {
    pub fn new(
        selection: NetworkSelection,
        gate: DaemonPeerGate,
        policy: Option<BusSecurityPolicy>,
    ) -> Self {
        Self {
            selection,
            gate,
            policy,
        }
    }
}
impl std::fmt::Debug for NativeBusHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeBusHooks")
    }
}
impl EndpointHooks for NativeBusHooks {
    async fn before_connect<'a>(
        &'a self,
        remote: &'a EndpointAddr,
        alpn: &'a [u8],
    ) -> BeforeConnectOutcome {
        let route_allowed = remote.addrs.iter().all(|address| match address {
            TransportAddr::Relay(url) => Some(url) == self.selection.policy.relay_url(),
            TransportAddr::Ip(_) => !self.selection.relay_only,
            _ => false,
        });
        if alpn_permitted(self.policy, alpn)
            && same_endpoint(remote.id, self.selection.peer)
            && !remote.addrs.is_empty()
            && route_allowed
            && self.gate.check_peer(remote.id).is_ok()
        {
            BeforeConnectOutcome::Accept
        } else {
            BeforeConnectOutcome::Reject
        }
    }
    async fn after_handshake<'a>(&'a self, connection: &'a Connection) -> AfterHandshakeOutcome {
        if alpn_permitted(self.policy, connection.alpn())
            && (local_publisher_path(connection)
                || self.selection.remote_path(connection, &self.gate).is_ok())
        {
            AfterHandshakeOutcome::Accept
        } else {
            AfterHandshakeOutcome::Reject {
                error_code: 0x403u32.into(),
                reason: b"native_bus_peer_unavailable".to_vec(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn public_id() -> String {
        iroh::SecretKey::generate().public().to_string()
    }
    #[test]
    fn alpn_permission_follows_security_policy() {
        use BusSecurityPolicy::{DualTransition, StrictPqcOnly};
        for (policy, legacy, pqc) in [
            (None, true, false),
            (Some(DualTransition), true, true),
            (Some(StrictPqcOnly), false, true),
        ] {
            assert_eq!(alpn_permitted(policy, LEGACY_BUS_ALPN), legacy);
            assert_eq!(alpn_permitted(policy, BLIND_PQC_V3_ALPN), pqc);
            assert!(!alpn_permitted(policy, b"chinwag/agent-dispatch/1"));
        }
    }
    #[test]
    fn selected_data_cannot_mint_peer_admission_or_accept_public_relay_fallback() {
        let coordinator = public_id();
        let peer = public_id();
        let local = public_id();
        let selection = NetworkSelection::try_new(
            "https://coordinator.invalid".into(),
            &coordinator,
            &peer,
            "https://owned-relay.invalid",
            "https://owned-relay.invalid",
            "fixture-selection".into(),
            1,
            true,
        )
        .unwrap();
        let gate = selection.pending_gate(local.parse().unwrap()).unwrap();
        assert!(gate.current_peer().is_err());
        assert!(selection.current_address(&gate).is_err());
        assert!(selection.pending_gate(peer.parse().unwrap()).is_err());
        for (origin, expected) in [
            ("https://relay.iroh.network", "https://relay.iroh.network"),
            ("https://owned-relay.invalid", "https://other.invalid"),
            ("wss://owned-relay.invalid", "wss://owned-relay.invalid"),
        ] {
            assert!(
                NetworkSelection::try_new(
                    "https://coordinator.invalid".into(),
                    &coordinator,
                    &peer,
                    origin,
                    expected,
                    "fixture-selection".into(),
                    1,
                    true
                )
                .is_err()
            );
        }
    }
}
