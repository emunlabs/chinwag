//! Native daemon route selection. Configuration and path observations are not
//! processing, task-start, mesh-license or production K2 authority.
#![forbid(unsafe_code)]

use crate::bus_pqc_ingress::BusSecurityPolicy;
use chinwag_swarm::transport_pqc::BLIND_PQC_V3_ALPN;
use chinwag_swarm::{
    relay_policy::RelayPolicy,
    room::RoomClient,
    room_binding::{DaemonPairConfig, DaemonPeerGate},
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

#[derive(Clone)]
pub struct NetworkSelection {
    origin: String,
    coordinator: EndpointId,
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
        let coordinator = coordinator.parse().map_err(|_| NetworkUnavailable)?;
        let peer = peer.parse().map_err(|_| NetworkUnavailable)?;
        let policy = Arc::new(
            RelayPolicy::from_local_manifest(Some(relay_origin), Some(expected_relay_origin))
                .map_err(|_| NetworkUnavailable)?,
        );
        RoomClient::new(&origin, coordinator, policy.clone()).map_err(|_| NetworkUnavailable)?;
        if origin.len() > 2048
            || configuration.is_empty()
            || configuration.len() > 128
            || !configuration
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
            || generation == 0
            || generation > 9_007_199_254_740_991
            || same_endpoint(coordinator, peer)
        {
            return Err(NetworkUnavailable);
        }
        Ok(Self {
            origin,
            coordinator,
            peer,
            policy,
            relay_only,
            configuration,
            generation,
        })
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
        serde_json::json!({
            "mode": if self.relay_only { "SELECTED_RELAY_ONLY" } else { "SELECTED_RELAY_OR_DIRECT" },
            "coordinator_origin": self.origin, "coordinator_pin": self.coordinator.to_string(),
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
    pub fn policy(&self) -> &RelayPolicy {
        &self.policy
    }
    pub fn client(&self) -> Result<RoomClient, NetworkUnavailable> {
        RoomClient::new(&self.origin, self.coordinator, self.policy.clone())
            .map_err(|_| NetworkUnavailable)
    }
    pub fn pending_gate(
        &self,
        actual_local: EndpointId,
    ) -> Result<DaemonPeerGate, NetworkUnavailable> {
        let config = DaemonPairConfig::try_new(
            self.configuration.clone(),
            self.generation,
            actual_local,
            self.peer,
            self.coordinator,
            self.policy.clone(),
        )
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
