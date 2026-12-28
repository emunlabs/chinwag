// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! One daemon room owner over either room version. The version is fixed by the selection.
use super::*;
use chinwag_swarm::room::{Error, v2::RoomClientV2, v2::RoomSessionV2};
use chinwag_swarm::room_binding::VerifiedDaemonPeer;

pub(super) enum DaemonRoomSession {
    V1(Box<RoomSession>),
    V2(Box<RoomSessionV2>),
}

enum Client {
    V1(Box<(RoomClient, DaemonRoomIdentity)>),
    V2(RoomClientV2, Arc<PqcIngress>, [u8; 32]),
}

/// Everything needed to open, renew and reopen the selected room.
pub(super) struct DaemonRoom {
    client: Client,
    endpoint: Endpoint,
    gate: DaemonPeerGate,
    addresses: Vec<SocketAddr>,
    lookup: MemoryLookup,
}

impl DaemonRoom {
    pub(super) fn new(
        selection: &NetworkSelection,
        secret: SecretKey,
        endpoint: Endpoint,
        gate: DaemonPeerGate,
        addresses: Vec<SocketAddr>,
        lookup: MemoryLookup,
        pqc: Option<&Arc<PqcIngress>>,
    ) -> Option<Self> {
        let client = if let Some(keys) = selection.room_pqc() {
            #[cfg(test)]
            let client = super::pqc_daemon_tests::room_tests::client(selection);
            #[cfg(not(test))]
            let client = selection.client_v2().ok()?;
            Client::V2(client, pqc?.clone(), keys.peer.key_id())
        } else {
            let identity = DaemonRoomIdentity::for_endpoint(secret, &endpoint).ok()?;
            Client::V1(Box::new((selection.client().ok()?, identity)))
        };
        Some(Self {
            client,
            endpoint,
            gate,
            addresses,
            lookup,
        })
    }

    pub(super) async fn open(&self) -> Result<DaemonRoomSession, Error> {
        self.attach(false).await
    }

    pub(super) async fn reconnect(&self) -> Result<DaemonRoomSession, Error> {
        self.attach(true).await
    }

    async fn attach(&self, reconnect: bool) -> Result<DaemonRoomSession, Error> {
        let (gate, lookup) = (self.gate.clone(), self.lookup.clone());
        match &self.client {
            Client::V1(v1) => {
                let (client, identity) = &**v1;
                let addresses = self.addresses.clone();
                let session = if reconnect {
                    client
                        .reconnect_daemon(identity, &self.endpoint, gate, addresses, lookup)
                        .await
                } else {
                    client
                        .open_daemon(identity, &self.endpoint, gate, addresses, lookup)
                        .await
                };
                session.map(|session| DaemonRoomSession::V1(Box::new(session)))
            }
            Client::V2(client, pqc, _) => {
                let (identity, kem) = pqc
                    .room_presence(self.endpoint.id(), unix_now())
                    .map_err(Error::LocalPqc)?;
                let addresses = &self.addresses;
                let session = if reconnect {
                    client
                        .reconnect_daemon(&identity, gate, addresses, &kem, lookup)
                        .await
                } else {
                    client
                        .open_daemon(&identity, gate, addresses, &kem, lookup)
                        .await
                };
                session.map(|session| DaemonRoomSession::V2(Box::new(session)))
            }
        }
    }

    pub(super) async fn renew(&self, session: &mut DaemonRoomSession) -> Result<(), Error> {
        match (&self.client, session) {
            (Client::V1(v1), DaemonRoomSession::V1(session)) => {
                let (client, identity) = &**v1;
                client.renew_daemon_presence(identity, session).await
            }
            (Client::V2(client, pqc, _), DaemonRoomSession::V2(session)) => {
                let (identity, kem) = pqc
                    .room_presence(self.endpoint.id(), unix_now())
                    .map_err(Error::LocalPqc)?;
                client.renew_daemon_presence(&identity, session, &kem).await
            }
            _ => Err(Error::Malformed),
        }
    }

    /// A v2 update reaches the gate only after the local roster accepts its KEM descriptor.
    pub(super) async fn receive(
        &self,
        session: &mut DaemonRoomSession,
    ) -> Result<VerifiedDaemonPeer, Error> {
        match (&self.client, session) {
            (Client::V1(..), DaemonRoomSession::V1(session)) => session.receive_daemon_peer().await,
            (Client::V2(_, pqc, peer_key_id), DaemonRoomSession::V2(session)) => {
                session
                    .receive_daemon_peer_v2(&|peer, kem, now| {
                        pqc.verify_and_cache_room_peer_kem(peer, *peer_key_id, kem, now)
                            .map(|_| ())
                    })
                    .await
            }
            _ => Err(Error::Malformed),
        }
    }
}

impl DaemonRoomSession {
    pub(super) fn renewal_wait(&self) -> Result<Duration, Error> {
        match self {
            Self::V1(session) => session.daemon_renewal_wait(),
            Self::V2(session) => session.daemon_renewal_wait(),
        }
    }

    pub(super) async fn close(&mut self) {
        match self {
            Self::V1(session) => session.close().await,
            Self::V2(session) => session.close().await,
        }
    }

    pub(super) async fn close_for_reconnect(&mut self) {
        match self {
            Self::V1(session) => session.close_for_reconnect().await,
            Self::V2(session) => session.close_for_reconnect().await,
        }
    }
}
