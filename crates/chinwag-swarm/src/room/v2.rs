//! Room discovery v2 client. It uses only `/room/genesis/v2/*` and ML-DSA-65 keys, and it hands
//! every peer KEM descriptor to the caller's validator before the peer is admitted.

use super::*;
use crate::{
    room_binding::{DaemonRoomIdentityV2, PeerKemValidator},
    room_wire::v2::{
        AdvertisementV2, ChallengeV2, MAX_V2_CHALLENGE_BODY_BYTES, MAX_V2_ROOM_FRAME_BYTES,
        PATH_CHALLENGE_V2, PATH_PEER_V2, PATH_WS_V2, ReceiptV2, ServerMessageV2, auth_headers,
        room_key_id, sign_advertisement, validate_challenge, verify_receipt,
    },
};
use chinwag_pqc::mldsa::MlDsa65PublicKey;

pub struct RoomClientV2 {
    base: Url,
    http: Client,
    websocket_tls: Connector,
    coordinator: MlDsa65PublicKey,
    policy: Arc<RelayPolicy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredV2 {
    stored: bool,
    receipt: ReceiptV2,
}

impl RoomClientV2 {
    pub fn new(
        base: &str,
        coordinator: MlDsa65PublicKey,
        policy: Arc<RelayPolicy>,
    ) -> Result<Self, Error> {
        Self::with_tls(base, coordinator, platform_tls()?, policy)
    }

    /// Use a caller-supplied TLS configuration, for example one that trusts a private CA.
    /// Room records are still verified against the pinned ML-DSA-65 keys.
    pub fn with_tls(
        base: &str,
        coordinator: MlDsa65PublicKey,
        tls: rustls::ClientConfig,
        policy: Arc<RelayPolicy>,
    ) -> Result<Self, Error> {
        let base = clean_origin(base)?;
        let (websocket_tls, http) = transports(tls)?;
        Ok(Self {
            base,
            http,
            websocket_tls,
            coordinator,
            policy,
        })
    }

    async fn challenge(
        &self,
        identity: &DaemonRoomIdentityV2<'_>,
        operation: &str,
        session: Option<&str>,
    ) -> Result<(ChallengeV2, String), Error> {
        let body = serde_json::json!({
            "actor_id": room_key_id(identity.public_key()),
            "operation": operation,
            "session_id": session,
        });
        let (challenge, cf_ray): (ChallengeV2, String) = post_json(
            &self.http,
            &self.base,
            PATH_CHALLENGE_V2,
            serde_json::to_vec(&body).map_err(|_| Error::Malformed)?,
            vec![],
            MAX_V2_CHALLENGE_BODY_BYTES,
        )
        .await?;
        validate_challenge(
            &challenge,
            identity.public_key(),
            operation,
            session,
            now_unix()?,
        )?;
        Ok((challenge, cf_ray))
    }

    async fn store(
        &self,
        identity: &DaemonRoomIdentityV2<'_>,
        challenge: &ChallengeV2,
        revision: u64,
        addresses: &[SocketAddr],
        kem_json: &str,
    ) -> Result<(AdvertisementV2, ReceiptV2, String), Error> {
        let wire = sign_advertisement(
            identity,
            challenge,
            revision,
            addresses,
            kem_json,
            now_unix()?,
            &self.policy,
        )?;
        let (stored, stored_ray): (StoredV2, String) = post_json(
            &self.http,
            &self.base,
            PATH_PEER_V2,
            serde_json::to_vec(&wire).map_err(|_| Error::Malformed)?,
            auth_headers(identity, challenge)?,
            MAX_V2_ROOM_FRAME_BYTES,
        )
        .await?;
        if !stored.stored {
            return Err(Error::Malformed);
        }
        verify_receipt(&stored.receipt, &self.coordinator, &wire, &self.policy)?;
        Ok((wire, stored.receipt, stored_ray))
    }

    /// Attach and store the first advertisement. This admits no peer.
    pub async fn open_daemon(
        &self,
        identity: &DaemonRoomIdentityV2<'_>,
        gate: DaemonPeerGate,
        addresses: &[SocketAddr],
        kem_json: &str,
        book: MemoryLookup,
    ) -> Result<RoomSessionV2, Error> {
        self.attach(identity, gate, addresses, kem_json, book, false)
            .await
    }

    /// Reattach a suspended gate. A transient failure leaves it suspended for another attempt.
    /// A refusal revokes it.
    pub async fn reconnect_daemon(
        &self,
        identity: &DaemonRoomIdentityV2<'_>,
        gate: DaemonPeerGate,
        addresses: &[SocketAddr],
        kem_json: &str,
        book: MemoryLookup,
    ) -> Result<RoomSessionV2, Error> {
        self.attach(identity, gate, addresses, kem_json, book, true)
            .await
    }

    async fn attach(
        &self,
        identity: &DaemonRoomIdentityV2<'_>,
        gate: DaemonPeerGate,
        addresses: &[SocketAddr],
        kem_json: &str,
        book: MemoryLookup,
        reconnect: bool,
    ) -> Result<RoomSessionV2, Error> {
        let mut owner = gate.owner_v2(
            identity.endpoint_id(),
            &self.coordinator,
            &self.policy,
            self.base.as_str(),
            reconnect,
        )?;
        let other = gate.configuration().peer_endpoint_id();
        let opened = async {
            let (attach, attach_challenge_ray) = retry_cold_attach_challenge(
                ATTACH_CHALLENGE_MAX_RETRIES,
                |_| self.challenge(identity, "attach", None),
                tokio::time::sleep,
            )
            .await
            .map_err(|error| startup_http_phase("attach_challenge_http", error))?;
            let (mut socket, websocket_ray) = connect_socket(
                &self.base,
                PATH_WS_V2,
                &self.websocket_tls,
                auth_headers(identity, &attach)?,
                MAX_V2_ROOM_FRAME_BYTES,
                reconnect,
            )
            .await?;
            let stored = async {
                let (challenge, advertise_challenge_ray) = self
                    .challenge(identity, "advertise", Some(&attach.session_id))
                    .await
                    .map_err(|error| startup_http_phase("advertise_challenge_http", error))?;
                let (wire, receipt, stored_ray) = self
                    .store(identity, &challenge, 1, addresses, kem_json)
                    .await
                    .map_err(|error| startup_http_phase("advertisement_store_http", error))?;
                owner.bind_own_v2(wire, receipt, &attach.session_id)?;
                Ok::<_, Error>((advertise_challenge_ray, stored_ray))
            }
            .await;
            match stored {
                Ok((advertise_challenge_ray, stored_ray)) => Ok((
                    socket,
                    RoomProof {
                        attach_challenge_ray,
                        websocket_ray,
                        advertise_challenge_ray,
                        stored_ray,
                        coordinator_receipt_verified: true,
                    },
                )),
                Err(error) => {
                    let _ = timeout(Duration::from_secs(2), socket.close()).await;
                    Err(error)
                }
            }
        }
        .await;
        match opened {
            Ok((socket, proof)) => Ok(RoomSessionV2 {
                socket,
                other,
                book,
                proof,
                owner: Some(owner),
            }),
            Err(error) => {
                if reconnect && is_reconnectable_room_error(&error) {
                    let _ = owner.suspend_for_reconnect();
                }
                Err(error)
            }
        }
    }

    /// Store the next own revision, with a current KEM descriptor, on the same session.
    pub async fn renew_daemon_presence(
        &self,
        identity: &DaemonRoomIdentityV2<'_>,
        session: &mut RoomSessionV2,
        kem_json: &str,
    ) -> Result<(), Error> {
        let result = self.renew(identity, session, kem_json).await;
        match &result {
            Ok(()) => {}
            Err(Error::DaemonBinding(BindingError::Expired)) => session.close_for_reconnect().await,
            // The coordinator may have stored the revision, so the old state is not reusable.
            Err(_) => session.close().await,
        }
        result
    }

    async fn renew(
        &self,
        identity: &DaemonRoomIdentityV2<'_>,
        session: &mut RoomSessionV2,
        kem_json: &str,
    ) -> Result<(), Error> {
        let owner = session.owner.as_mut().ok_or(BindingError::Unavailable)?;
        let config = owner.gate().configuration();
        if identity.endpoint_id() != config.local_endpoint_id()
            || config
                .room_pqc()
                .is_none_or(|keys| keys.coordinator != self.coordinator)
            || self.policy.as_ref() != config.relay_policy()
            || self.base.as_str() != owner.origin()
        {
            return Err(BindingError::Configuration.into());
        }
        let wait = owner.remaining_validity()?.min(REQUEST_TIMEOUT * 2);
        let ticket = owner.prepare_renewal()?;
        let mut cancellation = PresenceRenewalGuard {
            gate: owner.gate().clone(),
            committed: false,
        };
        let old = ticket.advertisement();
        let addresses = old
            .direct_addresses
            .iter()
            .map(|address| address.parse())
            .collect::<Result<Vec<SocketAddr>, _>>()
            .map_err(|_| Error::Malformed)?;
        let revision = ticket.next_revision()?;
        let (wire, receipt, _) = timeout(wait, async {
            let (challenge, _) = self
                .challenge(identity, "advertise", Some(&old.session_id))
                .await?;
            self.store(identity, &challenge, revision, &addresses, kem_json)
                .await
        })
        .await
        .map_err(|_| Error::PhaseTimeout("transport_presence_renewal"))??;
        let nonce = wire.challenge_nonce.clone();
        match owner.commit_renewal_v2(ticket, wire, receipt) {
            Ok(()) => {
                cancellation.committed = true;
                Ok(())
            }
            // The lease lapsed during the request. Retire the nonce and allow a new session.
            Err(BindingError::Expired) => {
                owner
                    .record_retired_nonce_and_suspend(&nonce)
                    .map_err(|_| BindingError::Revoked)?;
                cancellation.committed = true;
                Err(BindingError::Expired.into())
            }
            Err(error) => Err(error.into()),
        }
    }
}

pub struct RoomSessionV2 {
    socket: Socket,
    other: EndpointId,
    book: MemoryLookup,
    proof: RoomProof,
    owner: Option<DaemonRoomOwner>,
}

impl RoomSessionV2 {
    pub fn proof(&self) -> &RoomProof {
        &self.proof
    }

    pub fn daemon_renewal_wait(&self) -> Result<Duration, Error> {
        self.owner
            .as_ref()
            .ok_or(BindingError::Unavailable)?
            .renewal_wait()
            .map_err(Error::from)
    }

    /// Receive one peer update. `validate_kem` runs after the receipt, signature, freshness and
    /// replay checks and before the gate or address book changes. If it refuses, this session is
    /// finished and the gate is revoked, so no dial or HPKE operation can use the update.
    ///
    /// Cancel-safe: the only await is the socket read.
    pub async fn receive_daemon_peer_v2(
        &mut self,
        validate_kem: &PeerKemValidator<'_>,
    ) -> Result<VerifiedDaemonPeer, Error> {
        let result = self.receive(validate_kem).await;
        if let Err(error) = &result {
            if let Some(mut owner) = self.owner.take()
                && (is_reconnectable_room_error(error)
                    || matches!(error, Error::DaemonBinding(BindingError::Expired)))
            {
                let _ = owner.suspend_for_reconnect();
            }
            self.book.remove_endpoint_info(self.other);
        }
        result
    }

    async fn receive(
        &mut self,
        validate_kem: &PeerKemValidator<'_>,
    ) -> Result<VerifiedDaemonPeer, Error> {
        let owner = self.owner.as_mut().ok_or(BindingError::Unavailable)?;
        let message = timeout(owner.peer_receive_wait()?, self.socket.next())
            .await
            .map_err(|_| Error::PhaseTimeout("peer_advertisement"))?
            .ok_or(Error::Network)?
            .map_err(websocket_error)?;
        let ServerMessageV2::PeerAdvertisementV2 {
            advertisement,
            receipt,
        } = parse_bounded(
            peer_message_text(&message)?.as_bytes(),
            MAX_V2_ROOM_FRAME_BYTES,
        )?;
        let address = owner.bind_peer_v2(advertisement, receipt, validate_kem)?;
        self.book.set_endpoint_info(address);
        owner.gate().current_peer().map_err(Error::from)
    }

    pub async fn close(&mut self) {
        drop(self.owner.take());
        self.close_socket().await;
    }

    pub async fn close_for_reconnect(&mut self) {
        if let Some(mut owner) = self.owner.take() {
            let _ = owner.suspend_for_reconnect();
        }
        self.close_socket().await;
    }

    async fn close_socket(&mut self) {
        self.book.remove_endpoint_info(self.other);
        let _ = timeout(Duration::from_secs(2), self.socket.close()).await;
    }
}

impl Drop for RoomSessionV2 {
    fn drop(&mut self) {
        drop(self.owner.take());
        self.book.remove_endpoint_info(self.other);
    }
}

#[cfg(test)]
#[path = "v2_tests.rs"]
mod tests;
