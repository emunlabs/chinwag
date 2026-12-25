//! One permanent, operator-owned PR-01 claim slot. No automatic original replay.

use super::{ClaimSubmission, RoomClient, RoomSession, now_unix};
use crate::{
    DiscoveryScope,
    attempt_journal::{AttemptBinding, AttemptError, AttemptJournal, AttemptPhase, StoredOutcome},
    bind_sovereign_endpoint,
    identity::Identity,
    lan::LanInterfaces,
    relay_policy::RelayPolicy,
};
use chinwag_claim::{
    ClaimPolicy, ClaimRequestUnsigned, Pr, SignedClaimRequest, encode_hex,
    reply::{FreshReply, PreparedClaim},
};
use ed25519_dalek::VerifyingKey;
use iroh::{Endpoint, EndpointId, address_lookup::memory::MemoryLookup};
use rand::{TryRngCore, rngs::OsRng};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::time::timeout;

#[path = "claim_slot/lease.rs"]
mod lease;
mod peer_transport;
pub use peer_transport::PeerError;

pub use lease::LeaseError;

/// Logical slot used by the private lease clock/session check. This is never
/// used to select a workspace path. See ClaimService::allowed_files.
pub const CLAIM_FILE: &str = "PR-01";

/// A live lease narrowed to the exact file authorized for this write attempt.
pub struct WriteWitness<'a> {
    lease: lease::WriteWitness<'a>,
    file: &'a str,
}

impl WriteWitness<'_> {
    pub fn validate(&self, path: &Path) -> Result<(), LeaseError> {
        self.lease.validate(self.slot(path)?)
    }

    #[cfg(test)]
    fn validate_at(&self, path: &Path, wall: u64, now: Instant) -> Result<(), LeaseError> {
        self.lease.validate_at(self.slot(path)?, wall, now)
    }

    fn slot(&self, path: &Path) -> Result<&'static Path, LeaseError> {
        if path.as_os_str() != self.file {
            return Err(LeaseError::Path);
        }
        Ok(Path::new(CLAIM_FILE))
    }
}

/// Supplied by the process operator, never by tool arguments.
pub struct ClaimOperatorConfig {
    pub key_path: PathBuf,
    pub journal_directory: PathBuf,
    pub lan_ipv4: Ipv4Addr,
    pub policy: Arc<RelayPolicy>,
    /// Full roster including the local seat. Each transport pins one selected peer.
    pub admitted: Vec<EndpointId>,
    pub local: EndpointId,
    pub peer: EndpointId,
    pub coordinator: EndpointId,
    pub origin: String,
    pub allowed_files: Vec<String>,
}

/// Reports are observations, never a lease or file-write capability.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ClaimTaskReport {
    Refused {
        status: u16,
        code: String,
        cf_ray: String,
    },
    OriginalUnresolved,
    Reported {
        disposition: &'static str,
        cf_ray: String,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum ClaimTaskError {
    #[error("claim operator configuration rejected")]
    Configuration,
    #[error("claim identity unavailable or not pinned")]
    Identity,
    #[error(transparent)]
    Journal(#[from] AttemptError),
    #[error("claim session unavailable; no original was armed")]
    SessionUnavailable,
    #[error("claim request could not be prepared")]
    Prepare,
    #[error("claim submission failed; preserve the original slot")]
    Submission,
    #[error("claim service is shut down")]
    Closed,
}

/// `Send`, not `Sync`. A server must serialize calls with one async mutex.
/// The journal lock is held for the service lifetime, including across POSTs.
pub struct ClaimService {
    journal: AttemptJournal,
    identity: Identity,
    client: RoomClient,
    peer: EndpointId,
    allowed_files: Vec<String>,
    lan: Ipv4Addr,
    /// Pinned coordinator key bytes. Receipt checks use this, not a caller argument.
    coordinator: [u8; 32],
    endpoint: Option<Endpoint>,
    room: Option<RoomSession>,
    room_start_attempted: bool,
    peer_plane: Option<crate::transport::DataPlane>,
    peer_recv_once: bool,
    peer_start_once: bool,
    /// In-memory only. Shutdown clears it. A stored report never rebuilds it.
    lease: Option<lease::ActiveLease>,
    closed: bool,
    /// Fixture stand-in for `attached_session_id` when no room socket exists.
    /// Production builds do not have this field.
    #[cfg(test)]
    test_observed: Option<String>,
}

impl ClaimOperatorConfig {
    /// Shared admission check for claim and receive operators, before any
    /// journal, guard, or network activity.
    pub fn validate_room(
        admitted: &[EndpointId],
        local: EndpointId,
        peer: EndpointId,
        coordinator: EndpointId,
        origin: &str,
    ) -> Result<(), ClaimTaskError> {
        super::clean_origin(origin).map_err(|_| ClaimTaskError::Configuration)?;
        let seats: BTreeSet<_> = admitted.iter().copied().collect();
        if seats.len() < 2
            || seats.len() != admitted.len()
            || local == peer
            || !seats.contains(&local)
            || !seats.contains(&peer)
            || seats.contains(&coordinator)
            || seats.iter().chain([&coordinator]).any(|key| {
                !VerifyingKey::from_bytes(key.as_bytes()).is_ok_and(|key| !key.is_weak())
            })
        {
            return Err(ClaimTaskError::Configuration);
        }
        Ok(())
    }

    /// Canonical order is part of the signed claim. Never deduplicate invalid input.
    pub fn validate(&mut self) -> Result<(), ClaimTaskError> {
        Self::validate_room(
            &self.admitted,
            self.local,
            self.peer,
            self.coordinator,
            &self.origin,
        )?;
        LanInterfaces::new(vec![self.lan_ipv4]).map_err(|_| ClaimTaskError::Configuration)?;
        self.allowed_files.sort();
        let mut policy = ClaimPolicy::default();
        for file in &self.allowed_files {
            policy
                .allow(Pr::Pr01, file)
                .map_err(|_| ClaimTaskError::Configuration)?;
        }
        policy
            .authorize(Pr::Pr01, &self.allowed_files)
            .map_err(|_| ClaimTaskError::Configuration)
    }
}

impl ClaimService {
    /// No sockets are opened here. Corrupt stored originals fail before any
    /// room startup, and valid occupied slots are read without a new room.
    pub fn open(mut config: ClaimOperatorConfig) -> Result<Self, ClaimTaskError> {
        config.validate()?;
        let identity = Identity::from_ssh_signing_file(&config.key_path)
            .map_err(|_| ClaimTaskError::Identity)?;
        if identity.endpoint_id() != config.local {
            return Err(ClaimTaskError::Identity);
        }
        let coordinator_bytes = *config.coordinator.as_bytes();
        let binding = AttemptBinding::new(
            &config.origin,
            identity.ssh_public_bytes(),
            coordinator_bytes,
        )?;
        let journal = AttemptJournal::open(&config.journal_directory, binding)?;
        if let Some(attempt) = journal.load()? {
            if attempt.prepared().signed().request.files != config.allowed_files {
                return Err(ClaimTaskError::Configuration);
            }
            journal.stored_outcome(&attempt)?;
        }
        let client = RoomClient::new(&config.origin, config.coordinator, config.policy)
            .map_err(|_| ClaimTaskError::Configuration)?;
        Ok(Self {
            journal,
            identity,
            client,
            peer: config.peer,
            allowed_files: config.allowed_files,
            lan: config.lan_ipv4,
            coordinator: coordinator_bytes,
            endpoint: None,
            room: None,
            room_start_attempted: false,
            peer_plane: None,
            peer_recv_once: false,
            peer_start_once: false,
            lease: None,
            closed: false,
            #[cfg(test)]
            test_observed: None,
        })
    }

    /// Immutable operator preflight only; this grants no session, lease, or
    /// access to the identity or endpoint. Closed services always refuse.
    pub fn matches_bundle_pins(&self, builder: [u8; 32], peer: EndpointId) -> bool {
        !self.closed && self.identity.ssh_public_bytes() == builder && self.peer == peer
    }

    fn stored_report(&self) -> Result<Option<ClaimTaskReport>, ClaimTaskError> {
        let Some(attempt) = self.journal.load()? else {
            return Ok(None);
        };
        match attempt.phase() {
            AttemptPhase::Armed | AttemptPhase::Unknown => {
                Ok(Some(ClaimTaskReport::OriginalUnresolved))
            }
            AttemptPhase::Refused | AttemptPhase::Verified => {
                let outcome = self
                    .journal
                    .stored_outcome(&attempt)?
                    .ok_or(AttemptError::Corrupt)?;
                Ok(Some(match outcome {
                    StoredOutcome::Refused {
                        status,
                        code,
                        cf_ray,
                    } => ClaimTaskReport::Refused {
                        status,
                        code,
                        cf_ray,
                    },
                    StoredOutcome::Verified { cf_ray, .. } => ClaimTaskReport::Reported {
                        disposition: "stored_authenticated_outcome",
                        cf_ray,
                    },
                }))
            }
        }
    }

    pub async fn claim_task(&mut self) -> Result<ClaimTaskReport, ClaimTaskError> {
        if self.closed {
            return Err(ClaimTaskError::Closed);
        }
        if let Some(report) = self.stored_report()? {
            return Ok(report);
        }
        let session = self.open_room().await?;
        self.submit_empty(Some(&session)).await
    }

    pub fn allowed_files(&self) -> &[String] {
        &self.allowed_files
    }

    /// Borrow the current process lease for one path check. Does not clear it.
    pub fn authorize_local_write(&self, path: &Path) -> Result<WriteWitness<'_>, LeaseError> {
        let file = self
            .allowed_files
            .iter()
            .find(|file| path.as_os_str() == file.as_str())
            .ok_or(LeaseError::Path)?;
        let witness = WriteWitness {
            lease: lease::WriteWitness::from_service(self),
            file,
        };
        witness.validate(path)?;
        Ok(witness)
    }

    fn current_session(&self) -> Result<&str, LeaseError> {
        if let Some(room) = &self.room {
            return room.attached_session_id().map_err(|_| LeaseError::Session);
        }
        #[cfg(test)]
        if let Some(session) = self.test_observed.as_deref() {
            return Ok(session);
        }
        Err(LeaseError::Session)
    }

    async fn open_room(&mut self) -> Result<String, ClaimTaskError> {
        if self.room.is_none() {
            if self.room_start_attempted {
                return Err(ClaimTaskError::SessionUnavailable);
            }
            // Cancellation during startup cannot trigger a second startup in
            // this process. No signed claim exists until startup completes.
            self.room_start_attempted = true;
            let book = MemoryLookup::new();
            let endpoint = timeout(
                Duration::from_secs(3),
                bind_sovereign_endpoint(
                    &self.identity,
                    book.clone(),
                    self.peer,
                    LanInterfaces::new(vec![self.lan])
                        .map_err(|_| ClaimTaskError::Configuration)?,
                    DiscoveryScope::RoomOnly,
                    vec![b"chinwag-seed-claim/v1".to_vec()],
                    self.client.relay_policy(),
                ),
            )
            .await
            .map_err(|_| ClaimTaskError::SessionUnavailable)?
            .map_err(|_| ClaimTaskError::SessionUnavailable)?;
            // Retain ownership before the next await, also on cancellation.
            self.endpoint = Some(endpoint);
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(ClaimTaskError::SessionUnavailable)?;
            self.client
                .relay_policy()
                .observe_relay_urls(endpoint.addr().relay_urls())
                .map_err(|_| ClaimTaskError::Configuration)?;
            let mut addresses = Vec::new();
            for _ in 0..100 {
                addresses = endpoint
                    .addr()
                    .ip_addrs()
                    .copied()
                    .filter(|a| a.ip() == IpAddr::V4(self.lan))
                    .collect();
                if !addresses.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if addresses.is_empty() {
                return Err(ClaimTaskError::SessionUnavailable);
            }
            let room = timeout(
                Duration::from_secs(20),
                self.client.open(&self.identity, self.peer, addresses, book),
            )
            .await
            .map_err(|_| ClaimTaskError::SessionUnavailable)?
            .map_err(|_| ClaimTaskError::SessionUnavailable)?;
            self.room = Some(room);
        }
        self.room
            .as_ref()
            .ok_or(ClaimTaskError::SessionUnavailable)?
            .attached_session_id()
            .map(str::to_owned)
            .map_err(|_| ClaimTaskError::SessionUnavailable)
    }

    // Only production open_room supplies this observed session. It is private:
    // neither another crate nor MCP input can manufacture this argument.
    async fn submit_empty(
        &mut self,
        observed_session: Option<&str>,
    ) -> Result<ClaimTaskReport, ClaimTaskError> {
        if self.closed {
            return Err(ClaimTaskError::Closed);
        }
        if let Some(report) = self.stored_report()? {
            return Ok(report);
        }
        let session = observed_session.ok_or(ClaimTaskError::SessionUnavailable)?;
        #[cfg(test)]
        {
            // The synthetic fixture has no RoomSession. Remember the private
            // argument so authorize can run without pretending a socket is live.
            self.test_observed = Some(session.to_owned());
        }
        let issued = now_unix().map_err(|_| ClaimTaskError::Prepare)?;
        let signed = self
            .identity
            .sign_claim(ClaimRequestUnsigned {
                claim_id: random_id()?,
                actor: encode_hex(&self.identity.ssh_public_bytes()),
                session: session.to_owned(),
                nonce: random_id()?,
                pr: Pr::Pr01,
                files: self.allowed_files.clone(),
                expected_revision: 0,
                issued,
                expiry: issued.checked_add(60).ok_or(ClaimTaskError::Prepare)?,
            })
            .map_err(|_| ClaimTaskError::Prepare)?;
        let prepared = PreparedClaim::from_signed(signed).map_err(|_| ClaimTaskError::Prepare)?;
        let mut original = self.journal.arm(&prepared)?;
        let started = Instant::now();
        let result = self
            .client
            .submit_original(&mut self.journal, &mut original)
            .await
            .map_err(|_| ClaimTaskError::Submission)?;
        match result {
            ClaimSubmission::Unknown { .. } => Ok(ClaimTaskReport::OriginalUnresolved),
            ClaimSubmission::Refused { .. } | ClaimSubmission::Historical { .. } => {
                self.stored_report()?.ok_or(ClaimTaskError::Submission)
            }
            ClaimSubmission::ReportedFresh { reply, .. } => {
                self.install_fresh(&reply, session, prepared.signed(), started);
                self.stored_report()?.ok_or(ClaimTaskError::Submission)
            }
        }
    }

    /// Mint only from this service's own fresh POST. A forged enum value has no
    /// path into this function. Failure leaves any persisted history in place.
    fn install_fresh(
        &mut self,
        reply: &FreshReply,
        observed_session: &str,
        prepared: &SignedClaimRequest,
        started: Instant,
    ) {
        if self.closed || self.lease.is_some() {
            return;
        }
        let Ok(coordinator_key) = VerifyingKey::from_bytes(&self.coordinator) else {
            return;
        };
        let actor_bytes = self.identity.ssh_public_bytes();
        let Ok(actor_key) = VerifyingKey::from_bytes(&actor_bytes) else {
            return;
        };
        let signed_receipt = reply.receipt();
        if signed_receipt
            .verify_binding(prepared, &actor_key, &coordinator_key)
            .is_err()
        {
            return;
        }
        let request = &prepared.request;
        let receipt = &signed_receipt.receipt;
        if request.expected_revision != 0 || receipt.revision != 1 {
            return;
        }
        if request.pr != Pr::Pr01 || receipt.pr != Pr::Pr01 {
            return;
        }
        if request.files != self.allowed_files || receipt.files != self.allowed_files {
            return;
        }
        if request.session != observed_session || receipt.session != observed_session {
            return;
        }
        let actor_hex = encode_hex(&actor_bytes);
        if request.actor != actor_hex || receipt.actor != actor_hex {
            return;
        }
        if request.issued != receipt.issued || request.expiry != receipt.expiry {
            return;
        }
        let Some(span) = receipt.expiry.checked_sub(receipt.issued) else {
            return;
        };
        if !(1..=60).contains(&span) {
            return;
        }
        let Some(deadline) = started.checked_add(Duration::from_secs(span)) else {
            return;
        };
        let Ok(wall) = now_unix() else {
            return;
        };
        if wall < receipt.issued || wall >= receipt.expiry || Instant::now() >= deadline {
            return;
        }
        if self.current_session().ok() != Some(observed_session) {
            return;
        }
        self.lease = Some(lease::ActiveLease::new(
            actor_bytes,
            observed_session.to_owned(),
            receipt.issued,
            receipt.expiry,
            deadline,
        ));
    }

    /// Normal shutdown only closes owned network resources. It never alters
    /// an original request, arms a replacement, or tries to resolve an unknown.
    pub async fn shutdown(&mut self) {
        self.closed = true;
        self.lease = None;
        #[cfg(test)]
        {
            self.test_observed = None;
        }
        if let Some(mut room) = self.room.take() {
            room.close().await;
        }
        let closed_by_plane = if let Some(plane) = self.peer_plane.take() {
            matches!(
                timeout(Duration::from_secs(2), plane.shutdown()).await,
                Ok(Ok(()))
            )
        } else {
            false
        };
        if !closed_by_plane {
            // Retain this handle through the await so cancellation leaves it
            // available to a later explicit shutdown. This is cleanup only.
            if let Some(endpoint) = self.endpoint.as_ref() {
                let _ = timeout(Duration::from_secs(2), endpoint.close()).await;
            }
        }
        self.endpoint = None;
    }
}

fn random_id() -> Result<String, ClaimTaskError> {
    let mut bytes = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| ClaimTaskError::Prepare)?;
    Ok(encode_hex(&bytes))
}

#[cfg(test)]
#[path = "claim_slot_tests.rs"]
mod tests;
