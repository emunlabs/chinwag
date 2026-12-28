// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Receiver state for `BLIND_PQC_V3_ALPN` on the bus daemon (`CHWG-PQC-01` Check #11).
//!
//! A daemon without a [`PqcIngress`] keeps refusing the PQC ALPN. There is no default policy: the
//! operator chooses one together with the root pin, roster, and KEM seed.

use crate::bus_pqc_descriptor::{
    active_bus_signer, build_signed_peer_kem_descriptor_json, load_optional,
    publish_peer_kem_descriptor, verify_descriptor_and_signer,
};
use crate::bus_pqc_replay::ReplayStore;
use crate::bus_v4::BUS_SIGNING_ROLE;
use crate::release_sync::ReleasePqcTrust;
use crate::trust_file::read_operator_trust_file;
use chinwag_pqc::kem::{HpkeKemSuite, KemPublicKey, KemSeed};
use chinwag_pqc::mldsa::{ML_DSA_65_PK_B64URL_LEN, MlDsa65PublicKey, MlDsa65Seed};
use chinwag_pqc::trust::{
    MAX_OFFLINE_ROSTER_BYTES, OfflineRosterBundleV2, RootTrustPinFile, VerifiedOfflineRoster,
};
use chinwag_swarm::room_binding::{DaemonRoomIdentityV2, RoomPqcConfig};
use chinwag_swarm::signed_hpke::v3::{OriginKeyRingV3, RelayKeyRingV3, claimed_sender_key_id};
use chinwag_swarm::transport_pqc::{
    BlindPqcTransportV3, TransportProfilePolicy, VerifiedOperationV3,
};
use iroh::EndpointId;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Which carriers and signatures a PQC-configured daemon accepts.
///
/// `DualTransition` serves legacy `chinwag/bus/1` beside the PQC ALPN. `StrictPqcOnly` refuses
/// legacy connections, including local ones, before reading from them.
pub use crate::bus_v4::BusV4Policy as BusSecurityPolicy;

const MAX_ROOT_PIN_BYTES: usize = 4 * 1024;

pub fn parse_bus_security_policy(value: &str) -> Option<BusSecurityPolicy> {
    match value {
        "dual-transition" => Some(BusSecurityPolicy::DualTransition),
        "strict-pqc-only" => Some(BusSecurityPolicy::StrictPqcOnly),
        _ => None,
    }
}

/// KEM key, `expires_unix` and signer key ID.
type VerifiedRoomKem = (KemPublicKey, u64, [u8; 32]);

pub struct PqcIngress {
    policy: BusSecurityPolicy,
    roster: VerifiedOfflineRoster,
    kem_seed: KemSeed,
    signer: Option<MlDsa65Seed>,
    peer_dir: Option<PathBuf>,
    /// An operator who pins a relay K2 key keeps requiring it on every relay-carried frame.
    relay_k2_pinned: bool,
    /// Roster-verified KEM key, its expiry and its signer, learned from room discovery v2.
    verified_room_peer_kems: Mutex<BTreeMap<EndpointId, VerifiedRoomKem>>,
    /// One receiver per enrolled origin. Senders number their frames independently, so a shared
    /// replay window would let one sender's high sequence shut out all the others.
    receivers: BTreeMap<[u8; 32], Mutex<BlindPqcTransportV3>>,
    /// Locked after a receiver, never before one.
    replay: Mutex<ReplayStore>,
}

/// Operator-installed files behind a [`PqcIngress`], plus the repository holding its state.
pub struct PqcIngressFiles<'a> {
    pub root_pin: &'a Path,
    pub roster: &'a Path,
    pub kem_seed: &'a Path,
    /// Unpadded base64url ML-DSA-65 key of the relay. Without it, relay-carried frames are
    /// refused.
    pub relay_k2_pub: Option<&'a Path>,
    pub repo_root: &'a Path,
}

/// The relay's key must not also be a roster key, or one compromised seed could supply both the
/// origin and the relay signature.
fn load_relay_k2(
    path: &Path,
    roster: &VerifiedOfflineRoster,
) -> Result<MlDsa65PublicKey, &'static str> {
    load_outside_key(path, roster, "pqc_relay_k2_refused")
}

/// Reads a pinned service key that must not also belong to a roster member.
fn load_outside_key(
    path: &Path,
    roster: &VerifiedOfflineRoster,
    refused: &'static str,
) -> Result<MlDsa65PublicKey, &'static str> {
    let bytes = read_operator_trust_file(path, ML_DSA_65_PK_B64URL_LEN + 1)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| refused)?;
    let key = MlDsa65PublicKey::from_b64url(text.strip_suffix('\n').unwrap_or(text))
        .map_err(|_| refused)?;
    let key_id = key.key_id();
    if roster.active_keys.contains_key(&key_id) || roster.revoked_ids.contains(&key_id) {
        return Err(refused);
    }
    Ok(key)
}

impl PqcIngress {
    fn new(
        policy: BusSecurityPolicy,
        roster: VerifiedOfflineRoster,
        kem_seed: KemSeed,
        relay_ring: RelayKeyRingV3,
        replay: ReplayStore,
    ) -> Result<Self, &'static str> {
        let profile = match policy {
            BusSecurityPolicy::DualTransition => TransportProfilePolicy::DualTransition,
            BusSecurityPolicy::StrictPqcOnly => TransportProfilePolicy::StrictPqcV3Only,
        };
        let receivers = roster
            .active_keys
            .values()
            .filter(|key| key.role == BUS_SIGNING_ROLE)
            .map(|key| {
                let mut origin = OriginKeyRingV3::new();
                let key_id = origin.enroll(key.pubkey.clone());
                let receiver = BlindPqcTransportV3::new(profile, origin, relay_ring.clone())
                    .with_replay_window(replay.window(&key_id)?);
                Ok((key_id, Mutex::new(receiver)))
            })
            .collect::<Result<BTreeMap<_, _>, &'static str>>()?;
        if receivers.is_empty() {
            return Err("pqc_roster_has_no_bus_signers");
        }
        Ok(Self {
            policy,
            roster,
            kem_seed,
            signer: None,
            peer_dir: None,
            relay_k2_pinned: false,
            verified_room_peer_kems: Mutex::default(),
            receivers,
            replay: Mutex::new(replay),
        })
    }

    /// Loads operator-installed trust and the replay windows left by the previous run. A pin bound
    /// to a release artifact is honored only by that exact binary; an unbound pin survives signed
    /// upgrades (see [`RootTrustPinFile::bound_release_artifact_sha256`]).
    pub fn load(
        policy: BusSecurityPolicy,
        files: &PqcIngressFiles<'_>,
        running_binary_sha256: Option<[u8; 32]>,
        now_unix: u64,
    ) -> Result<Self, &'static str> {
        Self::load_with_suite(
            policy,
            files,
            || running_binary_sha256,
            now_unix,
            HpkeKemSuite::XWing,
        )
    }

    pub fn load_with_suite(
        policy: BusSecurityPolicy,
        files: &PqcIngressFiles<'_>,
        running_binary_sha256: impl FnOnce() -> Option<[u8; 32]>,
        now_unix: u64,
        suite: HpkeKemSuite,
    ) -> Result<Self, &'static str> {
        let roster = load_verified_roster(
            files.root_pin,
            files.roster,
            running_binary_sha256,
            now_unix,
        )?;
        // An X-Wing seed is also 32 raw bytes, so it gets the same descriptor-level custody
        // checks as a signing seed.
        let seed = MlDsa65Seed::load_from_0600_file_nofollow(files.kem_seed)
            .map_err(|_| "pqc_kem_seed_custody_refused")?;
        let kem_seed = KemSeed::from_bytes(suite, *seed.to_zeroizing_bytes())
            .map_err(|_| "pqc_kem_seed_refused")?;
        let mut relay_ring = RelayKeyRingV3::new();
        if let Some(path) = files.relay_k2_pub {
            relay_ring.enroll(load_relay_k2(path, &roster)?);
        }
        let replay = ReplayStore::open(files.repo_root, now_unix.saturating_mul(1_000_000))?;
        let mut ingress = Self::new(policy, roster, kem_seed, relay_ring, replay)?;
        ingress.relay_k2_pinned = files.relay_k2_pub.is_some();
        Ok(ingress)
    }

    #[must_use]
    pub fn policy(&self) -> BusSecurityPolicy {
        self.policy
    }

    /// The roster and policy the release worker must apply to releases from this bus.
    #[must_use]
    pub fn release_trust(&self) -> ReleasePqcTrust<'_> {
        ReleasePqcTrust {
            roster: &self.roster,
            policy: self.policy,
        }
    }

    #[must_use]
    pub fn recipient_public_key(&self) -> KemPublicKey {
        self.kem_seed.public_key()
    }

    /// The roster, unless it has expired since the daemon started.
    pub fn current_roster(&self, now_unix: u64) -> Result<&VerifiedOfflineRoster, &'static str> {
        if now_unix > self.roster.expires_at_unix {
            return Err("pqc_roster_expired");
        }
        Ok(&self.roster)
    }

    /// Authenticates a frame against its enrolled origin, then decrypts it. The frame is recorded
    /// on disk before this returns, so a restart cannot make it acceptable again.
    pub fn open(
        &self,
        wire: &[u8],
        relay_carried: bool,
        now_unix_micros: u64,
    ) -> Result<VerifiedOperationV3, &'static str> {
        let now_unix = now_unix_micros / 1_000_000;
        // The claimed id only selects a key. The K1 signature over the header authenticates it.
        let key_id = claimed_sender_key_id(wire).ok_or("chwg_hpke_v3_rejected")?;
        let origin = self
            .current_roster(now_unix)?
            .get_by_key_id(&key_id)
            .ok_or("pqc_origin_not_enrolled")?;
        if now_unix < origin.not_before_unix || now_unix > origin.not_after_unix {
            return Err("pqc_origin_key_outside_validity");
        }
        let mut receiver = self
            .receivers
            .get(&key_id)
            .ok_or("pqc_origin_not_enrolled")?
            .lock()
            .map_err(|_| "pqc_receiver_unavailable")?;
        let opened = receiver
            .receive_and_open(wire, relay_carried, &self.kem_seed, now_unix_micros)
            .map_err(|_| "chwg_hpke_v3_rejected")?;
        self.replay
            .lock()
            .map_err(|_| "pqc_replay_state_unavailable")?
            .record(
                &key_id,
                receiver.replay_window(),
                opened.timestamp_unix_micros,
                now_unix_micros,
            )?;
        Ok(opened)
    }

    /// Opens a frame that the admitted room v2 peer sent over an ordinary `iroh` relay.
    ///
    /// Such a relay cannot add a K2 signature inside the encrypted QUIC stream. Without a pinned
    /// K2 key, this accepts K1 alone, and only from the room peer's own key. The K1 check still
    /// runs before decapsulation.
    pub fn open_relayed_from_room_peer(
        &self,
        wire: &[u8],
        peer_key_id: &[u8; 32],
        now_unix_micros: u64,
    ) -> Result<VerifiedOperationV3, &'static str> {
        if !self.relay_k2_pinned && claimed_sender_key_id(wire).as_ref() != Some(peer_key_id) {
            return Err("pqc_relayed_origin_not_room_peer");
        }
        self.open(wire, self.relay_k2_pinned, now_unix_micros)
    }

    /// Total KEM decapsulations, for checking that refused frames never reach the secret key.
    #[must_use]
    pub fn decap_count(&self) -> usize {
        self.receivers
            .values()
            .map(|receiver| {
                receiver
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .decap_count()
            })
            .sum()
    }
}

pub fn load_verified_roster(
    root_pin: &Path,
    roster_path: &Path,
    running_binary_sha256: impl FnOnce() -> Option<[u8; 32]>,
    now_unix: u64,
) -> Result<VerifiedOfflineRoster, &'static str> {
    let pin: RootTrustPinFile =
        serde_json::from_slice(&read_operator_trust_file(root_pin, MAX_ROOT_PIN_BYTES)?)
            .map_err(|_| "pqc_root_pin_malformed")?;
    let bound_artifact = match pin.bound_release_artifact_sha256 {
        Some(_) => Some(hex::encode(
            running_binary_sha256().ok_or("pqc_running_binary_unmeasured")?,
        )),
        None => None,
    };
    let root = pin
        .verify_pin(bound_artifact.as_deref())
        .map_err(|_| "pqc_root_pin_refused")?;
    let roster = OfflineRosterBundleV2::verify_bytes(
        &read_operator_trust_file(roster_path, MAX_OFFLINE_ROSTER_BYTES)?,
        &root,
        pin.min_roster_epoch,
        bound_artifact.as_deref(),
        now_unix,
    )
    .map_err(|_| "pqc_roster_refused")?;
    Ok(roster)
}

impl PqcIngress {
    pub fn configure_sender(
        &mut self,
        seed: Option<&Path>,
        peer_dir: Option<&Path>,
        now: u64,
    ) -> Result<(), &'static str> {
        if let Some(path) = seed {
            let signer = load_signer(path)?;
            active_bus_signer(&self.roster, &signer, now)?;
            self.signer = Some(signer);
        }
        self.peer_dir = peer_dir.map(Path::to_owned);
        Ok(())
    }

    pub fn publish_descriptor(
        &self,
        root: &Path,
        endpoint: iroh::EndpointId,
        now: u64,
    ) -> Result<(), &'static str> {
        if let Some(seed) = &self.signer {
            publish_peer_kem_descriptor(
                root,
                self.current_roster(now)?,
                endpoint,
                seed,
                &self.recipient_public_key(),
                now,
            )?;
        }
        Ok(())
    }

    /// The keys for a room v2 selection. The peer must be an active bus signer in the roster.
    pub fn room_pqc_config(
        &self,
        coordinator_pub: &Path,
        peer_key_id: &str,
        now: u64,
    ) -> Result<RoomPqcConfig, &'static str> {
        const NOT_ENROLLED: &str = "pqc_peer_key_not_enrolled";
        let roster = self.current_roster(now)?;
        let signer = self.signer.as_ref().ok_or("pqc_sign_seed_missing")?;
        let local = active_bus_signer(roster, signer, now)?.pubkey.clone();
        let mut key_id = [0; 32];
        hex::decode_to_slice(peer_key_id, &mut key_id).map_err(|_| NOT_ENROLLED)?;
        if hex::encode(key_id) != peer_key_id || !active_peer(roster, &key_id, now) {
            return Err(NOT_ENROLLED);
        }
        let peer = roster.get_by_key_id(&key_id).ok_or(NOT_ENROLLED)?;
        let config = RoomPqcConfig {
            coordinator: load_outside_key(
                coordinator_pub,
                roster,
                "pqc_room_coordinator_key_refused",
            )?,
            local,
            peer: peer.pubkey.clone(),
        };
        if config.local == config.peer {
            return Err("pqc_room_peer_is_local");
        }
        Ok(config)
    }

    /// This daemon's room v2 signer and a newly signed KEM descriptor for its next advertisement.
    pub fn room_presence(
        &self,
        endpoint: EndpointId,
        now: u64,
    ) -> Result<(DaemonRoomIdentityV2<'_>, String), &'static str> {
        let seed = self.signer.as_ref().ok_or("pqc_sign_seed_missing")?;
        let descriptor = build_signed_peer_kem_descriptor_json(
            self.current_roster(now)?,
            endpoint,
            seed,
            &self.recipient_public_key(),
            now,
        )?;
        Ok((DaemonRoomIdentityV2::new(seed, endpoint), descriptor))
    }

    /// Verifies an in-band descriptor against the local roster and caches its key. The room peer's
    /// own key must have signed it; another roster member's signature is refused.
    pub fn verify_and_cache_room_peer_kem(
        &self,
        peer_ep: EndpointId,
        expected_peer_kid: [u8; 32],
        kem_json: &str,
        now: u64,
    ) -> Result<KemPublicKey, &'static str> {
        let roster = self.current_roster(now)?;
        if !active_peer(roster, &expected_peer_kid, now) {
            return Err("pqc_peer_key_not_enrolled");
        }
        let (key, expires, signer) =
            verify_descriptor_and_signer(kem_json.as_bytes(), roster, peer_ep, now)?;
        if signer != expected_peer_kid {
            return Err("pqc_peer_kem_signer_mismatch");
        }
        self.verified_room_peer_kems
            .lock()
            .map_err(|_| "pqc_peer_kem_cache_unavailable")?
            .insert(peer_ep, (key.clone(), expires, signer));
        Ok(key)
    }

    /// `None` only if room discovery never supplied a key. A stale entry is an error, so it can
    /// never turn into a legacy send.
    fn room_peer_kem(
        &self,
        roster: &VerifiedOfflineRoster,
        peer: EndpointId,
        now: u64,
    ) -> Result<Option<KemPublicKey>, &'static str> {
        let cache = self
            .verified_room_peer_kems
            .lock()
            .map_err(|_| "pqc_peer_kem_cache_unavailable")?;
        match cache.get(&peer) {
            None => Ok(None),
            Some((key, expires, signer)) if now < *expires && active_peer(roster, signer, now) => {
                Ok(Some(key.clone()))
            }
            Some(_) => Err("pqc_peer_kem_expired_or_revoked"),
        }
    }

    /// Add the v4 witness only to a locally generated and already authenticated
    /// installation receipt. A daemon may never sign for another seat.
    pub fn sign_local_install_receipt(
        &self,
        receipt: &mut crate::bus_federation::BusMessage,
        now: u64,
    ) -> Result<(), &'static str> {
        use crate::bus_v4::{sign_bus_message_v4, verify_bus_message_v4_with_roster};
        const REFUSED: &str = "pqc_install_receipt_refused";
        if !receipt
            .body
            .starts_with(crate::release_sync::RELEASE_INSTALLED_PREFIX)
        {
            return Err(REFUSED);
        }
        let signer = self.signer.as_ref().filter(|seed| {
            active_bus_signer(&self.roster, seed, now).is_ok_and(|key| {
                receipt
                    .sender
                    .split_once('#')
                    .is_some_and(|(seat, _)| seat.eq_ignore_ascii_case(&key.seat))
            })
        });
        let Some(signer) = signer else {
            return if self.policy == BusSecurityPolicy::DualTransition {
                Ok(())
            } else {
                Err(REFUSED)
            };
        };
        if self.policy == BusSecurityPolicy::StrictPqcOnly {
            receipt.pubkey_ed25519 = None;
            receipt.signature_ed25519 = None;
        }
        sign_bus_message_v4(receipt, signer).map_err(|_| REFUSED)?;
        verify_bus_message_v4_with_roster(receipt, &self.roster, self.policy, now)
            .map_err(|_| REFUSED)
    }

    /// Whether an operator explicitly pinned a relay K2 countersigning key (`--pqc-relay-k2-pub`).
    #[must_use]
    pub fn relay_k2_pinned(&self) -> bool {
        self.relay_k2_pinned
    }

    /// Reopen on each send so a rotation takes effect without a daemon restart.
    pub fn outbound_key(
        &self,
        root: &Path,
        peer: iroh::EndpointId,
        now: u64,
    ) -> Result<Option<(&MlDsa65Seed, KemPublicKey)>, &'static str> {
        let roster = self.current_roster(now)?;
        let key = if let Some(dir) = self.peer_dir.as_deref() {
            // An explicit `--pqc-peer-kem-dir` override wins, and an invalid file fails closed.
            match load_optional(&dir.join(format!("{peer}.json")), roster, peer, now)? {
                Some(key) => Some(key),
                None => self.room_peer_kem(roster, peer, now)?,
            }
        } else if let Some(key) = self.room_peer_kem(roster, peer, now)? {
            // Without `--pqc-peer-kem-dir`, freshly verified Room v2 in-band discovery wins over
            // any stale descriptor lingering in the legacy default `.chinwag/pqc-peer-kems` dir.
            Some(key)
        } else {
            let default = root.join(".chinwag/pqc-peer-kems");
            if matches!(std::fs::symlink_metadata(&default), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            {
                None
            } else {
                load_optional(&default.join(format!("{peer}.json")), roster, peer, now)?
            }
        };
        match key {
            None if self.policy == BusSecurityPolicy::DualTransition => Ok(None),
            None => Err("pqc_peer_kem_missing"),
            Some(key) => {
                let seed = self.signer.as_ref().ok_or("pqc_sign_seed_missing")?;
                active_bus_signer(roster, seed, now)?;
                Ok(Some((seed, key)))
            }
        }
    }
}

fn active_peer(roster: &VerifiedOfflineRoster, key_id: &[u8; 32], now: u64) -> bool {
    roster.get_by_key_id(key_id).is_some_and(|key| {
        key.role == BUS_SIGNING_ROLE && now >= key.not_before_unix && now < key.not_after_unix
    })
}

pub fn load_signer(path: &Path) -> Result<MlDsa65Seed, &'static str> {
    use std::os::unix::fs::MetadataExt;
    const ERROR: &str = "pqc_sign_seed_custody_refused";
    if std::fs::symlink_metadata(path).map_err(|_| ERROR)?.mode() & 0o7777 != 0o600 {
        return Err(ERROR);
    }
    MlDsa65Seed::load_from_0600_file_nofollow(path).map_err(|_| ERROR)
}
