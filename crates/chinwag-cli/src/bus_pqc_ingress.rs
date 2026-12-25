// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Receiver state for `BLIND_PQC_V3_ALPN` on the bus daemon (`CHWG-PQC-01` Check #11).
//!
//! A daemon without a [`PqcIngress`] keeps refusing the PQC ALPN. There is no default policy: the
//! operator chooses one together with the root pin, roster, and KEM seed.

use crate::bus_pqc_replay::ReplayStore;
use crate::bus_v4::BUS_SIGNING_ROLE;
use crate::release_sync::ReleasePqcTrust;
use crate::trust_file::read_operator_trust_file;
use chinwag_pqc::kem::{HpkeKemSuite, KemPublicKey, KemSeed};
use chinwag_pqc::mldsa::{ML_DSA_65_PK_B64URL_LEN, MlDsa65PublicKey, MlDsa65Seed};
use chinwag_pqc::trust::{
    MAX_OFFLINE_ROSTER_BYTES, OfflineRosterBundleV2, RootTrustPinFile, VerifiedOfflineRoster,
};
use chinwag_swarm::signed_hpke::v3::{OriginKeyRingV3, RelayKeyRingV3, claimed_sender_key_id};
use chinwag_swarm::transport_pqc::{
    BlindPqcTransportV3, TransportProfilePolicy, VerifiedOperationV3,
};
use std::collections::BTreeMap;
use std::path::Path;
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

pub struct PqcIngress {
    policy: BusSecurityPolicy,
    roster: VerifiedOfflineRoster,
    kem_seed: KemSeed,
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
    const REFUSED: &str = "pqc_relay_k2_refused";
    let bytes = read_operator_trust_file(path, ML_DSA_65_PK_B64URL_LEN + 1)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| REFUSED)?;
    let key = MlDsa65PublicKey::from_b64url(text.strip_suffix('\n').unwrap_or(text))
        .map_err(|_| REFUSED)?;
    let key_id = key.key_id();
    if roster.active_keys.contains_key(&key_id) || roster.revoked_ids.contains(&key_id) {
        return Err(REFUSED);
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
        let pin: RootTrustPinFile = serde_json::from_slice(&read_operator_trust_file(
            files.root_pin,
            MAX_ROOT_PIN_BYTES,
        )?)
        .map_err(|_| "pqc_root_pin_malformed")?;
        let bound_artifact = match pin.bound_release_artifact_sha256 {
            Some(_) => Some(hex::encode(
                running_binary_sha256.ok_or("pqc_running_binary_unmeasured")?,
            )),
            None => None,
        };
        let root = pin
            .verify_pin(bound_artifact.as_deref())
            .map_err(|_| "pqc_root_pin_refused")?;
        let roster = OfflineRosterBundleV2::verify_bytes(
            &read_operator_trust_file(files.roster, MAX_OFFLINE_ROSTER_BYTES)?,
            &root,
            pin.min_roster_epoch,
            bound_artifact.as_deref(),
            now_unix,
        )
        .map_err(|_| "pqc_roster_refused")?;
        // An X-Wing seed is also 32 raw bytes, so it gets the same descriptor-level custody
        // checks as a signing seed.
        let seed = MlDsa65Seed::load_from_0600_file_nofollow(files.kem_seed)
            .map_err(|_| "pqc_kem_seed_custody_refused")?;
        let kem_seed = KemSeed::from_bytes(HpkeKemSuite::XWing, *seed.to_zeroizing_bytes())
            .map_err(|_| "pqc_kem_seed_refused")?;
        let mut relay_ring = RelayKeyRingV3::new();
        if let Some(path) = files.relay_k2_pub {
            relay_ring.enroll(load_relay_k2(path, &roster)?);
        }
        let replay = ReplayStore::open(files.repo_root, now_unix.saturating_mul(1_000_000))?;
        Self::new(policy, roster, kem_seed, relay_ring, replay)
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
