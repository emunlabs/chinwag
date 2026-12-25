// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Receiver state for `BLIND_PQC_V3_ALPN` on the bus daemon (`CHWG-PQC-01` Check #11).
//!
//! A daemon without a [`PqcIngress`] keeps refusing the PQC ALPN. There is no default policy: the
//! operator chooses one together with the root pin, roster, and KEM seed.

use crate::bus_v4::BUS_SIGNING_ROLE;
use crate::trust_file::read_operator_trust_file;
use chinwag_pqc::kem::{HpkeKemSuite, KemPublicKey, KemSeed};
use chinwag_pqc::mldsa::MlDsa65Seed;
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
}

impl PqcIngress {
    pub fn new(
        policy: BusSecurityPolicy,
        roster: VerifiedOfflineRoster,
        kem_seed: KemSeed,
    ) -> Result<Self, &'static str> {
        let profile = match policy {
            BusSecurityPolicy::DualTransition => TransportProfilePolicy::DualTransition,
            BusSecurityPolicy::StrictPqcOnly => TransportProfilePolicy::StrictPqcV3Only,
        };
        let receivers: BTreeMap<_, _> = roster
            .active_keys
            .values()
            .filter(|key| key.role == BUS_SIGNING_ROLE)
            .map(|key| {
                let mut origin = OriginKeyRingV3::new();
                let key_id = origin.enroll(key.pubkey.clone());
                // No relay K2 key is provisioned, so relay-carried frames fail closed.
                let receiver = BlindPqcTransportV3::new(profile, origin, RelayKeyRingV3::new());
                (key_id, Mutex::new(receiver))
            })
            .collect();
        if receivers.is_empty() {
            return Err("pqc_roster_has_no_bus_signers");
        }
        Ok(Self {
            policy,
            roster,
            kem_seed,
            receivers,
        })
    }

    /// Loads operator-installed trust. A pin bound to a release artifact is honored only by that
    /// exact binary.
    pub fn load(
        policy: BusSecurityPolicy,
        root_pin: &Path,
        roster: &Path,
        kem_seed: &Path,
        running_binary_sha256: Option<[u8; 32]>,
        now_unix: u64,
    ) -> Result<Self, &'static str> {
        let pin: RootTrustPinFile =
            serde_json::from_slice(&read_operator_trust_file(root_pin, MAX_ROOT_PIN_BYTES)?)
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
            &read_operator_trust_file(roster, MAX_OFFLINE_ROSTER_BYTES)?,
            &root,
            pin.min_roster_epoch,
            bound_artifact.as_deref(),
            now_unix,
        )
        .map_err(|_| "pqc_roster_refused")?;
        // An X-Wing seed is also 32 raw bytes, so it gets the same descriptor-level custody
        // checks as a signing seed.
        let seed = MlDsa65Seed::load_from_0600_file_nofollow(kem_seed)
            .map_err(|_| "pqc_kem_seed_custody_refused")?;
        let kem_seed = KemSeed::from_bytes(HpkeKemSuite::XWing, *seed.to_zeroizing_bytes())
            .map_err(|_| "pqc_kem_seed_refused")?;
        Self::new(policy, roster, kem_seed)
    }

    #[must_use]
    pub fn policy(&self) -> BusSecurityPolicy {
        self.policy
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

    /// Authenticates a frame against its enrolled origin, then decrypts it.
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
        self.receivers
            .get(&key_id)
            .ok_or("pqc_origin_not_enrolled")?
            .lock()
            .map_err(|_| "pqc_receiver_unavailable")?
            .receive_and_open(wire, relay_carried, &self.kem_seed, now_unix_micros)
            .map_err(|_| "chwg_hpke_v3_rejected")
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
