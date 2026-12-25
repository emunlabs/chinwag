// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Shared routing and sealing for local publishers, subscriptions and peer originals.
use super::*;
use chinwag_cli::bus_pqc_descriptor::{
    LOCAL_DESCRIPTOR, active_bus_signer, load_and_verify_peer_kem_descriptor, reserve_sequence,
};
use chinwag_cli::bus_pqc_ingress::{load_signer, load_verified_roster};
use chinwag_cli::bus_v4::{sign_bus_message_v4, verify_bus_message_v4_with_roster};

pub(super) type Options = std::collections::BTreeMap<String, String>;

pub(super) fn with_environment(flags: &Options, daemon: bool) -> Result<Options, &'static str> {
    let mut options = flags.clone();
    for (flag, name) in [
        ("--bus-security-policy", "CHINWAG_PQC_SECURITY_POLICY"),
        ("--pqc-root-pin", "CHINWAG_PQC_ROOT_PIN"),
        ("--pqc-roster", "CHINWAG_PQC_ROSTER"),
        ("--pqc-sign-seed", "CHINWAG_PQC_SIGN_SEED"),
        if daemon {
            ("--pqc-peer-kem-dir", "CHINWAG_PQC_PEER_KEM_DIR")
        } else {
            ("--pqc-peer-kem", "CHINWAG_PQC_PEER_KEM")
        },
    ] {
        if let Some(value) = std::env::var_os(name) {
            let value = value.into_string().map_err(|_| name)?;
            if flag == "--bus-security-policy" && options.get(flag).is_some_and(|v| v != &value) {
                return Err("conflicting PQC policies");
            }
            options.entry(flag.into()).or_insert(value);
        }
    }
    if daemon && let Some(value) = std::env::var_os("CHINWAG_PQC_KEM_SEED") {
        options
            .entry("--pqc-kem-seed".into())
            .or_insert(value.into_string().map_err(|_| "invalid_pqc_kem_seed")?);
    }
    Ok(options)
}

pub(super) struct LocalPqc {
    root: PathBuf,
    descriptor: PathBuf,
    seed: MlDsa65Seed,
    roster: VerifiedOfflineRoster,
    policy: BusSecurityPolicy,
}

impl LocalPqc {
    pub(super) fn load(root: &Path, flags: &Options) -> Result<Option<Self>, &'static str> {
        let args = with_environment(flags, false)?;
        if args.is_empty() {
            return Ok(None);
        }
        let get = |flag: &str| args.get(flag).ok_or("incomplete_pqc_configuration");
        let policy = parse_bus_security_policy(get("--bus-security-policy")?)
            .ok_or("unknown_bus_security_policy")?;
        if BusSecurityPolicy::configured_bus_policy()?.is_some_and(|p| p != policy) {
            return Err("conflicting PQC policies");
        }
        let path = |flag: &str| {
            let p = Path::new(get(flag)?);
            if !p.is_absolute() {
                return Err("pqc_paths_must_be_absolute");
            }
            Ok(p)
        };
        let now = unix_now();
        let roster = load_verified_roster(
            path("--pqc-root-pin")?,
            path("--pqc-roster")?,
            running_digest,
            now,
        )?;
        let seed = load_signer(path("--pqc-sign-seed")?)?;
        active_bus_signer(&roster, &seed, now)?;
        let descriptor = if args.contains_key("--pqc-peer-kem") {
            path("--pqc-peer-kem")?.to_owned()
        } else {
            root.join(LOCAL_DESCRIPTOR)
        };
        Ok(Some(Self {
            root: root.to_owned(),
            descriptor,
            seed,
            roster,
            policy,
        }))
    }

    pub(super) fn sender_id(&self) -> String {
        hex::encode(self.seed.verifying_key().key_id())
    }

    pub(super) fn sign(&self, msg: &mut BusMessage) -> Result<(), InstanceError> {
        sign_bus_message_v4(msg, &self.seed)
            .map_err(|_| InstanceError::SigningIdentityUnavailable)?;
        Ok(())
    }

    pub(super) fn prepare_original(&self, msg: &mut BusMessage) -> Result<(), InstanceError> {
        // The release publisher retains a dual-signed local artifact. Only the v4
        // witness travels on a strict bus. Its signed fields remain unchanged.
        if self.policy == BusSecurityPolicy::StrictPqcOnly
            && chinwag_cli::release_sync::is_release_built_candidate(msg)
        {
            msg.pubkey_ed25519 = None;
            msg.signature_ed25519 = None;
        }
        if msg.sender_key_id_mldsa65.as_deref() != Some(self.sender_id().as_str()) {
            return Err(InstanceError::SigningIdentityUnavailable);
        }

        verify_bus_message_v4_with_roster(msg, &self.roster, self.policy, unix_now())
            .map_err(|_| InstanceError::SigningIdentityUnavailable)
    }

    pub(super) fn recipient(&self, peer: EndpointId) -> Result<KemPublicKey, &'static str> {
        let now = unix_now();
        active_bus_signer(&self.roster, &self.seed, now)?;
        load_and_verify_peer_kem_descriptor(&self.descriptor, &self.roster, peer, now)
    }

    pub(super) fn seal(&self, peer: EndpointId, frame: &BusFrame) -> Result<Vec<u8>, String> {
        let key = self.recipient(peer)?;
        seal_frame(&self.root, peer, &self.seed, &key, frame).map_err(str::to_owned)
    }
}

pub(super) fn running_digest() -> Option<[u8; 32]> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| chinwag_cli::release_sync::local_binary_sha256(&exe))
}

pub(super) const QUERY_TOPIC: &str = "chinwag.local-query.v1";

pub(super) fn seal_frame(
    root: &Path,
    peer: EndpointId,
    seed: &MlDsa65Seed,
    key: &KemPublicKey,
    frame: &BusFrame,
) -> Result<Vec<u8>, &'static str> {
    let payload = serde_json::to_vec(frame).map_err(|_| "invalid_pqc_frame")?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err("pqc_frame_too_large");
    }
    let (kind, topic, id) = match frame {
        BusFrame::Publish { message } | BusFrame::Federate { message } => {
            let release = chinwag_cli::release_sync::is_release_built_candidate(message)
                || message
                    .body
                    .starts_with(chinwag_cli::release_sync::RELEASE_INSTALLED_PREFIX)
                || (message.room == "#all"
                    && message
                        .body
                        .lines()
                        .any(|line| line.trim() == "event=RELEASE_INSTALLED"));
            let kind = if release {
                ActiveOperationKind::ReleaseSync
            } else {
                ActiveOperationKind::BusForward
            };
            (kind, message.room.as_str(), message.id.clone())
        }
        _ => (
            ActiveOperationKind::BusForward,
            QUERY_TOPIC,
            hex::encode(Sha256::digest(&payload)),
        ),
    };
    let envelope = FramedOperationEnvelopeV3::new(kind, topic, id, payload)
        .map_err(|_| "invalid_pqc_envelope")?;
    // Direct traffic needs no stable relay coalescing identity. Blind each frame independently.
    let mut secret = zeroize::Zeroizing::new([0u8; 32]);
    use rand::TryRngCore;
    rand::rngs::OsRng
        .try_fill_bytes(&mut *secret)
        .map_err(|_| "entropy_unavailable")?;
    let params = PqcForwardParams {
        operation: kind,
        room_secret: &secret,
        origin_k1: seed,
        relay_k2: None,
        recipient_kem_pk: key,
        sequence: reserve_sequence(root, seed, peer)?,
        timestamp_unix_micros: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_micros()).ok())
            .ok_or("clock_unavailable")?,
    };
    seal_pqc_v3_wire(&envelope, &params).map_err(|_| "pqc_seal_refused")
}
