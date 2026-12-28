// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Operator-exchanged KEM keys. The endpoint comes from the selected route, never the file.
#![forbid(unsafe_code)]

use crate::{bus_pqc_replay::open_private, bus_v4::BUS_SIGNING_ROLE};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chinwag_pqc::{
    kem::{HpkeKemSuite, KemPublicKey},
    mldsa::{MlDsa65Seed, MlDsa65Signature},
    trust::{VerifiedOfflineRoster, VerifiedRoleKey, canonical_signing_payload},
};
use iroh::EndpointId;
use rustix::fs::{AtFlags, Mode, OFlags, open, renameat, unlinkat};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

pub const LOCAL_DESCRIPTOR: &str = ".chinwag/pqc-peer-kem.v1.json";
const SCHEMA: &str = "chinwag.pqc-peer-kem.v1";
const REFUSED: &str = "pqc_peer_kem_refused";
const MAX_DESCRIPTOR_BYTES: usize = 8192;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    schema: String,
    endpoint_id: String,
    seat: String,
    kem_suite: String,
    kem_pubkey_b64u: String,
    roster_epoch: u64,
    issued_unix: u64,
    expires_unix: u64,
    signature_mldsa65_b64u: String,
}

impl Descriptor {
    fn payload(&self) -> Result<Vec<u8>> {
        canonical_signing_payload(b"chinwag-pqc-peer-kem/v1\n", self, "signature_mldsa65_b64u")
            .map_err(|_| REFUSED)
    }

    fn verify(
        &self,
        roster: &VerifiedOfflineRoster,
        peer: EndpointId,
        now: u64,
    ) -> Result<(KemPublicKey, [u8; 32])> {
        if self.schema != SCHEMA
            || self.endpoint_id != peer.to_string()
            || self.roster_epoch != roster.roster_epoch
            || now < self.issued_unix
            || now >= self.expires_unix
            || self.expires_unix > roster.expires_at_unix
        {
            return Err(REFUSED);
        }
        let signature =
            MlDsa65Signature::from_b64url(&self.signature_mldsa65_b64u).map_err(|_| REFUSED)?;
        let payload = self.payload()?;
        let signer = roster
            .active_keys_for(&self.seat, BUS_SIGNING_ROLE)
            .into_iter()
            .find(|key| {
                !roster.revoked_ids.contains(&key.key_id)
                    && self.issued_unix >= key.not_before_unix
                    && self.expires_unix <= key.not_after_unix
                    && key.pubkey.verify_raw(&payload, &signature).is_ok()
            })
            .ok_or(REFUSED)?;
        let suite = match self.kem_suite.as_str() {
            "xwing-0x647a" => HpkeKemSuite::XWing,
            "ml-kem-768" => HpkeKemSuite::MlKem768,
            _ => return Err(REFUSED),
        };
        let bytes = URL_SAFE_NO_PAD
            .decode(&self.kem_pubkey_b64u)
            .map_err(|_| REFUSED)?;
        let key = KemPublicKey::from_bytes(suite, &bytes).map_err(|_| REFUSED)?;
        Ok((key, signer.key_id))
    }
}

pub fn active_bus_signer<'a>(
    roster: &'a VerifiedOfflineRoster,
    seed: &MlDsa65Seed,
    now: u64,
) -> Result<&'a VerifiedRoleKey> {
    roster
        .get_by_key_id(&seed.verifying_key().key_id())
        .filter(|key| {
            key.role == BUS_SIGNING_ROLE
                && now >= key.not_before_unix
                && now < key.not_after_unix
                && now < roster.expires_at_unix
        })
        .ok_or("pqc_bus_signer_refused")
}

fn directory(path: &Path) -> Result<File> {
    if path.canonicalize().map_err(|_| REFUSED)? != path {
        return Err(REFUSED);
    }
    let dir = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|_| REFUSED)?,
    );
    let meta = dir.metadata().map_err(|_| REFUSED)?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(REFUSED);
    }
    Ok(dir)
}

/// Signs a descriptor for this endpoint, checks it as a receiver would, and returns its JSON.
pub fn build_signed_peer_kem_descriptor_json(
    roster: &VerifiedOfflineRoster,
    endpoint: EndpointId,
    seed: &MlDsa65Seed,
    key: &KemPublicKey,
    now: u64,
) -> Result<String> {
    let signer = active_bus_signer(roster, seed, now)?;
    let mut descriptor = Descriptor {
        schema: SCHEMA.into(),
        endpoint_id: endpoint.to_string(),
        seat: signer.seat.clone(),
        kem_suite: match key.suite() {
            HpkeKemSuite::XWing => "xwing-0x647a",
            HpkeKemSuite::MlKem768 => "ml-kem-768",
        }
        .into(),
        kem_pubkey_b64u: URL_SAFE_NO_PAD.encode(key.as_bytes()),
        roster_epoch: roster.roster_epoch,
        issued_unix: now,
        expires_unix: roster.expires_at_unix.min(signer.not_after_unix),
        signature_mldsa65_b64u: String::new(),
    };
    descriptor.signature_mldsa65_b64u = seed
        .sign_raw(&descriptor.payload()?)
        .map_err(|_| REFUSED)?
        .to_b64url();
    descriptor.verify(roster, endpoint, now)?;
    serde_json::to_string(&descriptor).map_err(|_| REFUSED)
}

/// Verifies descriptor bytes from any untrusted source. Returns the key and its `expires_unix`.
pub fn verify_peer_kem_descriptor_bytes(
    bytes: &[u8],
    roster: &VerifiedOfflineRoster,
    expected_endpoint_id: EndpointId,
    now_unix: u64,
) -> Result<(KemPublicKey, u64)> {
    verify_descriptor_and_signer(bytes, roster, expected_endpoint_id, now_unix)
        .map(|(key, expires, _)| (key, expires))
}

/// Also returns the roster key ID that signed the descriptor.
pub(crate) fn verify_descriptor_and_signer(
    bytes: &[u8],
    roster: &VerifiedOfflineRoster,
    peer: EndpointId,
    now: u64,
) -> Result<(KemPublicKey, u64, [u8; 32])> {
    if bytes.len() > MAX_DESCRIPTOR_BYTES {
        return Err(REFUSED);
    }
    let descriptor: Descriptor = serde_json::from_slice(bytes).map_err(|_| REFUSED)?;
    let (key, signer) = descriptor.verify(roster, peer, now)?;
    Ok((key, descriptor.expires_unix, signer))
}

pub fn publish_peer_kem_descriptor(
    root: &Path,
    roster: &VerifiedOfflineRoster,
    endpoint: EndpointId,
    seed: &MlDsa65Seed,
    key: &KemPublicKey,
    now: u64,
) -> Result<()> {
    let descriptor = build_signed_peer_kem_descriptor_json(roster, endpoint, seed, key, now)?;
    let path = root.join(LOCAL_DESCRIPTOR);
    let dir = directory(path.parent().ok_or(REFUSED)?)?;
    let name = path.file_name().and_then(|s| s.to_str()).ok_or(REFUSED)?;
    let _existing =
        open_private(&dir, name, OFlags::RDONLY | OFlags::NONBLOCK).map_err(|_| REFUSED)?;
    let tmp = format!(".{name}.{}", iroh::SecretKey::generate().public());
    let mut file = open_private(&dir, &tmp, OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY)
        .map_err(|_| REFUSED)?
        .ok_or(REFUSED)?;
    let result = (|| {
        file.write_all(descriptor.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .and_then(|_| file.sync_all())
            .map_err(|_| REFUSED)?;
        renameat(&dir, tmp.as_str(), &dir, name).map_err(|_| REFUSED)?;
        dir.sync_all().map_err(|_| REFUSED)
    })();
    if result.is_err() {
        let _ = unlinkat(&dir, tmp.as_str(), AtFlags::empty());
    }
    result
}

pub fn load_and_verify_peer_kem_descriptor(
    path: &Path,
    verified_roster: &VerifiedOfflineRoster,
    expected_endpoint_id: EndpointId,
    now_unix: u64,
) -> Result<KemPublicKey> {
    load_optional(path, verified_roster, expected_endpoint_id, now_unix)?
        .ok_or("pqc_peer_kem_missing")
}

/// Only ENOENT on the final name in a trusted directory means a legacy peer.
pub(crate) fn load_optional(
    path: &Path,
    roster: &VerifiedOfflineRoster,
    peer: EndpointId,
    now: u64,
) -> Result<Option<KemPublicKey>> {
    let dir = directory(path.parent().ok_or(REFUSED)?)?;
    let name = path.file_name().and_then(|s| s.to_str()).ok_or(REFUSED)?;
    let Some(file) =
        open_private(&dir, name, OFlags::RDONLY | OFlags::NONBLOCK).map_err(|_| REFUSED)?
    else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(MAX_DESCRIPTOR_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| REFUSED)?;
    verify_peer_kem_descriptor_bytes(&bytes, roster, peer, now).map(|(key, _)| Some(key))
}

/// Separate processes (including wait and send) can share the same K1. Reserve a dense
/// sequence under flock so concurrent exchanges can arrive out of order in the 128-slot window.
pub fn reserve_sequence(root: &Path, signer: &MlDsa65Seed, peer: EndpointId) -> Result<u64> {
    use crate::bus_identity::BusDirectory;
    use rustix::fs::{FlockOperation, flock};
    use std::os::unix::fs::FileExt;
    const FAILURE: &str = "pqc_sequence_unavailable";
    let dir = BusDirectory::open(root).map_err(|_| FAILURE)?;
    let name = format!(
        "pqc-seq-{}-{peer}",
        hex::encode(signer.verifying_key().key_id())
    );
    let file = open_private(
        &dir,
        &name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK,
    )?
    .ok_or(FAILURE)?;
    flock(&file, FlockOperation::LockExclusive).map_err(|_| FAILURE)?;
    let next = match file.metadata().map_err(|_| FAILURE)?.len() {
        0 => 1,
        8 => {
            let mut bytes = [0; 8];
            file.read_exact_at(&mut bytes, 0).map_err(|_| FAILURE)?;
            u64::from_be_bytes(bytes).checked_add(1).ok_or(FAILURE)?
        }
        _ => return Err(FAILURE),
    };
    file.write_all_at(&next.to_be_bytes(), 0)
        .and_then(|_| file.sync_all())
        .map_err(|_| FAILURE)?;
    dir.sync().map_err(|_| FAILURE)?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequences_are_independent_per_origin_and_endpoint_and_survive_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let a = MlDsa65Seed::generate().unwrap();
        let b = MlDsa65Seed::generate().unwrap();
        let peer = iroh::SecretKey::generate().public();
        assert_eq!(reserve_sequence(&root, &a, peer), Ok(1));
        assert_eq!(reserve_sequence(&root, &b, peer), Ok(1));
        assert_eq!(
            reserve_sequence(&root, &a, iroh::SecretKey::generate().public()),
            Ok(1)
        );
        let mut numbers = std::thread::scope(|scope| {
            let workers = (0..4)
                .map(|_| scope.spawn(|| reserve_sequence(&root, &a, peer).unwrap()))
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .collect::<Vec<_>>()
        });
        numbers.sort_unstable();
        assert_eq!(numbers, [2, 3, 4, 5]);
    }
}
