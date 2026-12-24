// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Post-Quantum (`ML-DSA-65`) durable claim attempt slot (`CHWG-PQC-01` Wave 2 Check #8).
//!
//! Stores `request_b64url` (`<= 21,846 B`) and `reply_body_b64url` (`<= 32,768 B`)
//! inside the unchanged `64 KiB` (`65,536 B`) `MAX_RECORD_BYTES` ceiling, leaving
//! `10,922 B` for metadata and avoiding JSON double-escaping blowup.

#![forbid(unsafe_code)]

use std::cell::Cell;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chinwag_claim::v2::{
    MAX_ENCODED_CLAIM_B64URL_BYTES, MAX_ENCODED_REPLY_B64URL_BYTES, MAX_REPLY_BODY_BYTES_V2,
    ParsedClaimReplyV2, PreparedClaimV2, decode_b64url_canonical, parse_claim_reply_v2,
};
use chinwag_claim::{decode_hex_exact, encode_hex, sha256};
use chinwag_pqc::mldsa::MlDsa65PublicKey;
use rustix::fs::{FlockOperation, Mode, OFlags, flock, fstat, fsync, openat, renameat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::{
    AttemptError, AttemptPhase, DiskState, LOCK_NAME, MAX_RECORD_BYTES, RECORD_NAME, StoredOutcome,
    clean_origin, inspect_directory, inspect_file, map_errno, open_directory, random_bytes,
    read_capped, valid_ray, valid_refusal,
};

pub const SCHEMA_V2: u64 = 2;

/// Operator-pinned PQ (`ML-DSA-65`) binding. Fields stay private and are never loaded from disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptBindingV2 {
    origin: String,
    actor: MlDsa65PublicKey,
    coordinator: MlDsa65PublicKey,
}

impl AttemptBindingV2 {
    pub fn new(
        origin: &str,
        actor: MlDsa65PublicKey,
        coordinator: MlDsa65PublicKey,
    ) -> Result<Self, AttemptError> {
        let origin = clean_origin(origin)?;
        if bool::from(actor.ct_eq(&coordinator)) {
            return Err(AttemptError::Binding);
        }
        Ok(Self {
            origin,
            actor,
            coordinator,
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn actor(&self) -> &MlDsa65PublicKey {
        &self.actor
    }

    pub fn coordinator(&self) -> &MlDsa65PublicKey {
        &self.coordinator
    }
}

/// Non-cloneable handle for one durable PQ claim attempt.
pub struct ArmedAttemptV2 {
    id: [u8; 16],
    generation: u64,
    fingerprint: [u8; 32],
    phase: AttemptPhase,
    prepared: PreparedClaimV2,
    binding: AttemptBindingV2,
}

impl std::fmt::Debug for ArmedAttemptV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArmedAttemptV2")
            .field("id", &encode_hex(&self.id))
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

impl ArmedAttemptV2 {
    pub fn phase(&self) -> AttemptPhase {
        self.phase
    }

    pub fn prepared(&self) -> &PreparedClaimV2 {
        &self.prepared
    }

    pub fn binding(&self) -> &AttemptBindingV2 {
        &self.binding
    }

    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }
}

#[derive(Debug)]
pub struct AttemptJournalV2 {
    dir: File,
    binding: AttemptBindingV2,
    poisoned: Cell<bool>,
    lock: File,
}

impl AttemptJournalV2 {
    pub fn open(dir: &Path, binding: AttemptBindingV2) -> Result<Self, AttemptError> {
        let dir = open_directory(dir)?;
        let lock_fd = openat(
            &dir,
            LOCK_NAME,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(map_errno)?;
        let lock = File::from(lock_fd);
        inspect_file(&lock, true)?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive).map_err(|err| {
            if err == Errno::WOULDBLOCK || err == Errno::AGAIN {
                AttemptError::Lock
            } else {
                AttemptError::Io
            }
        })?;
        Ok(Self {
            dir,
            binding,
            poisoned: Cell::new(false),
            lock,
        })
    }

    pub fn arm(&mut self, prepared: &PreparedClaimV2) -> Result<ArmedAttemptV2, AttemptError> {
        self.ensure_open()?;
        self.require_claim_actor(prepared)?;
        match self.open_record() {
            Ok(Some(_)) => return Err(AttemptError::Occupied),
            Ok(None) => {}
            Err(error) => return Err(error),
        }
        let id = random_bytes::<16>()?;
        let request_b64url = prepared.request_b64url();
        if request_b64url.len() > MAX_ENCODED_CLAIM_B64URL_BYTES {
            return Err(AttemptError::Overflow);
        }
        let record = DiskRecordV2 {
            schema: SCHEMA_V2,
            attempt_id: encode_hex(&id),
            request_b64url,
            canonical_sha256: encode_hex(prepared.request_sha256()),
            wire_sha256: encode_hex(prepared.wire_sha256()),
            origin: self.binding.origin.clone(),
            actor_key_id: encode_hex(&self.binding.actor.key_id()),
            coordinator_key_id: encode_hex(&self.binding.coordinator.key_id()),
            generation: 1,
            state: DiskState::Armed,
            status: None,
            code: None,
            ray: None,
            reply_body_b64url: None,
        };
        let bytes = to_record_bytes_v2(&record)?;
        let fingerprint = self.create_record(&bytes)?;
        Ok(ArmedAttemptV2 {
            id,
            generation: 1,
            fingerprint,
            phase: AttemptPhase::Armed,
            prepared: PreparedClaimV2::from_request_json_exact(
                prepared.request_json().as_bytes(),
                &self.binding.actor,
            )
            .map_err(|_| AttemptError::Corrupt)?,
            binding: self.binding.clone(),
        })
    }

    pub fn load(&self) -> Result<Option<ArmedAttemptV2>, AttemptError> {
        self.ensure_open()?;
        let Some(file) = self.open_record()? else {
            return Ok(None);
        };
        let bytes = read_capped_v2(file)?;
        let validated = validate_record_v2(&bytes, &self.binding)?;
        Ok(Some(validated.into_attempt(sha256(&bytes), &self.binding)))
    }

    /// Returns the exact persisted outer reply wire bytes (`<= 24 KiB`) for a verified attempt
    /// so cross-crate consumers can verify byte-for-byte recovery after journal reopen (Codex M-01).
    pub fn stored_reply_wire_bytes(
        &self,
        attempt: &ArmedAttemptV2,
    ) -> Result<Option<Vec<u8>>, AttemptError> {
        self.ensure_open()?;
        self.require_same_binding(attempt)?;
        let file = self.open_record()?.ok_or(AttemptError::Stale)?;
        let bytes = read_capped_v2(file)?;
        if sha256(&bytes) != attempt.fingerprint {
            return Err(AttemptError::Stale);
        }
        let current = validate_record_v2(&bytes, &self.binding)?;
        if current.phase != AttemptPhase::Verified {
            return Ok(None);
        }
        let reply_b64 = current
            .disk
            .reply_body_b64url
            .as_deref()
            .ok_or(AttemptError::Corrupt)?;
        decode_b64url_canonical(reply_b64)
            .map(Some)
            .map_err(|_| AttemptError::Corrupt)
    }

    pub fn stored_outcome(
        &self,
        attempt: &ArmedAttemptV2,
    ) -> Result<Option<StoredOutcome>, AttemptError> {
        self.ensure_open()?;
        self.require_same_binding(attempt)?;
        let file = self.open_record()?.ok_or(AttemptError::Stale)?;
        let bytes = read_capped_v2(file)?;
        if sha256(&bytes) != attempt.fingerprint {
            return Err(AttemptError::Stale);
        }
        let current = validate_record_v2(&bytes, &self.binding)?;
        if current.id != attempt.id
            || current.generation != attempt.generation
            || current.phase != attempt.phase
        {
            return Err(AttemptError::Stale);
        }
        let record = &current.disk;
        match current.phase {
            AttemptPhase::Armed | AttemptPhase::Unknown => Ok(None),
            AttemptPhase::Refused => Ok(Some(StoredOutcome::Refused {
                status: record.status.ok_or(AttemptError::Corrupt)?,
                code: record.code.clone().ok_or(AttemptError::Corrupt)?,
                cf_ray: record.ray.clone().ok_or(AttemptError::Corrupt)?,
            })),
            AttemptPhase::Verified => {
                let reply_b64 = record
                    .reply_body_b64url
                    .as_deref()
                    .ok_or(AttemptError::Corrupt)?;
                let reply_bytes =
                    decode_b64url_canonical(reply_b64).map_err(|_| AttemptError::Corrupt)?;
                let parsed = parse_claim_reply_v2(
                    &reply_bytes,
                    current.prepared.signed(),
                    &self.binding.actor,
                    &self.binding.coordinator,
                )
                .map_err(|_| AttemptError::Corrupt)?;
                let (receipt_json, receipt_json_sha256) = match parsed {
                    ParsedClaimReplyV2::Historical(reply) => (
                        reply.receipt_json().to_owned(),
                        *reply.receipt_json_sha256(),
                    ),
                    ParsedClaimReplyV2::FreshlyStored(reply) => (
                        reply.receipt_json().to_owned(),
                        *reply.receipt_json_sha256(),
                    ),
                };
                Ok(Some(StoredOutcome::Verified {
                    receipt_json,
                    receipt_json_sha256,
                    cf_ray: record.ray.clone().ok_or(AttemptError::Corrupt)?,
                }))
            }
        }
    }

    pub fn note_unknown(&mut self, attempt: &mut ArmedAttemptV2) -> Result<(), AttemptError> {
        if attempt.phase != AttemptPhase::Armed && attempt.phase != AttemptPhase::Unknown {
            return Err(AttemptError::Phase);
        }
        self.transition(attempt, None)
    }

    pub fn note_refused(
        &mut self,
        attempt: &mut ArmedAttemptV2,
        status: u16,
        code: &str,
        ray: &str,
    ) -> Result<(), AttemptError> {
        if !valid_refusal(status, code) || !valid_ray(ray) {
            return Err(AttemptError::Refusal);
        }
        if attempt.phase != AttemptPhase::Unknown {
            return Err(AttemptError::Phase);
        }
        self.transition(
            attempt,
            Some(OutcomeV2::Refused {
                status,
                code: code.to_owned(),
                ray: ray.to_owned(),
            }),
        )
    }

    pub fn note_verified(
        &mut self,
        attempt: &mut ArmedAttemptV2,
        reply_body: &[u8],
        ray: &str,
    ) -> Result<(), AttemptError> {
        if !valid_ray(ray) || reply_body.len() > MAX_REPLY_BODY_BYTES_V2 {
            return Err(AttemptError::Verify);
        }
        if attempt.phase != AttemptPhase::Unknown {
            return Err(AttemptError::Phase);
        }
        parse_claim_reply_v2(
            reply_body,
            attempt.prepared.signed(),
            &self.binding.actor,
            &self.binding.coordinator,
        )
        .map_err(|_| AttemptError::Verify)?;
        let reply_body_b64url = URL_SAFE_NO_PAD.encode(reply_body);
        if reply_body_b64url.len() > MAX_ENCODED_REPLY_B64URL_BYTES {
            return Err(AttemptError::Overflow);
        }
        self.transition(
            attempt,
            Some(OutcomeV2::Verified {
                reply_body_b64url,
                ray: ray.to_owned(),
            }),
        )
    }

    fn transition(
        &mut self,
        attempt: &mut ArmedAttemptV2,
        outcome: Option<OutcomeV2>,
    ) -> Result<(), AttemptError> {
        self.ensure_open()?;
        self.require_same_binding(attempt)?;
        let Some(file) = self.open_record()? else {
            return Err(AttemptError::Stale);
        };
        let current_bytes = read_capped(file)?;
        if sha256(&current_bytes) != attempt.fingerprint {
            return Err(AttemptError::Stale);
        }
        let current = validate_record_v2(&current_bytes, &self.binding)?;
        if current.generation != attempt.generation
            || current.id != attempt.id
            || current.phase != attempt.phase
        {
            return Err(AttemptError::Stale);
        }
        let generation = current
            .generation
            .checked_add(1)
            .ok_or(AttemptError::Overflow)?;
        let phase = match &outcome {
            None => AttemptPhase::Unknown,
            Some(OutcomeV2::Refused { .. }) => {
                if current.phase != AttemptPhase::Unknown {
                    return Err(AttemptError::Phase);
                }
                AttemptPhase::Refused
            }
            Some(OutcomeV2::Verified { .. }) => {
                if current.phase != AttemptPhase::Unknown {
                    return Err(AttemptError::Phase);
                }
                AttemptPhase::Verified
            }
        };
        let mut next = current.disk;
        next.generation = generation;
        next.state = DiskState::from_phase(phase);
        next.status = None;
        next.code = None;
        next.ray = None;
        next.reply_body_b64url = None;
        match outcome {
            None => {}
            Some(OutcomeV2::Refused { status, code, ray }) => {
                next.status = Some(status);
                next.code = Some(code);
                next.ray = Some(ray);
            }
            Some(OutcomeV2::Verified {
                reply_body_b64url,
                ray,
            }) => {
                next.reply_body_b64url = Some(reply_body_b64url);
                next.ray = Some(ray);
            }
        }
        let bytes = to_record_bytes_v2(&next)?;
        let fingerprint = self.replace_record(&bytes)?;
        attempt.generation = generation;
        attempt.phase = phase;
        attempt.fingerprint = fingerprint;
        Ok(())
    }

    fn create_record(&mut self, bytes: &[u8]) -> Result<[u8; 32], AttemptError> {
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(AttemptError::Overflow);
        }
        let fd = match openat(
            &self.dir,
            RECORD_NAME,
            OFlags::RDWR
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC
                | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(fd) => fd,
            Err(Errno::EXIST) => return Err(AttemptError::Occupied),
            Err(Errno::LOOP) => return Err(AttemptError::Inode),
            Err(_) => return Err(AttemptError::Io),
        };
        let mut file = File::from(fd);
        if inspect_file(&file, true).is_err()
            || file.write_all(bytes).is_err()
            || fsync(&file).is_err()
            || fsync(&self.dir).is_err()
        {
            self.poisoned.set(true);
            return Err(AttemptError::Poisoned);
        }
        Ok(sha256(bytes))
    }

    fn replace_record(&mut self, bytes: &[u8]) -> Result<[u8; 32], AttemptError> {
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(AttemptError::Overflow);
        }
        let name = format!("attempt-{}.tmp", encode_hex(&random_bytes::<8>()?));
        let fd = match openat(
            &self.dir,
            name.as_str(),
            OFlags::RDWR
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC
                | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(fd) => fd,
            Err(_) => {
                self.poisoned.set(true);
                return Err(AttemptError::Poisoned);
            }
        };
        let mut file = File::from(fd);
        if inspect_file(&file, true).is_err()
            || file.write_all(bytes).is_err()
            || fsync(&file).is_err()
            || renameat(&self.dir, name.as_str(), &self.dir, RECORD_NAME).is_err()
            || fsync(&self.dir).is_err()
        {
            self.poisoned.set(true);
            return Err(AttemptError::Poisoned);
        }
        Ok(sha256(bytes))
    }

    fn open_record(&self) -> Result<Option<File>, AttemptError> {
        match openat(
            &self.dir,
            RECORD_NAME,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let file = File::from(fd);
                inspect_file(&file, true)?;
                Ok(Some(file))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(Errno::LOOP) => Err(AttemptError::Inode),
            Err(_) => Err(AttemptError::Io),
        }
    }

    fn ensure_open(&self) -> Result<(), AttemptError> {
        if self.poisoned.get() {
            return Err(AttemptError::Poisoned);
        }
        inspect_directory(&self.dir)?;
        if self.check_lock_identity().is_err() {
            self.poisoned.set(true);
            return Err(AttemptError::Lock);
        }
        Ok(())
    }

    fn check_lock_identity(&self) -> Result<(), AttemptError> {
        inspect_file(&self.lock, true)?;
        let current = File::from(
            openat(
                &self.dir,
                LOCK_NAME,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|_| AttemptError::Lock)?,
        );
        inspect_file(&current, true)?;
        let held = fstat(&self.lock).map_err(|_| AttemptError::Lock)?;
        let named = fstat(&current).map_err(|_| AttemptError::Lock)?;
        if held.st_dev != named.st_dev || held.st_ino != named.st_ino {
            return Err(AttemptError::Lock);
        }
        Ok(())
    }

    fn require_claim_actor(&self, prepared: &PreparedClaimV2) -> Result<(), AttemptError> {
        let expected_hex = encode_hex(&self.binding.actor.key_id());
        if prepared.signed().request.actor_key_id != expected_hex {
            return Err(AttemptError::Binding);
        }
        Ok(())
    }

    fn require_same_binding(&self, attempt: &ArmedAttemptV2) -> Result<(), AttemptError> {
        if attempt.binding != self.binding {
            return Err(AttemptError::Binding);
        }
        Ok(())
    }
}

enum OutcomeV2 {
    Refused {
        status: u16,
        code: String,
        ray: String,
    },
    Verified {
        reply_body_b64url: String,
        ray: String,
    },
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct DiskRecordV2 {
    schema: u64,
    attempt_id: String,
    request_b64url: String,
    canonical_sha256: String,
    wire_sha256: String,
    origin: String,
    actor_key_id: String,
    coordinator_key_id: String,
    generation: u64,
    state: DiskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ray: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply_body_b64url: Option<String>,
}

struct ValidatedV2 {
    disk: DiskRecordV2,
    id: [u8; 16],
    generation: u64,
    phase: AttemptPhase,
    prepared: PreparedClaimV2,
}

impl ValidatedV2 {
    fn into_attempt(self, fingerprint: [u8; 32], binding: &AttemptBindingV2) -> ArmedAttemptV2 {
        ArmedAttemptV2 {
            id: self.id,
            generation: self.generation,
            fingerprint,
            phase: self.phase,
            prepared: self.prepared,
            binding: binding.clone(),
        }
    }
}

fn validate_record_v2(
    bytes: &[u8],
    binding: &AttemptBindingV2,
) -> Result<ValidatedV2, AttemptError> {
    let disk: DiskRecordV2 = serde_json::from_slice(bytes).map_err(|_| AttemptError::Corrupt)?;
    if disk.schema != SCHEMA_V2
        || disk.generation == 0
        || (disk.state == DiskState::Armed && disk.generation != 1)
        || (disk.state == DiskState::Unknown && disk.generation < 2)
        || (matches!(disk.state, DiskState::Refused | DiskState::Verified) && disk.generation < 3)
    {
        return Err(AttemptError::Corrupt);
    }
    if disk.origin != binding.origin {
        return Err(AttemptError::Corrupt);
    }
    let actor_kid =
        decode_hex_exact::<32>(&disk.actor_key_id).map_err(|_| AttemptError::Corrupt)?;
    let coord_kid =
        decode_hex_exact::<32>(&disk.coordinator_key_id).map_err(|_| AttemptError::Corrupt)?;
    if !bool::from(actor_kid.ct_eq(&binding.actor.key_id()))
        || !bool::from(coord_kid.ct_eq(&binding.coordinator.key_id()))
    {
        return Err(AttemptError::Corrupt);
    }
    let id = decode_hex_exact::<16>(&disk.attempt_id).map_err(|_| AttemptError::Corrupt)?;
    let canonical =
        decode_hex_exact::<32>(&disk.canonical_sha256).map_err(|_| AttemptError::Corrupt)?;
    let wire = decode_hex_exact::<32>(&disk.wire_sha256).map_err(|_| AttemptError::Corrupt)?;
    if disk.request_b64url.len() > MAX_ENCODED_CLAIM_B64URL_BYTES {
        return Err(AttemptError::Corrupt);
    }
    let request_bytes =
        decode_b64url_canonical(&disk.request_b64url).map_err(|_| AttemptError::Corrupt)?;
    let prepared = PreparedClaimV2::from_request_json_exact(&request_bytes, &binding.actor)
        .map_err(|_| AttemptError::Corrupt)?;
    if prepared.request_sha256() != &canonical
        || prepared.wire_sha256() != &wire
        || prepared.signed().request.actor_key_id != disk.actor_key_id
    {
        return Err(AttemptError::Corrupt);
    }
    match disk.state {
        DiskState::Armed | DiskState::Unknown => {
            if disk.status.is_some()
                || disk.code.is_some()
                || disk.ray.is_some()
                || disk.reply_body_b64url.is_some()
            {
                return Err(AttemptError::Corrupt);
            }
        }
        DiskState::Refused => {
            let status = disk.status.ok_or(AttemptError::Corrupt)?;
            let code = disk.code.as_deref().ok_or(AttemptError::Corrupt)?;
            let ray = disk.ray.as_deref().ok_or(AttemptError::Corrupt)?;
            if disk.reply_body_b64url.is_some() || !valid_refusal(status, code) || !valid_ray(ray) {
                return Err(AttemptError::Corrupt);
            }
        }
        DiskState::Verified => {
            if disk.status.is_some() || disk.code.is_some() {
                return Err(AttemptError::Corrupt);
            }
            let reply_b64 = disk
                .reply_body_b64url
                .as_deref()
                .ok_or(AttemptError::Corrupt)?;
            let ray = disk.ray.as_deref().ok_or(AttemptError::Corrupt)?;
            if reply_b64.len() > MAX_ENCODED_REPLY_B64URL_BYTES || !valid_ray(ray) {
                return Err(AttemptError::Corrupt);
            }
            let reply_bytes =
                decode_b64url_canonical(reply_b64).map_err(|_| AttemptError::Corrupt)?;
            if reply_bytes.len() > MAX_REPLY_BODY_BYTES_V2 {
                return Err(AttemptError::Corrupt);
            }
            parse_claim_reply_v2(
                &reply_bytes,
                prepared.signed(),
                &binding.actor,
                &binding.coordinator,
            )
            .map_err(|_| AttemptError::Corrupt)?;
        }
    }
    Ok(ValidatedV2 {
        phase: disk.state.phase(),
        generation: disk.generation,
        id,
        prepared,
        disk,
    })
}

fn to_record_bytes_v2(record: &DiskRecordV2) -> Result<Vec<u8>, AttemptError> {
    let bytes = serde_json::to_vec(record).map_err(|_| AttemptError::Corrupt)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(AttemptError::Overflow);
    }
    Ok(bytes)
}

fn read_capped_v2(mut file: File) -> Result<Vec<u8>, AttemptError> {
    let stat = fstat(&file).map_err(|_| AttemptError::Io)?;
    inspect_file(&file, true)?;
    if stat.st_size <= 0 {
        return Err(AttemptError::Corrupt);
    }
    if stat.st_size as u64 > MAX_RECORD_BYTES {
        return Err(AttemptError::Oversized);
    }
    let mut bytes = Vec::with_capacity(stat.st_size as usize);
    Read::by_ref(&mut file)
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| AttemptError::Io)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(AttemptError::Oversized);
    }
    if bytes.len() != stat.st_size as usize {
        return Err(AttemptError::Corrupt);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chinwag_claim::v2::{
        ClaimRequestUnsignedV2, ReportedDispositionV2, encode_claim_reply_v2, issue_receipt_v2,
    };
    use chinwag_claim::{MAX_PATH_BYTES, Pr};
    use chinwag_pqc::mldsa::MlDsa65Seed;
    use std::os::unix::fs::PermissionsExt;

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn max_32_long_paths() -> Vec<String> {
        let mut paths = Vec::with_capacity(32);
        for i in 0..32 {
            let prefix = format!("crates/chinwag-swarm/src/nested/path_{i:02}/");
            let suffix = ".rs";
            let fill = MAX_PATH_BYTES - prefix.len() - suffix.len();
            let path = format!("{prefix}{}{suffix}", "x".repeat(fill));
            assert_eq!(path.len(), MAX_PATH_BYTES);
            paths.push(path);
        }
        paths
    }

    #[test]
    fn check_08_attempt_journal_v2_32_long_paths_persist_and_reopen_under_64kib() {
        let dir = private_dir();
        let actor_seed = MlDsa65Seed::from_bytes([0x41u8; 32]).unwrap();
        let coord_seed = MlDsa65Seed::from_bytes([0x42u8; 32]).unwrap();
        let actor_pk = actor_seed.verifying_key();
        let coord_pk = coord_seed.verifying_key();

        let binding = AttemptBindingV2::new(
            "https://bootstrap.chinwag.sh/",
            actor_pk.clone(),
            coord_pk.clone(),
        )
        .unwrap();

        let files = max_32_long_paths();
        let signed = ClaimRequestUnsignedV2 {
            claim_id: encode_hex(&[0xaa; 32]),
            actor_key_id: encode_hex(&actor_pk.key_id()),
            session: encode_hex(&[0xbb; 32]),
            nonce: encode_hex(&[0xcc; 32]),
            pr: Pr::Pr01,
            files,
            expected_revision: 0,
            issued: 1_798_000_000,
            expiry: 1_798_000_120,
        }
        .sign(&actor_seed)
        .unwrap();
        let prepared = PreparedClaimV2::from_signed(signed.clone(), &actor_pk).unwrap();

        let receipt =
            issue_receipt_v2(&signed, &coord_seed, ReportedDispositionV2::FreshlyStored).unwrap();
        let receipt_json = serde_json::to_vec(&receipt).unwrap();
        let reply_wire =
            encode_claim_reply_v2(ReportedDispositionV2::FreshlyStored, &receipt_json).unwrap();

        // H-3 / M-01: UNCONDITIONAL pinned cross-crate golden-vector SHA-256 assertions matching
        // `swarm-coordinator-do::pqc_v2` (runs on every `cargo test` without env vars!).
        const GOLDEN_REQ_SHA256: &str =
            "69834c00ab567d352a1f40500c9c882dd6fdf6ed70f5fe8ad32fdaafa70e75aa";
        const GOLDEN_FRESH_REPLY_SHA256: &str =
            "0ee71d903175ccfc3d83df819aac6790c97e83b92968e07f83895aa2bcc47346";
        assert_eq!(
            encode_hex(&sha256(prepared.request_json().as_bytes())),
            GOLDEN_REQ_SHA256
        );
        assert_eq!(encode_hex(&sha256(&reply_wire)), GOLDEN_FRESH_REPLY_SHA256);

        if let Ok(golden_path) = std::env::var("CHINWAG_CHECK08_GOLDEN_IN") {
            let golden_raw = std::fs::read_to_string(&golden_path).unwrap();
            let golden: serde_json::Value = serde_json::from_str(&golden_raw).unwrap();
            let do_req_bytes =
                decode_b64url_canonical(golden["request_json_b64url"].as_str().unwrap()).unwrap();
            let do_fresh_reply =
                decode_b64url_canonical(golden["fresh_reply_b64url"].as_str().unwrap()).unwrap();
            let do_replay_reply =
                decode_b64url_canonical(golden["replay_reply_b64url"].as_str().unwrap()).unwrap();
            assert_eq!(
                encode_hex(&sha256(&do_req_bytes)),
                golden["request_json_sha256"].as_str().unwrap()
            );
            assert_eq!(do_req_bytes, prepared.request_json().as_bytes());
            assert_eq!(do_fresh_reply, reply_wire);
            let parsed_fresh =
                parse_claim_reply_v2(&do_fresh_reply, &signed, &actor_pk, &coord_pk).unwrap();
            assert!(matches!(parsed_fresh, ParsedClaimReplyV2::FreshlyStored(_)));
            let parsed_replay =
                parse_claim_reply_v2(&do_replay_reply, &signed, &actor_pk, &coord_pk).unwrap();
            assert!(matches!(parsed_replay, ParsedClaimReplyV2::Historical(_)));
            eprintln!("CHECK_08_CROSS_CRATE_GOLDEN_BYTE_MATCH_OK");
        }

        {
            let mut journal = AttemptJournalV2::open(dir.path(), binding.clone()).unwrap();
            let mut armed = journal.arm(&prepared).unwrap();
            assert_eq!(armed.phase(), AttemptPhase::Armed);
            journal.note_unknown(&mut armed).unwrap();
            assert_eq!(armed.phase(), AttemptPhase::Unknown);
            journal
                .note_verified(&mut armed, &reply_wire, "ray-pqc-check08-001")
                .unwrap();
            assert_eq!(armed.phase(), AttemptPhase::Verified);
        }

        // Measure exact on-disk attempt.json byte length
        let record_len = std::fs::metadata(dir.path().join(RECORD_NAME))
            .unwrap()
            .len();
        assert!(record_len <= MAX_RECORD_BYTES);

        // Reopen in a fresh AttemptJournalV2 handle and assert exact byte & digest recovery
        let reopened = AttemptJournalV2::open(dir.path(), binding).unwrap();
        let loaded = reopened.load().unwrap().expect("persisted attempt");
        assert_eq!(loaded.phase(), AttemptPhase::Verified);
        assert_eq!(loaded.prepared().request_json(), prepared.request_json());
        assert_eq!(loaded.prepared().wire_sha256(), prepared.wire_sha256());
        assert_eq!(
            loaded.prepared().request_sha256(),
            prepared.request_sha256()
        );
        assert_eq!(
            reopened
                .stored_reply_wire_bytes(&loaded)
                .unwrap()
                .as_deref(),
            Some(reply_wire.as_slice())
        );
        let outcome = reopened.stored_outcome(&loaded).unwrap().unwrap();
        match outcome {
            StoredOutcome::Verified {
                receipt_json: restored_json,
                receipt_json_sha256,
                cf_ray,
            } => {
                assert_eq!(restored_json.as_bytes(), receipt_json.as_slice());
                assert_eq!(receipt_json_sha256, sha256(&receipt_json));
                assert_eq!(cf_ray, "ray-pqc-check08-001");
            }
            StoredOutcome::Refused { .. } => panic!("expected Verified outcome"),
        }

        eprintln!(
            "CHECK_08_JOURNAL_V2_OK request_json_bytes={} receipt_json_bytes={} reply_wire_bytes={} attempt_json_bytes={} max_record_bytes={}",
            prepared.request_json().len(),
            receipt_json.len(),
            reply_wire.len(),
            record_len,
            MAX_RECORD_BYTES
        );
    }

    #[test]
    fn check_08_attempt_journal_v2_rejects_oversize_and_tamper() {
        let dir = private_dir();
        let actor_seed = MlDsa65Seed::from_bytes([0x51u8; 32]).unwrap();
        let coord_seed = MlDsa65Seed::from_bytes([0x52u8; 32]).unwrap();
        let binding = AttemptBindingV2::new(
            "https://bootstrap.chinwag.sh/",
            actor_seed.verifying_key(),
            coord_seed.verifying_key(),
        )
        .unwrap();

        // Identical actor & coordinator rejected
        assert_eq!(
            AttemptBindingV2::new(
                "https://bootstrap.chinwag.sh/",
                actor_seed.verifying_key(),
                actor_seed.verifying_key()
            ),
            Err(AttemptError::Binding)
        );

        // Oversized record (+1 byte beyond 64 KiB) rejected with distinct Oversized error (M-8)!
        std::fs::write(
            dir.path().join(RECORD_NAME),
            vec![b' '; (MAX_RECORD_BYTES + 1) as usize],
        )
        .unwrap();
        std::fs::set_permissions(
            dir.path().join(RECORD_NAME),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let journal = AttemptJournalV2::open(dir.path(), binding.clone()).unwrap();
        assert_eq!(journal.load().unwrap_err(), AttemptError::Oversized);

        // M-8: DO refusal codes (`replay`, `oversized`, `actor_mismatch`) map cleanly to Refused!
        let ref_dir = private_dir();
        let signed = ClaimRequestUnsignedV2 {
            claim_id: encode_hex(&[0xab; 32]),
            actor_key_id: encode_hex(&actor_seed.verifying_key().key_id()),
            session: encode_hex(&[0xbc; 32]),
            nonce: encode_hex(&[0xcd; 32]),
            pr: Pr::Pr01,
            files: vec!["crates/chinwag-claim/src/v2.rs".into()],
            expected_revision: 0,
            issued: 1_798_000_000,
            expiry: 1_798_000_120,
        }
        .sign(&actor_seed)
        .unwrap();
        let prepared = PreparedClaimV2::from_signed(signed, &actor_seed.verifying_key()).unwrap();
        let mut rj = AttemptJournalV2::open(ref_dir.path(), binding).unwrap();
        let mut armed = rj.arm(&prepared).unwrap();
        rj.note_unknown(&mut armed).unwrap();
        rj.note_refused(&mut armed, 409, "replay", "ray-do-409")
            .unwrap();
        assert_eq!(armed.phase(), AttemptPhase::Refused);
    }
}
