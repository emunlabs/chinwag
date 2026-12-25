//! Native, local-only durable wait control. This module never calls an LLM.
#![forbid(unsafe_code)]
use crate::{
    bus_v4::{BusV4Policy, PqcTrust},
    bus_wait_core::{Cursor, DeliveryState},
    bus_wait_grant::{Enrollment, HostGrant, WaitTrust, owner_payload},
    bus_wait_journal::{anchored_snapshot_checked, snapshot},
    bus_wait_message::{decode, hash},
    bus_wait_store::{PrivateStore, Witness, random_token, read_private_path},
};
use chinwag_pqc::trust::{
    ENROLLMENT_V4_SCHEMA, HostAuthorityV2, WaitReconciliationV2, canonical_signing_payload,
};
use iroh::{EndpointId, Signature};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
type Result<T> = std::result::Result<T, String>;
type Flags = BTreeMap<String, String>;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn required<'a>(f: &'a Flags, k: &str) -> Result<&'a str> {
    f.get(k)
        .map(String::as_str)
        .ok_or_else(|| format!("MISSING_{k}"))
}
fn parse(args: &[String]) -> Result<Flags> {
    let mut flags = Flags::new();
    let mut i = 0;
    while i < args.len() {
        let key = &args[i];
        if matches!(key.as_str(), "--handoff-token" | "--token") {
            return Err("INSECURE_TOKEN_ARGV_FORBIDDEN".into());
        }
        let boolean = matches!(
            key.as_str(),
            "--current-tail" | "--json" | "--handoff-token-stdin"
        );
        if !matches!(
            key.as_str(),
            "--repo"
                | "--for"
                | "--grant-file"
                | "--current-tail"
                | "--json"
                | "--since-seq"
                | "--since-id"
                | "--timeout-secs"
                | "--delivery-id"
                | "--admission-request-id"
                | "--msg-id"
                | "--digest-sha256"
                | "--handoff-token-file"
                | "--handoff-token-stdin"
                | "--state"
                | "--admission-id"
                | "--turn-id"
                | "--owner-proof-file"
        ) {
            return Err("UNKNOWN_WAIT_FLAG".into());
        }
        let value = if boolean {
            "true".into()
        } else {
            i += 1;
            args.get(i)
                .filter(|v| !v.starts_with("--"))
                .ok_or("MISSING_FLAG_VALUE")?
                .clone()
        };
        if flags.insert(key.clone(), value).is_some() {
            return Err("DUPLICATE_WAIT_FLAG".into());
        }
        i += 1;
    }
    Ok(flags)
}
/// Walk every component with descriptor-relative NOFOLLOW; trust never comes
/// from the candidate checkout or a public key supplied on the bus/argv.
fn owner_public() -> Result<EndpointId> {
    use rustix::fs::{Mode, OFlags, open, openat};
    let home = std::env::var_os("HOME").ok_or("OWNER_HOME_MISSING")?;
    let path = PathBuf::from(home).join(".chinwag/signing/owner_ed25519.pub");
    if !path.is_absolute() {
        return Err("UNSAFE_OWNER_KEY".into());
    }
    let mut directory = File::from(
        open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| "OWNER_KEY_UNAVAILABLE")?,
    );
    let components = path.components().collect::<Vec<_>>();
    for c in components.iter().skip(1).take(components.len() - 2) {
        let std::path::Component::Normal(name) = c else {
            return Err("UNSAFE_OWNER_KEY".into());
        };
        directory = File::from(
            openat(
                &directory,
                *name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| "UNSAFE_OWNER_KEY")?,
        );
        let m = directory.metadata().map_err(|_| "OWNER_KEY_METADATA")?;
        if m.mode() & 0o7022 != 0
            || !matches!(m.uid(), 0) && m.uid() != rustix::process::geteuid().as_raw()
        {
            return Err("UNSAFE_OWNER_KEY".into());
        }
    }
    let mut file = File::from(
        openat(
            &directory,
            "owner_ed25519.pub",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| "OWNER_KEY_UNAVAILABLE")?,
    );
    let m = file.metadata().map_err(|_| "OWNER_KEY_METADATA")?;
    if !m.is_file()
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.nlink() != 1
        || m.mode() & 0o7022 != 0
        || m.len() > 4096
    {
        return Err("UNSAFE_OWNER_KEY".into());
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|_| "OWNER_KEY_ENCODING")?;
    if let Ok(public) = raw.trim().parse::<EndpointId>() {
        return Ok(public);
    }
    let keys = chinwag_swarm::identity::parse_allowed_signers(&format!(
        "owner-agent@chinwag.sh {}",
        raw.trim()
    ));
    if keys.len() != 1 {
        return Err("OWNER_KEY_ENCODING".into());
    }
    EndpointId::from_bytes(&keys[0].1).map_err(|_| "OWNER_KEY_ENCODING".into())
}
fn verify_enrollment(
    store: &PrivateStore,
    enrollment: &Enrollment,
    actor: &str,
    trust: &WaitTrust,
) -> Result<(HostGrant, String)> {
    let authority = store.read_named_bytes("authority-state.json", 256 * 1024)?;
    let grant = enrollment.verify(&authority, trust, actor, now(), owner_public)?;
    let digest = hash(&serde_json::to_vec(enrollment).map_err(|_| "GRANT_ENCODING")?);
    Ok((grant, digest))
}

fn grant(repo: &Path, actor: &str, trust: &WaitTrust) -> Result<(HostGrant, String)> {
    let store = PrivateStore::open(repo, "enrollments", actor)?;
    let enrollment = store.read()?.ok_or("HOST_NOT_ENROLLED")?;
    verify_enrollment(&store, &enrollment, actor, trust)
}

impl WaitTrust {
    fn refresh(&mut self) -> Result<()> {
        if let Self::Pqc(trust, _) = self {
            **trust = PqcTrust::load(now())?;
        }
        Ok(())
    }
}

fn recheck(
    repo: &Path,
    actor: &str,
    trust: &mut WaitTrust,
    digest: &str,
    before_admission: &[crate::bus_federation::BusMessage],
) -> Result<()> {
    trust.refresh()?;
    let (_, current_digest) = grant(repo, actor, trust)?;
    if current_digest != digest {
        return Err("ENROLLMENT_CHANGED".into());
    }
    // Reauthorize only the delivery about to be handed off or admitted.
    // Terminal bookkeeping cannot admit new work.
    let time = now();
    if matches!(trust, WaitTrust::Pqc(..))
        && before_admission.iter().any(|m| !trust.accepts(m, time))
    {
        return Err("PENDING_MESSAGE_POLICY_REJECTED".into());
    }
    Ok(())
}

fn load(store: &PrivateStore, g: &HostGrant, digest: &str) -> Result<Cursor> {
    let c: Cursor = store.read()?.ok_or("CURSOR_NOT_ENROLLED")?;
    c.validate(g, digest)?;
    Ok(c)
}
fn save(store: &PrivateStore, expected: u64, c: &mut Cursor) -> Result<()> {
    let lock = store.lock()?;
    let old: Cursor = store.read()?.ok_or("CURSOR_NOT_ENROLLED")?;
    if old.version != expected {
        return Err("CURSOR_VERSION_CHANGED".into());
    }
    if serde_json::to_value(&old).map_err(|_| "CURSOR_ENCODING")?
        == serde_json::to_value(&*c).map_err(|_| "CURSOR_ENCODING")?
    {
        return Ok(());
    }
    c.version = expected.checked_add(1).ok_or("CURSOR_VERSION_OVERFLOW")?;
    lock.write(c)
}
fn enroll(repo: &Path, actor: &str, flags: &Flags, trust: &WaitTrust) -> Result<serde_json::Value> {
    let raw = read_private_path(Path::new(required(flags, "--grant-file")?), 256 * 1024)?;
    let enrollment: Enrollment = serde_json::from_slice(&raw).map_err(|_| "INVALID_ENROLLMENT")?;
    let enrollments = PrivateStore::open(repo, "enrollments", actor)?;
    let (g, digest) = verify_enrollment(&enrollments, &enrollment, actor, trust)?;
    let journal = snapshot(repo)?;
    let mut c = Cursor::new(
        &g,
        digest,
        if flags.contains_key("--current-tail") {
            "CurrentTailAtEnrollment"
        } else {
            "ExplicitWatermarkSeq"
        }
        .into(),
    );
    let anchor = if flags.contains_key("--current-tail") {
        if flags.contains_key("--since-seq") || flags.contains_key("--since-id") {
            return Err("AMBIGUOUS_BACKLOG_POLICY".into());
        }
        journal.rows.last()
    } else {
        let seq: u64 = required(flags, "--since-seq")?
            .parse()
            .map_err(|_| "INVALID_WATERMARK")?;
        let id = required(flags, "--since-id")?;
        if seq == 0 && id == "GENESIS" {
            None
        } else {
            Some(
                journal
                    .rows
                    .iter()
                    .find(|m| m.seq == seq && m.id == id)
                    .ok_or("CURSOR_ANCHOR_MISSING")?,
            )
        }
    };
    if let Some(m) = anchor {
        c.last_scanned_seq = m.seq;
        c.last_scanned_id = m.id.clone();
        c.last_scanned_digest = m.digest_sha256.clone();
    }
    c.last_scanned_inode = journal.inode;
    c.last_scanned_line1_digest = journal.first_digest;
    let cursors = PrivateStore::open(repo, "cursors", actor)?;
    // Enrollment is create-only. An interrupted two-file creation is held,
    // never repaired by resetting existing quota/cursor state.
    let enrollment_lock = enrollments.lock()?;
    let cursor_lock = cursors.lock()?;
    if enrollments.read::<Enrollment>()?.is_some() || cursors.read::<Cursor>()?.is_some() {
        return Err("ENROLLMENT_ALREADY_EXISTS_OR_INCOMPLETE".into());
    }
    cursor_lock.write(&c)?;
    enrollment_lock.write(&enrollment)?;
    Ok(
        json!({"schema":"chinwag.host.enrollment-receipt.v1","actor":actor,"grant_id":g.grant_id,"grant_digest_sha256":c.grant_digest_sha256,
        "backlog_policy":c.backlog_policy,"enrolled_at_seq":c.last_scanned_seq,"enrolled_at_id":c.last_scanned_id,"scope":"LOCAL_ENROLLMENT_ONLY"}),
    )
}
fn token(flags: &Flags) -> Result<String> {
    if flags.contains_key("--handoff-token-file") && flags.contains_key("--handoff-token-stdin") {
        return Err("AMBIGUOUS_TOKEN_SOURCE".into());
    }
    let bytes = if let Some(path) = flags.get("--handoff-token-file") {
        read_private_path(Path::new(path), 65)?
    } else if flags.contains_key("--handoff-token-stdin") {
        let mut bytes = vec![];
        std::io::stdin()
            .take(66)
            .read_to_end(&mut bytes)
            .map_err(|_| "UNAUTHORIZED_WAIT_ACK")?;
        bytes
    } else {
        return Err("UNAUTHORIZED_WAIT_ACK".into());
    };
    let text = String::from_utf8(bytes).map_err(|_| "UNAUTHORIZED_WAIT_ACK")?;
    let text = text.trim_end_matches('\n');
    decode::<32>(text).map_err(|_| "UNAUTHORIZED_WAIT_ACK")?;
    Ok(text.into())
}
fn ack(repo: &Path, actor: &str, f: &Flags, mut trust: WaitTrust) -> Result<serde_json::Value> {
    let (g, digest) = grant(repo, actor, &trust)?;
    let secret = token(f)?;
    let token_hash = hash(secret.as_bytes());
    let store = PrivateStore::open(repo, "cursors", actor)?;
    let mut c = {
        let _lock = store.lock()?;
        load(&store, &g, &digest)?
    };
    let version = c.version;
    let delivery = required(f, "--delivery-id")?;
    let request = required(f, "--admission-request-id")?;
    let message = required(f, "--msg-id")?;
    let original_digest = required(f, "--digest-sha256")?;
    let state = required(f, "--state")?;
    let index = c
        .pending_deliveries
        .iter()
        .position(|p| p.delivery_id == delivery);
    if let Some(index) = index {
        let p = &c.pending_deliveries[index];
        if p.admission_request_id != request
            || !p
                .messages
                .iter()
                .any(|m| m.id == message && m.digest_sha256 == original_digest)
            || !bool::from(
                p.handoff_token_sha256
                    .as_deref()
                    .unwrap_or("")
                    .as_bytes()
                    .ct_eq(token_hash.as_bytes()),
            )
        {
            return Err("UNAUTHORIZED_WAIT_ACK".into());
        }
        let before_admission = p.host_admitted_at_unix.is_none() && state != "PROCESSED";
        c.acknowledge(
            index,
            state,
            f.get("--admission-id").map(String::as_str),
            f.get("--turn-id").map(String::as_str),
            now(),
        )?;
        if state == "PENDING_ACTIVE_TURN" {
            for _ in 0..=8 {
                let before = (
                    c.last_scanned_inode,
                    c.last_scanned_seq,
                    c.last_scanned_id.clone(),
                );
                trust.refresh()?;
                let time = now();
                let journal = anchored_snapshot_checked(repo, &mut c, |m| trust.accepts(m, time))?;
                match &trust {
                    WaitTrust::Legacy(_) => c.coalesce_active(index, &journal.rows, &g, time)?,
                    WaitTrust::Pqc(pqc, policy) => c.coalesce_with_v4_policy(
                        index,
                        &journal.rows,
                        &g,
                        &pqc.roster,
                        *policy,
                        time,
                    )?,
                };
                c.last_scanned_inode = journal.inode;
                c.last_scanned_line1_digest = journal.first_digest;
                if c.pending_deliveries[index].messages.len() == 16
                    || before
                        == (
                            c.last_scanned_inode,
                            c.last_scanned_seq,
                            c.last_scanned_id.clone(),
                        )
                {
                    break;
                }
            }
        }
        // Recheck current signed authority immediately before committing.
        let messages = if before_admission {
            c.pending_deliveries[index].messages.as_slice()
        } else {
            &[]
        };
        recheck(repo, actor, &mut trust, &digest, messages)?;
        save(&store, version, &mut c)?;
        if state == "PROCESSED" {
            store.remove_token(delivery)?;
        }
    } else {
        let done = c
            .completed_deliveries
            .iter()
            .find(|p| p.delivery_id == delivery)
            .ok_or("UNKNOWN_DELIVERY")?;
        if state != "PROCESSED"
            || done.admission_request_id != request
            || f.get("--turn-id") != Some(&done.turn_id)
            || !done
                .witnesses
                .iter()
                .any(|w| w.id == message && w.digest == original_digest)
            || !bool::from(done.token_sha256.as_bytes().ct_eq(token_hash.as_bytes()))
        {
            return Err("UNAUTHORIZED_WAIT_ACK".into());
        }
        recheck(repo, actor, &mut trust, &digest, &[])?;
        store.remove_token(delivery)?;
    }
    let pending_messages = c
        .pending_deliveries
        .iter()
        .find(|p| p.delivery_id == delivery)
        .map(|p| &p.messages);
    Ok(
        json!({"schema":"chinwag.bus.wait-ack.v1","actor":actor,"delivery_id":delivery,"state":state,
        "scope":"LOCAL_HOST_LIFECYCLE_ONLY","content_disposition":"DATA_ONLY","pending_messages":pending_messages}),
    )
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reconciliation {
    schema: String,
    actor: String,
    delivery_id: String,
    admission_request_id: String,
    expected_cursor_version: u64,
    expires_at_unix: u64,
    outcome: String,
    #[serde(default)]
    original_witnesses: Vec<Witness>,
    #[serde(default)]
    admission_id: Option<String>,
    #[serde(default)]
    turn_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    issuer_pubkey_ed25519: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    issuer_signature_ed25519: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorization: Option<WaitReconciliationV2>,
}

impl Reconciliation {
    // The v2 control proof has no outcome or witness fields. Bind the complete
    // decision to its signed digest, including expiry and both host IDs.
    fn decision_digest(&self) -> Result<String> {
        let bytes =
            canonical_signing_payload(b"chinwag-wait-delivery-decision-v2|", self, "authorization")
                .map_err(|_| "OWNER_ENCODING")?;
        Ok(hash(&bytes))
    }

    fn verify(&self, repo: &Path, g: &HostGrant, trust: &WaitTrust) -> Result<()> {
        let time = now();
        if self.actor != g.actor
            || self.expires_at_unix < time
            || self.expires_at_unix > 9_007_199_254_740_991
            || !matches!(
                self.outcome.as_str(),
                "NEVER_RECEIVED" | "ALREADY_PROCESSED"
            )
        {
            return Err("INVALID_OWNER_PROOF".into());
        }
        // Select the proof by verified enrollment, never by the supplied proof.
        if g.schema == ENROLLMENT_V4_SCHEMA {
            let WaitTrust::Pqc(pqc, _) = trust else {
                return Err("PQC_ROSTER_REQUIRED".into());
            };
            let auth = self
                .authorization
                .as_ref()
                .ok_or("PQC_RECONCILIATION_REQUIRED")?;
            if self.schema != "chinwag.bus.wait-delivery-decision.v2"
                || !self.issuer_pubkey_ed25519.is_empty()
                || !self.issuer_signature_ed25519.is_empty()
                || auth.authority_epoch != g.authority_epoch
                || auth.reconciled_id != self.delivery_id
                || auth.reconciled_seq != self.expected_cursor_version
                || auth.reconciled_digest_sha256 != self.decision_digest()?
                || !(g.enrolled_at_unix..=time).contains(&auth.issued_at_unix)
            {
                return Err("INVALID_OWNER_PROOF".into());
            }
            let issuer = pqc
                .roster
                .get_by_key_id(&decode(&auth.issuer_key_id_sha256_hex)?)
                .ok_or("INVALID_PQC_ISSUER")?;
            if auth.issued_at_unix < issuer.not_before_unix || time > issuer.not_after_unix {
                return Err("EXPIRED_PQC_TRUST".into());
            }
            let store = PrivateStore::open(repo, "enrollments", &g.actor)?;
            let authority: HostAuthorityV2 = serde_json::from_slice(
                &store.read_named_bytes("authority-state.json", 256 * 1024)?,
            )
            .map_err(|_| "INVALID_PQC_AUTHORITY")?;
            return auth
                .verify(
                    &authority,
                    &pqc.root,
                    &pqc.roster,
                    pqc.min_authority_epoch,
                    &g.actor,
                )
                .map_err(|_| "INVALID_OWNER_SIGNATURE".into());
        }

        let pin = match trust {
            WaitTrust::Legacy(pin) => *pin,
            WaitTrust::Pqc(_, BusV4Policy::DualTransition) => owner_public()?,
            WaitTrust::Pqc(_, BusV4Policy::StrictPqcOnly) => {
                return Err("LEGACY_RECONCILIATION_REJECTED".into());
            }
        };
        if self.schema != "chinwag.bus.wait-reconciliation.v1"
            || self.authorization.is_some()
            || self.issuer_pubkey_ed25519 != pin.to_string()
        {
            return Err("INVALID_OWNER_PROOF".into());
        }
        pin.verify(
            &owner_payload("chinwag-wait-reconciliation-v1|", self)?,
            &Signature::from_bytes(&decode::<64>(&self.issuer_signature_ed25519)?),
        )
        .map_err(|_| "INVALID_OWNER_SIGNATURE".into())
    }
}

fn reconcile(
    repo: &Path,
    actor: &str,
    f: &Flags,
    mut trust: WaitTrust,
) -> Result<serde_json::Value> {
    let (g, digest) = grant(repo, actor, &trust)?;
    let proof: Reconciliation = serde_json::from_slice(&read_private_path(
        Path::new(required(f, "--owner-proof-file")?),
        64 * 1024,
    )?)
    .map_err(|_| "INVALID_OWNER_PROOF")?;
    proof.verify(repo, &g, &trust)?;
    let store = PrivateStore::open(repo, "cursors", actor)?;
    let mut c = {
        let _lock = store.lock()?;
        load(&store, &g, &digest)?
    };
    let version = c.version;
    if version != proof.expected_cursor_version {
        return Err("CURSOR_VERSION_CHANGED".into());
    }
    let index = c
        .pending_deliveries
        .iter()
        .position(|p| {
            p.delivery_id == proof.delivery_id
                && p.admission_request_id == proof.admission_request_id
        })
        .ok_or("UNKNOWN_DELIVERY")?;
    let p = &c.pending_deliveries[index];
    let witnesses: Vec<Witness> = p
        .messages
        .iter()
        .map(|m| Witness {
            id: m.id.clone(),
            digest: m.digest_sha256.clone(),
        })
        .collect();
    if !p.state.held()
        || witnesses.is_empty()
        || serde_json::to_value(&witnesses).map_err(|_| "OWNER_ENCODING")?
            != serde_json::to_value(&proof.original_witnesses).map_err(|_| "OWNER_ENCODING")?
        || p.admission_id
            .as_ref()
            .is_some_and(|id| proof.admission_id.as_ref() != Some(id))
        || p.turn_id
            .as_ref()
            .is_some_and(|id| proof.turn_id.as_ref() != Some(id))
    {
        return Err("OWNER_RECONCILIATION_EVIDENCE_MISMATCH".into());
    }
    match proof.outcome.as_str() {
        "NEVER_RECEIVED" => {
            if p.state != DeliveryState::HeldUncertainPreAckOutcome
                || !p.quota_reserved
                || p.quota_charged
                || p.host_admitted_at_unix.is_some()
                || p.host_turn_started_at_unix.is_some()
                || p.turn_id.is_some()
                || proof.turn_id.is_some()
            {
                return Err("OWNER_RECONCILIATION_UNSUPPORTED_OUTCOME".into());
            }
            let p = &mut c.pending_deliveries[index];
            p.state = DeliveryState::Received;
            p.handoff_token_sha256 = None;
            p.admission_id = None;
            p.turn_id = None;
            p.host_admitted_at_unix = None;
            p.host_turn_started_at_unix = None;
        }
        "ALREADY_PROCESSED" => {
            if p.quota_reserved == p.quota_charged || p.handoff_token_sha256.is_none() {
                return Err("QUOTA_INVARIANT".into());
            }
            let admission = proof
                .admission_id
                .as_deref()
                .ok_or("ADMISSION_ID_REQUIRED")?;
            let turn = proof.turn_id.as_deref().ok_or("TURN_ID_REQUIRED")?;
            c.pending_deliveries[index].state = if p.quota_charged {
                DeliveryState::HostAdmitted
            } else {
                DeliveryState::PendingActiveTurn
            };
            c.acknowledge(
                index,
                "HOST_TURN_STARTED",
                Some(admission),
                Some(turn),
                now(),
            )?;
            c.acknowledge(index, "PROCESSED", Some(admission), Some(turn), now())?;
        }
        _ => return Err("INVALID_OWNER_PROOF".into()),
    }
    c.validate(&g, &digest)?;
    recheck(repo, actor, &mut trust, &digest, &[])?;
    proof.verify(repo, &g, &trust)?;
    save(&store, version, &mut c)?;
    // A crash before unlink leaves only an unusable token; the durable state
    // already prevents replay, reservation release, and duplicate charging.
    store.remove_token(&proof.delivery_id)?;
    Ok(
        json!({"schema":"chinwag.bus.wait-reconciliation-receipt.v1",
        "scope":format!("OWNER_ASSERTED_{}",proof.outcome),"quota_preserved":true,
        "actor":actor,"delivery_id":proof.delivery_id,"original_witnesses":witnesses}),
    )
}

fn wait_subscribed<S, F>(
    repo: &Path,
    actor: &str,
    f: &Flags,
    mut trust: WaitTrust,
    mut subscribe: S,
    mut changed: F,
) -> Result<(u8, serde_json::Value)>
where
    S: FnMut(&Path, u64) -> Result<()>,
    F: FnMut(&Path, u64, u64, u64) -> Result<bool>,
{
    let timeout: u64 = f
        .get("--timeout-secs")
        .map(String::as_str)
        .unwrap_or("300")
        .parse()
        .map_err(|_| "INVALID_TIMEOUT")?;
    if !(1..=3600).contains(&timeout) {
        return Err("INVALID_TIMEOUT".into());
    }
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let store = PrivateStore::open(repo, "cursors", actor)?;
    loop {
        trust.refresh()?;
        let (g, digest) = grant(repo, actor, &trust)?;
        let mut c = {
            let _lock = store.lock()?;
            load(&store, &g, &digest)?
        };
        let version = c.version;
        if let Some(index) = c
            .pending_deliveries
            .iter()
            .position(|p| p.state != DeliveryState::Received)
        {
            c.hold_uncertain(index)?;
            save(&store, version, &mut c)?;
            return Ok((
                75,
                json!({"status":"UNKNOWN","reason":"HOST_RECOVERY_LOOKUP_UNSUPPORTED","state":c.pending_deliveries[index].state,"host_admitted_at_unix":c.pending_deliveries[index].host_admitted_at_unix,"host_turn_started_at_unix":c.pending_deliveries[index].host_turn_started_at_unix}),
            ));
        }
        subscribe(
            repo,
            deadline
                .saturating_duration_since(Instant::now())
                .as_secs()
                .clamp(1, 3600),
        )?;
        let time = now();
        let journal = anchored_snapshot_checked(repo, &mut c, |m| trust.accepts(m, time))?;
        match &trust {
            WaitTrust::Legacy(_) => c.scan(&journal.rows, &g, time)?,
            WaitTrust::Pqc(pqc, policy) => {
                c.scan_with_v4_policy(&journal.rows, &g, &pqc.roster, *policy, time)?
            }
        };
        c.last_scanned_inode = journal.inode;
        c.last_scanned_line1_digest = journal.first_digest;
        if let Some(index) = c
            .pending_deliveries
            .iter()
            .position(|p| p.state == DeliveryState::Received)
        {
            let secret = random_token()?;
            c.reserve(index, hash(secret.as_bytes()))?;
            let p = c.pending_deliveries[index].clone();
            let envelope = json!({"schema":"chinwag.bus.wait-delivery.v1","content_disposition":"DATA_ONLY","actor":actor,"conversation_id":g.conversation_id,
                "grant_ref":{"grant_id":g.grant_id,"authority_epoch":g.authority_epoch,"grant_digest_sha256":digest},"delivery_id":p.delivery_id,
                "admission_request_id":p.admission_request_id,"state":p.state,"handoff_token_file":store.token_path(repo,&p.delivery_id)?,"messages":p.messages,
                "host_admitted_at_unix":null,"host_turn_started_at_unix":null});
            if serde_json::to_vec(&envelope)
                .map_err(|_| "ENVELOPE_ENCODING")?
                .len()
                > 262144
            {
                return Err("BACKPRESSURE_PENDING_FULL".into());
            }
            recheck(repo, actor, &mut trust, &digest, &p.messages)?;
            {
                let lock = store.lock()?;
                let current = load(&store, &g, &digest)?;
                if current.version != version {
                    return Err("CURSOR_VERSION_CHANGED".into());
                }
                if current.pending_deliveries.iter().any(|old| {
                    old.delivery_id == p.delivery_id
                        && (old.state != DeliveryState::Received
                            || old.handoff_token_sha256.is_some())
                }) {
                    return Err("OWNER_RECONCILIATION_REQUIRED".into());
                }
                // An orphan here predates the atomic reservation commit; no
                // envelope could have escaped. Never clear a committed token.
                store.clear_uncommitted_token(&p.delivery_id)?;
                store.write_new_token(&p.delivery_id, &secret)?;
                c.version = version + 1;
                lock.write(&c)?;
            }
            return Ok((0, envelope));
        }
        save(&store, version, &mut c)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok((124, json!({"status":"TIMEOUT","actor":actor})));
        }
        // An archived tail can contain no eligible wake. Existing successor
        // generations still need catch-up without waiting for a new arrival.
        if journal.inode != snapshot(repo)?.inode {
            continue;
        }
        // Consume the receiver registered before this catch-up. Marks are
        // additional hints only; they do not establish the subscription.
        if !changed(repo, journal.len, journal.inode, remaining.as_secs().max(1))? {
            return Ok((124, json!({"status":"TIMEOUT","actor":actor})));
        }
    }
}
#[cfg(test)]
fn wait<F>(
    repo: &Path,
    actor: &str,
    flags: &Flags,
    pin: EndpointId,
    changed: F,
) -> Result<(u8, serde_json::Value)>
where
    F: FnMut(&Path, u64, u64, u64) -> Result<bool>,
{
    wait_subscribed(
        repo,
        actor,
        flags,
        WaitTrust::Legacy(pin),
        |_, _| Ok(()),
        changed,
    )
}
pub fn run<S, F>(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    subscribe: S,
    changed: F,
) -> u8
where
    S: FnMut(&Path, u64) -> Result<()>,
    F: FnMut(&Path, u64, u64, u64) -> Result<bool>,
{
    let result = (|| {
        let f = parse(&args[1..])?;
        let repo = Path::new(required(&f, "--repo")?);
        if !repo.is_absolute() {
            return Err("ABSOLUTE_REPO_REQUIRED".into());
        }
        let actor = required(&f, "--for")?;
        crate::agent_instance::ActorAddress::parse(actor)
            .and_then(crate::agent_instance::ActorAddress::require_instance)
            .map_err(|_| "QUALIFIED_ACTOR_REQUIRED")?;
        let policy = BusV4Policy::configured("CHINWAG_BUS_SIG_POLICY")?;
        let trust = if policy.is_some() || PqcTrust::configured() {
            WaitTrust::Pqc(
                Box::new(PqcTrust::load(now())?),
                policy.unwrap_or(BusV4Policy::DualTransition),
            )
        } else {
            WaitTrust::Legacy(owner_public()?)
        };
        match args[0].as_str() {
            "enroll-host" => Ok((0, enroll(repo, actor, &f, &trust)?)),
            "wait-ack" => Ok((0, ack(repo, actor, &f, trust)?)),
            "wait-reconcile" => Ok((0, reconcile(repo, actor, &f, trust)?)),
            "wait" => wait_subscribed(repo, actor, &f, trust, subscribe, changed),
            _ => Err("UNKNOWN_WAIT_COMMAND".into()),
        }
    })();
    match result {
        Ok((code, value)) => {
            if serde_json::to_writer(&mut *stdout, &value).is_err()
                || writeln!(stdout).is_err()
                || stdout.flush().is_err()
            {
                return 74;
            }
            code
        }
        Err(error) => {
            let _ = writeln!(stderr, "chinwag bus wait HELD: {error}");
            if error.contains("OFFLINE") || error.contains("UNSUPPORTED") || error.contains("HELD")
            {
                75
            } else {
                2
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus_federation::BusMessage;
    use crate::bus_wait_core::Delivery;
    use crate::bus_wait_grant::Authority;
    use crate::bus_wait_message::hex;
    use iroh::SecretKey;
    use std::os::unix::fs::PermissionsExt;

    struct Fixture {
        _temp: tempfile::TempDir,
        root: PathBuf,
        owner: SecretKey,
        grant: HostGrant,
    }
    impl Fixture {
        fn new(actor: &str, room: &str, task: &str) -> Self {
            let temp = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(temp.path()).unwrap();
            let owner = SecretKey::generate();
            let instance = actor.split_once('#').unwrap().1;
            let mut grant = HostGrant {
                schema: "chinwag.host.enrollment.v3".into(),
                grant_id: "fixture-grant".into(),
                authority_epoch: 1,
                actor: actor.into(),
                host_kind: "antigravity_bg_task".into(),
                host_version: "fixture".into(),
                host_node: None,
                conversation_id: instance.into(),
                supports_idempotent_admission_lookup: false,
                allow_legacy_plaintext: true,
                owner: "fixture owner".into(),
                granted_capabilities: vec!["bus_wait".into(), "same_chat_wake".into()],
                allowed_rooms: vec![room.into()],
                allowed_tasks: vec![task.into()],
                max_turns_quota: 32,
                enrolled_at_unix: now() - 1,
                expires_at_unix: now() + 3600,
                issuer_pubkey_ed25519: owner.public().to_string(),
                issuer_signature_ed25519: String::new(),
            };
            grant.issuer_signature_ed25519 = hex(&owner
                .sign(&owner_payload("chinwag-host-enrollment-v3|", &grant).unwrap())
                .to_bytes());
            let mut authority = Authority {
                schema: "chinwag.host.authority.v1".into(),
                min_authority_epoch: 1,
                revoked_grant_ids: vec![],
                issuer_pubkey_ed25519: owner.public().to_string(),
                issuer_signature_ed25519: String::new(),
            };
            authority.issuer_signature_ed25519 = hex(&owner
                .sign(&owner_payload("chinwag-host-authority-v1|", &authority).unwrap())
                .to_bytes());
            let e = PrivateStore::open(&root, "enrollments", actor).unwrap();
            let authority_path = root.join(".chinwag/bus/enrollments/authority-state.json");
            std::fs::write(&authority_path, serde_json::to_vec(&authority).unwrap()).unwrap();
            std::fs::set_permissions(&authority_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            e.lock().unwrap().write(&grant).unwrap();
            let c = Cursor::new(
                &grant,
                hash(&serde_json::to_vec(&grant).unwrap()),
                "ExplicitWatermarkSeq".into(),
            );
            PrivateStore::open(&root, "cursors", actor)
                .unwrap()
                .lock()
                .unwrap()
                .write(&c)
                .unwrap();
            Self {
                _temp: temp,
                root,
                owner,
                grant,
            }
        }
        fn store(&self) -> PrivateStore {
            PrivateStore::open(&self.root, "cursors", &self.grant.actor).unwrap()
        }
        fn cursor(&self) -> Cursor {
            self.store().read().unwrap().unwrap()
        }
        fn put(&self, c: &Cursor) {
            self.store().lock().unwrap().write(c).unwrap();
        }
        fn seed_pending(&self) {
            let mut c = self.cursor();
            let message:BusMessage=serde_json::from_value(json!({"id":"fixture-msg","seq":1,"ts_unix":1,"ts_iso":"fixture","room":"#eng","sender":"GEMINI-PM#fixture","sender_cast":"","sender_endpoint_id":"fixture","to":self.grant.actor,"task_id":"TEST","body":"fixture","digest_sha256":"d".repeat(64),"pubkey_ed25519":null,"signature_ed25519":null,"sig_verified":false})).unwrap();
            // Trusted private-state fixture tests handoff mechanics only. Crypto
            // interoperability uses the separate preserved-original integration.
            c.pending_deliveries.push(Delivery {
                delivery_id: "a".repeat(64),
                admission_request_id: "admreq-fixture".into(),
                state: DeliveryState::Received,
                messages: vec![message],
                handoff_token_sha256: None,
                quota_reserved: false,
                quota_charged: false,
                admission_id: None,
                turn_id: None,
                first_seen_at_unix: now(),
                host_admitted_at_unix: None,
                host_turn_started_at_unix: None,
            });
            self.put(&c);
        }
        fn reconcile(&self, flags: &Flags) -> Result<serde_json::Value> {
            reconcile(
                &self.root,
                &self.grant.actor,
                flags,
                WaitTrust::Legacy(self.owner.public()),
            )
        }
        fn ack_flags(&self, token_file: &Path, state: &str) -> Flags {
            BTreeMap::from([
                ("--delivery-id".into(), "a".repeat(64)),
                ("--admission-request-id".into(), "admreq-fixture".into()),
                ("--msg-id".into(), "fixture-msg".into()),
                ("--digest-sha256".into(), "d".repeat(64)),
                ("--state".into(), state.into()),
                (
                    "--handoff-token-file".into(),
                    token_file.to_string_lossy().into(),
                ),
            ])
        }
    }

    use chinwag_pqc::{
        mldsa::MlDsa65Seed,
        trust::{CustodyMode, HostEnrollmentV4},
    };
    use std::fs;

    const TEST_ACTOR: &str = "WORKHORSE#fixture";

    fn invoke(repo: &Path, command: &str, flags: &[&str], expected: u8) -> serde_json::Value {
        let actor = TEST_ACTOR;
        let args = [
            command,
            "--repo",
            repo.to_str().unwrap(),
            "--for",
            actor,
            "--json",
        ]
        .into_iter()
        .chain(flags.iter().copied())
        .map(str::to_owned)
        .collect::<Vec<_>>();
        let (mut out, mut err) = (vec![], vec![]);
        let code = run(
            &args,
            &mut out,
            &mut err,
            |_, _| Ok(()),
            |_, _, _, _| Ok(false),
        );
        assert_eq!(
            code,
            expected,
            "{command}: {}",
            String::from_utf8_lossy(&err)
        );
        if out.is_empty() {
            return json!(String::from_utf8(err).unwrap());
        }
        serde_json::from_slice(&out).unwrap()
    }
    fn write(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    struct NativeWait {
        dir: PathBuf,
        repo: PathBuf,
        owner: MlDsa65Seed,
        sender: MlDsa65Seed,
    }
    impl NativeWait {
        fn enrolled() -> Option<Self> {
            use crate::bus_v4::{PolicyCases, run_policy_cases};
            let dir = run_policy_cases(PolicyCases::Wait)?;
            let strict = std::env::var("CHINWAG_BUS_SIG_POLICY").unwrap() == "strict_pqc";
            let home = PathBuf::from(std::env::var_os("HOME").unwrap());
            assert!(home.starts_with(&dir));
            let actor = TEST_ACTOR;
            // A correctly signed v3/v1 pair remains usable only in transition.
            let legacy = Fixture::new(actor, "#eng", "TEST");
            let signing = home.join(".chinwag/signing");
            fs::create_dir_all(&signing).unwrap();
            fs::write(
                signing.join("owner_ed25519.pub"),
                legacy.owner.public().to_string(),
            )
            .unwrap();
            let result = invoke(&legacy.root, "wait", &[], if strict { 2 } else { 124 });
            if strict {
                assert!(
                    result
                        .as_str()
                        .unwrap()
                        .contains("LEGACY_ENROLLMENT_REJECTED")
                );
            }

            // A v4-only enrollment must not depend on the old owner pin.
            fs::remove_file(signing.join("owner_ed25519.pub")).unwrap();
            let repo = home.join("repo");
            fs::create_dir(&repo).unwrap();
            PrivateStore::open(&repo, "enrollments", actor).unwrap();
            let authority_path = repo.join(".chinwag/bus/enrollments/authority-state.json");
            let grant_path = home.join("grant.json");
            let authority = fs::read(dir.join("authority")).unwrap();
            write(&authority_path, &authority);
            let owner = MlDsa65Seed::load_from_0600_file_nofollow(&dir.join("owner.seed")).unwrap();
            let sender = MlDsa65Seed::load_from_0600_file_nofollow(&dir.join("bus.seed")).unwrap();
            let mut g = HostEnrollmentV4 {
                schema: String::new(),
                grant_id: "grant-4".into(),
                authority_epoch: 3,
                actor: actor.into(),
                host_kind: "codex_app_server".into(),
                host_version: "fixture".into(),
                host_node: None,
                conversation_id: "fixture".into(),
                device_pubkey_mldsa65_b64url: MlDsa65Seed::generate()
                    .unwrap()
                    .verifying_key()
                    .to_b64url(),
                custody_mode: CustodyMode::SecureEnclave {
                    key_reference_id: "device".into(),
                },
                supports_idempotent_admission_lookup: false,
                owner: "fixture".into(),
                granted_capabilities: vec!["bus_wait".into(), "same_chat_wake".into()],
                allowed_rooms: vec!["#eng".into()],
                allowed_tasks: vec!["TEST".into()],
                max_turns_quota: 3,
                enrolled_at_unix: now() - 1,
                expires_at_unix: now() + 3600,
                issuer_key_id_sha256_hex: String::new(),
                issuer_signature_mldsa65_b64url: String::new(),
            };
            g.sign_in_place(&owner).unwrap();
            let flags = [
                "--grant-file",
                grant_path.to_str().unwrap(),
                "--current-tail",
            ];
            let mut forged = g.clone();
            forged.max_turns_quota = 4;
            write(&grant_path, &serde_json::to_vec(&forged).unwrap());
            invoke(&repo, "enroll-host", &flags, 2);
            write(&grant_path, &serde_json::to_vec(&g).unwrap());
            let receipt = invoke(&repo, "enroll-host", &flags, 0);
            assert_eq!(
                receipt["grant_digest_sha256"],
                hash(&serde_json::to_vec(&g).unwrap())
            );
            let mut invalid: HostAuthorityV2 = serde_json::from_slice(&authority).unwrap();
            invalid.revoked_grant_ids.push("unrelated".into());
            write(&authority_path, &serde_json::to_vec(&invalid).unwrap());
            invoke(&repo, "wait", &[], 2);
            write(&authority_path, &authority);

            Some(Self {
                dir,
                repo,
                owner,
                sender,
            })
        }
        fn cursor(&self) -> Cursor {
            PrivateStore::open(&self.repo, "cursors", TEST_ACTOR)
                .unwrap()
                .read()
                .unwrap()
                .unwrap()
        }
        fn set_sender(&self, enabled: bool) {
            let file = if enabled { "roster" } else { "sender-removed" };
            fs::copy(
                self.dir.join(file),
                std::env::var_os("CHINWAG_PQC_ROSTER").unwrap(),
            )
            .unwrap();
        }
        fn append(&self, seq: u64) {
            let path = self.repo.join(".chinwag/bus/messages.jsonl");
            let mut file = fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(path)
                .unwrap();
            writeln!(file, "{}", serde_json::to_string(&self.row(seq)).unwrap()).unwrap();
        }
        fn row(&self, seq: u64) -> BusMessage {
            let actor = TEST_ACTOR;
            let mut m: BusMessage = serde_json::from_value(json!({
                "id":"pending","seq":seq,"ts_unix":now()+seq,"ts_iso":"fixture","room":"#eng",
                "sender":"INFRAJR#fixture","sender_cast":"INFRAJR","sender_endpoint_id":"a".repeat(64),
                "to":actor,"task_id":"TEST","digest_sha256":"",
                "body":format!(r#"{{"event_kind":"chat_message","reply_policy":"ReplyRequired","schema":"chinwag.bus.body.v1","text":"wake 🦀 {seq}"}}"#)
            })).unwrap();
            crate::bus_v4::sign_bus_message_v4(&mut m, &self.sender).unwrap();
            m
        }
        fn acknowledge(
            &self,
            delivery: &serde_json::Value,
            state: &str,
            expected: u8,
        ) -> serde_json::Value {
            let msg = &delivery["messages"][0];
            let mut flags = vec![
                "--delivery-id",
                delivery["delivery_id"].as_str().unwrap(),
                "--admission-request-id",
                delivery["admission_request_id"].as_str().unwrap(),
                "--handoff-token-file",
                delivery["handoff_token_file"].as_str().unwrap(),
                "--msg-id",
                msg["id"].as_str().unwrap(),
                "--digest-sha256",
                msg["digest_sha256"].as_str().unwrap(),
                "--state",
                state,
                "--admission-id",
                "active",
            ];
            if matches!(state, "HOST_TURN_STARTED" | "PROCESSED") {
                flags.extend(["--turn-id", "turn"]);
            }
            invoke(&self.repo, "wait-ack", &flags, expected)
        }
    }

    #[test]
    fn native_wait_v4_enrollment_scan_rotation_and_active_coalescing() {
        let Some(fixture) = NativeWait::enrolled() else {
            return;
        };
        let repo = &fixture.repo;
        let batch = |start| {
            let mut forged = fixture.row(start);
            // Preserve the digest, id, and all fields except the v4 signature.
            let signature = forged.signature_mldsa65_b64url.as_mut().unwrap();
            let replacement = if signature.starts_with('A') { "B" } else { "A" };
            signature.replace_range(..1, replacement);
            forged.sig_verified = true;
            let mut downgrade = fixture.row(start + 1);
            downgrade.sig_version = None;
            downgrade.signature_mldsa65_b64url = None;
            downgrade.sender_key_id_mldsa65 = None;
            let ed = SecretKey::generate();
            downgrade.sender_endpoint_id = ed.public().to_string();
            downgrade.pubkey_ed25519 = Some(downgrade.sender_endpoint_id.clone());
            downgrade.digest_sha256 = crate::bus_wait_message::message_digest(&downgrade);
            downgrade.id = format!(
                "bus-{}-{}",
                downgrade.ts_unix,
                &downgrade.digest_sha256[..8]
            );
            let payload = crate::bus_wait_message::signing_payload(&downgrade);
            downgrade.signature_ed25519 = Some(hex(&ed.sign(payload.as_bytes()).to_bytes()));
            downgrade.sig_verified = true;
            [forged, downgrade, fixture.row(start + 2)]
        };
        let journal = repo.join(".chinwag/bus/messages.jsonl");
        let lines = |rows: &[BusMessage]| {
            rows.iter()
                .map(|m| format!("{}\n", serde_json::to_string(m).unwrap()))
                .collect::<String>()
        };
        let first = batch(1);
        write(&journal, lines(&first).as_bytes());
        let delivery = invoke(repo, "wait", &[], 0);
        assert_eq!(delivery["messages"], json!([first[2]]));
        fs::rename(&journal, journal.with_extension("jsonl.1")).unwrap();
        let mut overlap = first[2].clone();
        overlap.seq = 1;
        let second = batch(2);
        write(&journal, (lines(&[overlap]) + &lines(&second)).as_bytes());
        let ack = fixture.acknowledge(&delivery, "PENDING_ACTIVE_TURN", 0);
        assert_eq!(ack["pending_messages"], json!([first[2], second[2]]));
        let c = fixture.cursor();
        assert_eq!(
            (c.turns_reserved, c.turns_used, c.last_scanned_seq),
            (1, 0, 4)
        );
    }

    #[test]
    fn native_wait_reloads_roster_before_scan_and_handoff() {
        let Some(f) = NativeWait::enrolled() else {
            return;
        };
        let args = [
            "wait",
            "--repo",
            f.repo.to_str().unwrap(),
            "--for",
            TEST_ACTOR,
        ]
        .map(str::to_owned);
        // A revocation during idle must affect the very next scan. The row is
        // skipped, rather than being selected and then rejected at handoff.
        let mut idle = 0;
        let (mut out, mut err) = (vec![], vec![]);
        let code = run(
            &args,
            &mut out,
            &mut err,
            |_, _| Ok(()),
            |_, _, _, _| {
                idle += 1;
                if idle == 1 {
                    f.set_sender(false);
                    f.append(1);
                }
                Ok(idle == 1)
            },
        );
        assert_eq!((code, idle), (124, 2), "{}", String::from_utf8_lossy(&err));
        assert_eq!(f.cursor().last_scanned_seq, 1);
        assert!(f.cursor().pending_deliveries.is_empty());

        // Replace the roster after the scan snapshot of trust was loaded.
        // The final check must refuse the envelope without committing quota.
        f.set_sender(true);
        f.append(2);
        out.clear();
        let code = run(
            &args,
            &mut out,
            &mut err,
            |_, _| {
                f.set_sender(false);
                Ok(())
            },
            |_, _, _, _| panic!("expected a handoff recheck"),
        );
        assert_eq!(code, 2);
        assert!(String::from_utf8_lossy(&err).contains("PENDING_MESSAGE_POLICY_REJECTED"));
        assert!(out.is_empty());
        let c = f.cursor();
        assert_eq!((c.last_scanned_seq, c.turns_reserved), (1, 0));
        assert!(c.pending_deliveries.is_empty());
    }

    #[test]
    fn native_wait_sender_removal_blocks_admission_but_allows_completion() {
        let Some(f) = NativeWait::enrolled() else {
            return;
        };
        f.append(1);
        let delivery = invoke(&f.repo, "wait", &[], 0);
        f.set_sender(false);
        let held = f.acknowledge(&delivery, "HOST_ADMITTED", 2);
        assert!(
            held.as_str()
                .unwrap()
                .contains("PENDING_MESSAGE_POLICY_REJECTED")
        );
        assert_eq!(f.cursor().turns_used, 0);
        f.set_sender(true);
        f.acknowledge(&delivery, "HOST_ADMITTED", 0);
        f.set_sender(false);
        f.acknowledge(&delivery, "HOST_TURN_STARTED", 0);
        let authority = f.repo.join(".chinwag/bus/enrollments/authority-state.json");
        write(&authority, b"{}");
        f.acknowledge(&delivery, "PROCESSED", 2);
        assert_eq!(f.cursor().pending_deliveries.len(), 1);
        write(&authority, &fs::read(f.dir.join("authority")).unwrap());
        f.acknowledge(&delivery, "PROCESSED", 0);
        let c = f.cursor();
        assert!(c.pending_deliveries.is_empty());
        assert_eq!(
            (c.turns_reserved, c.turns_used, c.completed_deliveries.len()),
            (0, 1, 1)
        );
    }

    #[test]
    fn native_wait_v4_reconciliation_requires_signed_decision_and_never_downgrades() {
        let Some(f) = NativeWait::enrolled() else {
            return;
        };
        f.append(1);
        let delivery = invoke(&f.repo, "wait", &[], 0);
        f.acknowledge(&delivery, "HOST_ADMITTED", 0);
        invoke(&f.repo, "wait", &[], 75);
        let c = f.cursor();
        let p = &c.pending_deliveries[0];
        let path = f.repo.join("reconciliation");
        let submit = |proof: &Reconciliation, code| {
            write(&path, &serde_json::to_vec(proof).unwrap());
            invoke(
                &f.repo,
                "wait-reconcile",
                &["--owner-proof-file", path.to_str().unwrap()],
                code,
            )
        };
        let mut proof = Reconciliation {
            schema: "chinwag.bus.wait-delivery-decision.v2".into(),
            actor: c.actor.clone(),
            delivery_id: p.delivery_id.clone(),
            admission_request_id: p.admission_request_id.clone(),
            expected_cursor_version: c.version,
            expires_at_unix: now() + 300,
            outcome: "ALREADY_PROCESSED".into(),
            original_witnesses: p
                .messages
                .iter()
                .map(|m| Witness {
                    id: m.id.clone(),
                    digest: m.digest_sha256.clone(),
                })
                .collect(),
            admission_id: p.admission_id.clone(),
            turn_id: Some("turn".into()),
            issuer_pubkey_ed25519: String::new(),
            issuer_signature_ed25519: String::new(),
            authorization: None,
        };
        let mut legacy = proof.clone();
        let ed = SecretKey::generate();
        legacy.schema = "chinwag.bus.wait-reconciliation.v1".into();
        legacy.issuer_pubkey_ed25519 = ed.public().to_string();
        legacy.issuer_signature_ed25519 = hex(&ed
            .sign(&owner_payload("chinwag-wait-reconciliation-v1|", &legacy).unwrap())
            .to_bytes());
        assert!(
            submit(&legacy, 2)
                .as_str()
                .unwrap()
                .contains("PQC_RECONCILIATION_REQUIRED")
        );
        let mut auth = WaitReconciliationV2 {
            schema: String::new(),
            actor: c.actor.clone(),
            authority_epoch: c.authority_epoch,
            reconciled_seq: c.version,
            reconciled_id: p.delivery_id.clone(),
            reconciled_digest_sha256: proof.decision_digest().unwrap(),
            issued_at_unix: now(),
            issuer_key_id_sha256_hex: String::new(),
            issuer_signature_mldsa65_b64url: String::new(),
        };
        auth.sign_in_place(&f.sender).unwrap();
        proof.authorization = Some(auth.clone());
        assert!(
            submit(&proof, 2)
                .as_str()
                .unwrap()
                .contains("INVALID_OWNER_SIGNATURE")
        );
        auth.sign_in_place(&f.owner).unwrap();
        proof.authorization = Some(auth);
        let mut tampered = proof.clone();
        tampered.turn_id = Some("different-turn".into());
        submit(&tampered, 2);
        assert_eq!(f.cursor().version, c.version);
        f.set_sender(false);
        submit(&proof, 0);
        submit(&proof, 2);
        let done = f.cursor();
        assert!(done.pending_deliveries.is_empty());
        assert_eq!((done.turns_used, done.completed_deliveries.len()), (1, 1));
    }

    #[test]
    fn r1_held_restarts_preserve_classification_quota_witnesses_and_version() {
        for queued in [false, true] {
            let f = Fixture::new("WORKHORSE#fixture", "#eng", "TEST");
            f.seed_pending();
            let mut c = f.cursor();
            c.reserve(0, "e".repeat(64)).unwrap();
            if queued {
                c.acknowledge(0, "PENDING_ACTIVE_TURN", Some("queued"), None, now())
                    .unwrap();
            }
            f.put(&c);
            let call = || {
                wait(
                    &f.root,
                    &f.grant.actor,
                    &Flags::new(),
                    f.owner.public(),
                    |_, _, _, _| panic!("held work cannot be reissued"),
                )
            };
            assert_eq!(call().unwrap().0, 75);
            let held = f.cursor();
            assert_eq!(
                held.pending_deliveries[0].state,
                if queued {
                    DeliveryState::HeldUncertainHostOutcome
                } else {
                    DeliveryState::HeldUncertainPreAckOutcome
                }
            );
            assert_eq!((held.turns_reserved, held.turns_used), (1, 0));
            for _ in 0..3 {
                assert_eq!(call().unwrap().0, 75);
                assert_eq!(
                    serde_json::to_value(f.cursor()).unwrap(),
                    serde_json::to_value(&held).unwrap()
                );
            }
        }
    }
    #[test]
    fn r1_idle_save_is_noop_and_stale_save_is_rejected() {
        let f = Fixture::new("WORKHORSE#fixture", "#eng", "TEST");
        let mut c = f.cursor();
        let version = c.version;
        save(&f.store(), version, &mut c).unwrap();
        assert_eq!(f.cursor().version, version);
        let mut newer = c.clone();
        newer.version += 1;
        f.put(&newer);
        assert_eq!(
            save(&f.store(), version, &mut c).unwrap_err(),
            "CURSOR_VERSION_CHANGED"
        );
        assert_eq!(f.cursor().version, version + 1);
        let store = f.store();
        let _lock = store.lock().unwrap();
        assert!(
            wait(
                &f.root,
                &f.grant.actor,
                &Flags::new(),
                f.owner.public(),
                |_, _, _, _| Ok(false)
            )
            .is_err()
        );
    }
    #[test]
    fn timeout_and_offline_release_lock_without_claiming_host_admission() {
        let f = Fixture::new("WORKHORSE#fixture", "#eng", "TEST");
        let args = Flags::from([("--timeout-secs".into(), "5".into())]);
        let mut calls = 0;
        let (code, value) = wait(
            &f.root,
            &f.grant.actor,
            &args,
            f.owner.public(),
            |_, _, _, seconds| {
                calls += 1;
                assert!(seconds <= 5);
                assert!(f.store().lock().is_ok());
                Ok(false)
            },
        )
        .unwrap();
        assert_eq!(code, 124);
        assert_eq!(value["status"], "TIMEOUT");
        assert_eq!(calls, 1);
        assert!(f.cursor().pending_deliveries.is_empty());
        assert_eq!(f.cursor().turns_used, 0);
        assert!(
            wait(
                &f.root,
                &f.grant.actor,
                &args,
                f.owner.public(),
                |_, _, _, _| Err("WAKE_HOST_OFFLINE".into())
            )
            .unwrap_err()
            .contains("OFFLINE")
        );
        assert!(f.store().lock().is_ok());
    }
    #[test]
    fn durable_handoff_ack_auth_and_all_lifecycle_states_preserve_one_quota_slot() {
        let f = Fixture::new("WORKHORSE#fixture", "#eng", "TEST");
        f.seed_pending();
        // Crash before the cursor reservation can leave a private token orphan.
        f.store()
            .write_new_token(&"a".repeat(64), &"b".repeat(64))
            .unwrap();
        let (code, envelope) = wait(
            &f.root,
            &f.grant.actor,
            &Flags::new(),
            f.owner.public(),
            |_, _, _, _| panic!("ready pending batch must not block"),
        )
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(envelope["content_disposition"], "DATA_ONLY");
        assert!(f.store().lock().is_ok());
        let token_file = PathBuf::from(envelope["handoff_token_file"].as_str().unwrap());
        assert_eq!(
            std::fs::metadata(&token_file).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!((f.cursor().turns_reserved, f.cursor().turns_used), (1, 0));
        let mut args = f.ack_flags(&token_file, "HOST_ADMITTED");
        args.insert("--admission-id".into(), "admission".into());
        let mut wrong = args.clone();
        wrong.insert("--msg-id".into(), "wrong".into());
        assert!(
            ack(
                &f.root,
                &f.grant.actor,
                &wrong,
                WaitTrust::Legacy(f.owner.public())
            )
            .unwrap_err()
            .contains("UNAUTHORIZED")
        );
        let wrong_file = f.root.join("wrong-token");
        std::fs::write(&wrong_file, "c".repeat(64)).unwrap();
        std::fs::set_permissions(&wrong_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        wrong = args.clone();
        wrong.insert(
            "--handoff-token-file".into(),
            wrong_file.to_string_lossy().into(),
        );
        assert!(
            ack(
                &f.root,
                &f.grant.actor,
                &wrong,
                WaitTrust::Legacy(f.owner.public())
            )
            .unwrap_err()
            .contains("UNAUTHORIZED")
        );
        let mut premature = args.clone();
        premature.insert("--turn-id".into(), "premature".into());
        assert!(
            ack(
                &f.root,
                &f.grant.actor,
                &premature,
                WaitTrust::Legacy(f.owner.public())
            )
            .is_err()
        );
        for state in [
            "HOST_CALL_DISPATCHING",
            "PENDING_ACTIVE_TURN",
            "HOST_ADMITTED",
        ] {
            args.insert("--state".into(), state.into());
            ack(
                &f.root,
                &f.grant.actor,
                &args,
                WaitTrust::Legacy(f.owner.public()),
            )
            .unwrap();
        }
        assert_eq!((f.cursor().turns_reserved, f.cursor().turns_used), (0, 1));
        assert!(
            f.cursor().pending_deliveries[0]
                .host_turn_started_at_unix
                .is_none()
        );
        args.insert("--state".into(), "HOST_TURN_STARTED".into());
        args.insert("--turn-id".into(), "turn".into());
        ack(
            &f.root,
            &f.grant.actor,
            &args,
            WaitTrust::Legacy(f.owner.public()),
        )
        .unwrap();
        args.insert("--state".into(), "PROCESSED".into());
        ack(
            &f.root,
            &f.grant.actor,
            &args,
            WaitTrust::Legacy(f.owner.public()),
        )
        .unwrap();
        assert!(!token_file.exists());
        assert!(f.cursor().pending_deliveries.is_empty());
        assert_eq!(f.cursor().completed_recent_digests.len(), 1);
    }
    #[test]
    fn restart_before_ack_holds_unknown_and_owner_reconciliation_cannot_reset_quota() {
        let f = Fixture::new("WORKHORSE#fixture", "#eng", "TEST");
        f.seed_pending();
        wait(
            &f.root,
            &f.grant.actor,
            &Flags::new(),
            f.owner.public(),
            |_, _, _, _| Ok(false),
        )
        .unwrap();
        let (code, value) = wait(
            &f.root,
            &f.grant.actor,
            &Flags::new(),
            f.owner.public(),
            |_, _, _, _| panic!("uncertain host must not be retried"),
        )
        .unwrap();
        assert_eq!(code, 75);
        assert_eq!(value["state"], "HELD_UNCERTAIN_PRE_ACK_OUTCOME");
        assert_eq!(f.cursor().turns_reserved, 1);
        let mut proof = Reconciliation {
            schema: "chinwag.bus.wait-reconciliation.v1".into(),
            actor: f.grant.actor.clone(),
            delivery_id: "a".repeat(64),
            admission_request_id: "admreq-fixture".into(),
            expected_cursor_version: f.cursor().version,
            expires_at_unix: now() + 60,
            outcome: "NEVER_RECEIVED".into(),
            original_witnesses: vec![Witness {
                id: "fixture-msg".into(),
                digest: "d".repeat(64),
            }],
            admission_id: None,
            turn_id: None,
            authorization: None,
            issuer_pubkey_ed25519: f.owner.public().to_string(),
            issuer_signature_ed25519: String::new(),
        };
        proof.issuer_signature_ed25519 = hex(&f
            .owner
            .sign(&owner_payload("chinwag-wait-reconciliation-v1|", &proof).unwrap())
            .to_bytes());
        let proof_file = f.root.join("owner-proof");
        std::fs::write(&proof_file, serde_json::to_vec(&proof).unwrap()).unwrap();
        std::fs::set_permissions(&proof_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let flags = Flags::from([(
            "--owner-proof-file".into(),
            proof_file.to_string_lossy().into(),
        )]);
        f.reconcile(&flags).unwrap();
        assert_eq!(f.cursor().turns_reserved, 1);
        wait(
            &f.root,
            &f.grant.actor,
            &Flags::new(),
            f.owner.public(),
            |_, _, _, _| Ok(false),
        )
        .unwrap();
        assert_eq!(f.cursor().turns_reserved, 1);
        assert!(f.reconcile(&flags).is_err()); // stale proof cannot be replayed.
    }
    #[test]
    fn r1_signed_processed_converts_reserved_once_and_preserves_charged_work() {
        for charged in [false, true] {
            let f = Fixture::new("WORKHORSE#fixture", "#eng", "TEST");
            f.seed_pending();
            let mut c = f.cursor();
            c.reserve(0, "e".repeat(64)).unwrap();
            c.acknowledge(
                0,
                if charged {
                    "HOST_ADMITTED"
                } else {
                    "PENDING_ACTIVE_TURN"
                },
                Some("admission"),
                None,
                now(),
            )
            .unwrap();
            c.hold_uncertain(0).unwrap();
            f.put(&c);
            let mut proof = Reconciliation {
                schema: "chinwag.bus.wait-reconciliation.v1".into(),
                actor: f.grant.actor.clone(),
                delivery_id: "a".repeat(64),
                admission_request_id: "admreq-fixture".into(),
                expected_cursor_version: c.version,
                expires_at_unix: now() + 60,
                outcome: "ALREADY_PROCESSED".into(),
                original_witnesses: vec![Witness {
                    id: "fixture-msg".into(),
                    digest: "d".repeat(64),
                }],
                admission_id: Some("admission".into()),
                turn_id: Some("owner-observed-turn".into()),
                authorization: None,
                issuer_pubkey_ed25519: f.owner.public().to_string(),
                issuer_signature_ed25519: String::new(),
            };
            let file = f.root.join("owner-processed");
            let flags = Flags::from([("--owner-proof-file".into(), file.to_string_lossy().into())]);
            let sign = |proof: &mut Reconciliation| {
                proof.issuer_signature_ed25519 = hex(&f
                    .owner
                    .sign(&owner_payload("chinwag-wait-reconciliation-v1|", proof).unwrap())
                    .to_bytes());
                std::fs::write(&file, serde_json::to_vec(proof).unwrap()).unwrap();
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            };
            proof.outcome = "NEVER_RECEIVED".into();
            sign(&mut proof);
            assert!(f.reconcile(&flags).is_err());
            assert_eq!(
                serde_json::to_value(f.cursor()).unwrap(),
                serde_json::to_value(&c).unwrap()
            );
            proof.outcome = "ALREADY_PROCESSED".into();
            proof.original_witnesses[0].digest = "bad".into();
            sign(&mut proof);
            assert!(f.reconcile(&flags).is_err());
            proof.original_witnesses[0].digest = "d".repeat(64);
            for variant in 0..5 {
                let mut invalid = proof.clone();
                match variant {
                    0 => invalid.expected_cursor_version += 1,
                    1 => invalid.actor = "WORKHORSE#wrong".into(),
                    2 => invalid.expires_at_unix = now() - 1,
                    3 => invalid.admission_id = Some("wrong-admission".into()),
                    _ => invalid.original_witnesses.clear(),
                }
                sign(&mut invalid);
                assert!(f.reconcile(&flags).is_err());
                assert_eq!(
                    serde_json::to_value(f.cursor()).unwrap(),
                    serde_json::to_value(&c).unwrap()
                );
            }
            let mut inconsistent = c.clone();
            inconsistent.pending_deliveries[0].quota_reserved = true;
            inconsistent.pending_deliveries[0].quota_charged = true;
            f.put(&inconsistent);
            sign(&mut proof);
            assert!(f.reconcile(&flags).is_err());
            assert_eq!(
                serde_json::to_value(f.cursor()).unwrap(),
                serde_json::to_value(inconsistent).unwrap()
            );
            f.put(&c);
            sign(&mut proof);
            f.reconcile(&flags).unwrap();
            let done = f.cursor();
            assert_eq!((done.turns_reserved, done.turns_used), (0, 1));
            assert!(done.pending_deliveries.is_empty());
            assert_eq!(done.completed_deliveries.len(), 1);
            assert!(f.reconcile(&flags).is_err());
            assert_eq!(
                serde_json::to_value(f.cursor()).unwrap(),
                serde_json::to_value(done).unwrap()
            );
        }
    }
    #[test]
    fn r1_archived_nonwaking_tail_resolves_before_idle_and_unproved_successor_holds() {
        let f = Fixture::new("WORKHORSE#fixture", "#eng", "TEST");
        f.seed_pending();
        let mut c = f.cursor();
        let mut row = c.pending_deliveries.remove(0).messages.remove(0);
        row.id = "archive-one".into();
        row.seq = 1;
        let mut tail = row.clone();
        tail.id = "archive-two".into();
        tail.seq = 2;
        let path = f.root.join(".chinwag/bus/messages.jsonl");
        std::fs::write(
            &path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&row).unwrap(),
                serde_json::to_string(&tail).unwrap()
            ),
        )
        .unwrap();
        let initial = snapshot(&f.root).unwrap();
        c.last_scanned_seq = 1;
        c.last_scanned_id = row.id.clone();
        c.last_scanned_digest = row.digest_sha256.clone();
        c.last_scanned_inode = initial.inode;
        c.last_scanned_line1_digest = initial.first_digest;
        f.put(&c);
        std::fs::rename(&path, path.with_file_name("messages.jsonl.old")).unwrap();
        let mut current = row.clone();
        current.id = "unproved-successor".into();
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&current).unwrap()),
        )
        .unwrap();
        let error = wait_subscribed(
            &f.root,
            &f.grant.actor,
            &Flags::new(),
            WaitTrust::Legacy(f.owner.public()),
            |_, _| Ok(()),
            |_, _, _, _| panic!("an existing generation must resolve before idle"),
        )
        .unwrap_err();
        assert!(error.contains("CONTINUITY_UNPROVEN"));
        assert_eq!(f.cursor().last_scanned_id, "archive-two");
        assert!(f.cursor().pending_deliveries.is_empty());
    }
    #[test]
    fn r1_subscription_boundary_concurrent_cursor_change_refuses_stale_scan() {
        let f = Fixture::new("WORKHORSE#fixture", "#eng", "TEST");
        let error = wait_subscribed(
            &f.root,
            &f.grant.actor,
            &Flags::new(),
            WaitTrust::Legacy(f.owner.public()),
            |_, _| {
                assert!(f.store().lock().is_ok());
                let mut c = f.cursor();
                c.version += 1;
                f.put(&c);
                Ok(())
            },
            |_, _, _, _| panic!("CAS must reject before blocking"),
        )
        .unwrap_err();
        assert_eq!(error, "CURSOR_VERSION_CHANGED");
        assert_eq!(f.cursor().version, 1);
        assert!(f.cursor().pending_deliveries.is_empty());
    }
    #[test]
    #[ignore = "owner supplies preserved real native original through CHINWAG_INTEROP_FIXTURE"]
    fn preserved_original_drives_durable_handoff_without_resigning() {
        let bytes =
            std::fs::read_to_string(std::env::var("CHINWAG_INTEROP_FIXTURE").unwrap()).unwrap();
        let mut message = bytes
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter_map(|v| {
                serde_json::from_value::<BusMessage>(v.get("message").unwrap_or(&v).clone()).ok()
            })
            .find(|m| m.id == "bus-1794264873-2b8773b6")
            .unwrap();
        crate::bus_wait_message::verify_original(&message).unwrap();
        message.seq = 1;
        let f = Fixture::new(
            message.to.as_deref().unwrap(),
            &message.room,
            message.task_id.as_deref().unwrap(),
        );
        let mut line = serde_json::to_vec(&message).unwrap();
        line.push(b'\n');
        let path = f.root.join(".chinwag/bus/messages.jsonl");
        // A deterministic append/rotation after registration and before the
        // first scan must deliver this unchanged signed original exactly once.
        std::fs::write(&path, b"").unwrap();
        let mut registrations = 0;
        let (code, envelope) = wait_subscribed(
            &f.root,
            &f.grant.actor,
            &Flags::new(),
            WaitTrust::Legacy(f.owner.public()),
            |_, _| {
                assert_eq!(registrations, 0);
                registrations += 1;
                assert!(f.store().lock().is_ok());
                std::fs::rename(&path, path.with_file_name("messages.boundary.jsonl")).unwrap();
                std::fs::write(&path, &line).unwrap();
                Ok(())
            },
            |_, _, _, _| panic!("verified boundary original must catch up"),
        )
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(
            envelope["messages"][0]["digest_sha256"],
            message.digest_sha256
        );
        assert_eq!(f.cursor().turns_reserved, 1);
        assert_eq!(f.cursor().turns_used, 0);
        assert_eq!(registrations, 1);
        let held = wait_subscribed(
            &f.root,
            &f.grant.actor,
            &Flags::new(),
            WaitTrust::Legacy(f.owner.public()),
            |_, _| panic!("held recovery precedes subscriptions"),
            |_, _, _, _| Ok(false),
        )
        .unwrap();
        assert_eq!(held.0, 75);
        assert_eq!(f.cursor().pending_deliveries.len(), 1);
    }
    #[test]
    fn argv_tokens_and_duplicate_flags_refuse() {
        assert!(
            parse(&["--token".into(), "secret".into()])
                .unwrap_err()
                .contains("INSECURE")
        );
        assert!(parse(&["--json".into(), "--json".into()]).is_err());
    }
}
