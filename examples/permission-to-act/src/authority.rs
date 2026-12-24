//! Synthetic offline policy for already authenticated claims. The caller must
//! supply a trusted UTC clock (seconds), match command scope, and claim replay
//! IDs separately. A decision is valid only at the sampled instant.
//!
//! Keep the private directory, stable lock and both checkpoints under receiver
//! control. Disagreement stops the receiver. Rolling both copies back together
//! or freezing a trusted clock is outside this model.
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::DirBuilderExt,
    path::Path,
};

pub const MAX_GRANT_TTL: u64 = 600;
pub const MAX_SNAPSHOT_AGE: u64 = 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerId(pub [u8; 32]); // pinned signing identity, never a display name

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub issuer: IssuerId,
    pub min_epoch: u64,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub issuer: IssuerId,
    pub epoch: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub issuer: IssuerId,
    pub epoch: u64,
    pub target: &'a str,
    pub not_before: u64,
    pub expires_at: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    StateUnavailable,
    NoTrustedTime,
    ClockRollback,
    UnknownIssuer,
    WrongTarget,
    EpochRollback,
    SnapshotRequired,
    StaleSnapshot,
    InvalidLifetime,
    NotYetValid,
    Expired,
}

type Decision = Result<(), Refusal>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Issuer {
    pin: Pin,
    snapshot: Option<Snapshot>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    target: String,
    time_floor: u64,
    issuers: Vec<Issuer>,
}

impl State {
    fn issuer(&mut self, id: IssuerId) -> Result<&mut Issuer, Refusal> {
        self.issuers
            .iter_mut()
            .find(|i| i.pin.issuer == id)
            .ok_or(Refusal::UnknownIssuer)
    }

    fn load(dir: &Path) -> io::Result<Self> {
        let read = |name: &str| -> io::Result<Vec<u8>> {
            let path = dir.join(name);
            let meta = path.symlink_metadata()?;
            if !meta.is_file() || meta.len() > 65536 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            fs::read(path)
        };
        let bytes = read("state")?;
        if bytes != read("guard")? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let state: Self = serde_json::from_slice(&bytes)?;
        if state.version != 1
            || state.issuers.iter().any(|i| {
                i.snapshot
                    .is_some_and(|s| s.issuer != i.pin.issuer || s.epoch != i.pin.min_epoch)
            })
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(state)
    }

    fn save(&self, dir: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(self)?;
        for name in ["state", "guard"] {
            let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
            tmp.write_all(&bytes)?;
            tmp.as_file().sync_all()?;
            tmp.persist(dir.join(name))?;
        }
        File::open(dir)?.sync_all()
    }
}

/// Explicit, one-time enrollment in an existing trusted parent directory.
/// Requires a fresh snapshot before any grant can pass.
pub fn provision(root: &Path, target: &str, pins: &[Pin]) -> io::Result<()> {
    if !(1..=32).contains(&target.len())
        || !target
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        || !(1..=64).contains(&pins.len())
        || pins
            .iter()
            .enumerate()
            .any(|(n, p)| p.min_epoch == 0 || pins[..n].iter().any(|q| p.issuer == q.issuer))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let dir = root.join("authority");
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    State {
        version: 1,
        target: target.to_owned(),
        time_floor: 0,
        issuers: pins
            .iter()
            .map(|&pin| Issuer {
                pin,
                snapshot: None,
            })
            .collect(),
    }
    .save(&dir)?;
    File::create_new(dir.join("lock"))?.sync_all()?;
    File::open(dir)?.sync_all()?;
    File::open(root)?.sync_all()
}

fn decide(
    root: &Path,
    clock: impl FnOnce() -> Option<u64>,
    check: impl FnOnce(&mut State, u64) -> Decision,
) -> Decision {
    let dir = root.join("authority");
    let path = dir.join("lock");
    if !dir.symlink_metadata().is_ok_and(|m| m.is_dir())
        || !path.symlink_metadata().is_ok_and(|m| m.is_file())
    {
        return Err(Refusal::StateUnavailable);
    }
    let lock = File::open(path).map_err(|_| Refusal::StateUnavailable)?;
    lock.lock().map_err(|_| Refusal::StateUnavailable)?;
    let mut state = State::load(&dir).map_err(|_| Refusal::StateUnavailable)?;
    let now = clock().ok_or(Refusal::NoTrustedTime)?;
    if now < state.time_floor {
        return Err(Refusal::ClockRollback);
    }
    // Persist even a refused observation. Otherwise an expired grant could
    // become usable again after a restart with a regressed clock.
    state.time_floor = now;
    let decision = check(&mut state, now);
    state.save(&dir).map_err(|_| Refusal::StateUnavailable)?;
    decision
}

impl Snapshot {
    fn fresh(self, now: u64) -> Decision {
        if now < self.issued_at
            || now >= self.expires_at
            || now - self.issued_at >= MAX_SNAPSHOT_AGE
        {
            return Err(Refusal::StaleSnapshot);
        }
        Ok(())
    }
}

/// Install an independently verified issuer update. Grants cannot ratchet
/// their own epoch. An older snapshot cannot replace a newer one.
pub fn refresh(root: &Path, next: Snapshot, clock: impl FnOnce() -> Option<u64>) -> Decision {
    decide(root, clock, |state, now| {
        let issuer = state.issuer(next.issuer)?;
        if next.epoch < issuer.pin.min_epoch {
            return Err(Refusal::EpochRollback);
        }
        next.fresh(now)?;
        if issuer.snapshot.is_some_and(|old| {
            next.issued_at < old.issued_at
                || (next.issued_at == old.issued_at
                    && next.epoch == old.epoch
                    && next.expires_at != old.expires_at)
        }) {
            return Err(Refusal::StaleSnapshot);
        }
        issuer.pin.min_epoch = next.epoch;
        issuer.snapshot = Some(next);
        Ok(())
    })
}

/// Check an independently verified grant against the latest installed snapshot.
pub fn validate(root: &Path, grant: Grant<'_>, clock: impl FnOnce() -> Option<u64>) -> Decision {
    decide(root, clock, |state, now| {
        if grant.target != state.target {
            return Err(Refusal::WrongTarget);
        }
        let issuer = state.issuer(grant.issuer)?;
        if grant.epoch < issuer.pin.min_epoch {
            return Err(Refusal::EpochRollback);
        }
        let snapshot = issuer.snapshot.ok_or(Refusal::SnapshotRequired)?;
        if grant.epoch != snapshot.epoch {
            return Err(Refusal::SnapshotRequired);
        }
        snapshot.fresh(now)?;
        if grant.expires_at <= grant.not_before
            || grant.expires_at - grant.not_before > MAX_GRANT_TTL
        {
            return Err(Refusal::InvalidLifetime);
        }
        if now < grant.not_before {
            return Err(Refusal::NotYetValid);
        }
        if now >= grant.expires_at {
            return Err(Refusal::Expired);
        }
        Ok(())
    })
}
