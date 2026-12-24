//! One in-memory controller per simulated target. The caller supplies trusted
//! monotonic ticks and checks the grant before every further operation.
//! A stop requests fencing. Only a separate observation makes the target free.
use std::sync::Arc;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidTarget,
    Busy,
    InvalidLifetime,
    ClockRegression,
    Exhausted,
    Stale,
    Expired,
    WrongScope,
    AlreadyDispatched,
    NotRunning,
    Stopping,
    StopRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Reserved,
    Running,
    Stopping,
}

// Allocation identity keeps even identical grants from distinct controllers apart.
#[derive(Debug, Clone)]
pub struct Grant(Arc<Owner>);

#[derive(Debug)]
struct Owner {
    worker: u64,
    generation: u64,
    digest: [u8; 32],
    expires: u64,
}

impl Grant {
    pub fn worker(&self) -> u64 {
        self.0.worker
    }

    pub fn generation(&self) -> u64 {
        self.0.generation
    }
}

struct Active {
    grant: Grant,
    phase: Phase,
}

pub struct Controller {
    target: String,
    last_tick: u64,
    generation: u64,
    active: Option<Active>,
}

impl Controller {
    pub fn new(target: &str) -> Result<Self, Error> {
        if !(1..=32).contains(&target.len())
            || !target
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err(Error::InvalidTarget);
        }
        Ok(Self {
            target: target.into(),
            last_tick: 0,
            generation: 0,
            active: None,
        })
    }

    /// Last observed state, never permission to act.
    pub fn phase(&self) -> Option<Phase> {
        self.active.as_ref().map(|a| a.phase)
    }

    pub fn acquire(
        &mut self,
        worker: u64,
        digest: [u8; 32],
        now: u64,
        ttl: u64,
    ) -> Result<Grant, Error> {
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        if now < self.last_tick {
            return Err(Error::ClockRegression);
        }
        let expires = now
            .checked_add(ttl)
            .filter(|&end| end > now)
            .ok_or(Error::InvalidLifetime)?;
        self.generation = self.generation.checked_add(1).ok_or(Error::Exhausted)?;
        self.last_tick = now;
        let grant = Grant(Arc::new(Owner {
            worker,
            generation: self.generation,
            digest,
            expires,
        }));
        self.active = Some(Active {
            grant: grant.clone(),
            phase: Phase::Reserved,
        });
        Ok(grant)
    }

    fn current(&mut self, grant: &Grant) -> Result<&mut Active, Error> {
        self.active
            .as_mut()
            .filter(|a| Arc::ptr_eq(&a.grant.0, &grant.0))
            .ok_or(Error::Stale)
    }

    fn validate(&mut self, grant: &Grant, now: u64) -> Result<(), Error> {
        let last = self.last_tick;
        let active = self.current(grant)?;
        if active.phase == Phase::Stopping {
            return Err(Error::Stopping);
        }
        if now < last {
            active.phase = Phase::Stopping;
            return Err(Error::ClockRegression);
        }
        self.last_tick = now;
        if now >= grant.0.expires {
            self.stop(grant)?;
            return Err(Error::Expired);
        }
        Ok(())
    }

    /// Admit the simulated operation once, bound to the exact target and digest.
    pub fn dispatch(
        &mut self,
        grant: &Grant,
        target: &str,
        digest: [u8; 32],
        now: u64,
    ) -> Result<(), Error> {
        self.validate(grant, now)?;
        let matches = self.target == target && grant.0.digest == digest;
        let active = self.current(grant)?;
        if !matches {
            active.phase = Phase::Stopping;
            return Err(Error::WrongScope);
        }
        if active.phase == Phase::Running {
            return Err(Error::AlreadyDispatched);
        }
        active.phase = Phase::Running;
        Ok(())
    }

    pub fn check(&mut self, grant: &Grant, now: u64) -> Result<(), Error> {
        self.validate(grant, now)?;
        if self.phase() != Some(Phase::Running) {
            return Err(Error::NotRunning);
        }
        Ok(())
    }

    /// On loss, cancellation or completion, including before dispatch.
    pub fn stop(&mut self, grant: &Grant) -> Result<(), Error> {
        self.current(grant)?.phase = Phase::Stopping;
        Ok(())
    }

    /// The caller must independently observe this worker and generation idle.
    /// A timeout, lost contact or a stop request alone cannot establish this.
    pub fn observe_quiescence(&mut self, grant: &Grant) -> Result<(), Error> {
        if self.current(grant)?.phase != Phase::Stopping {
            return Err(Error::StopRequired);
        }
        self.active = None;
        Ok(())
    }
}
