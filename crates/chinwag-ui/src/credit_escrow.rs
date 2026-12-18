// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0
//! Atomic credit escrow: credits are held before a paid step runs, never tallied afterwards.
//!
//! Every metered hop moves through one ledger row:
//!
//! ```text
//! Reserved ──► Executing ──► Settled
//!     │            │
//!     └────────────┴───────► Refunded
//! ```
//!
//! - **Reserve** holds the hop's maximum cost against the run's limit. The check and the insert
//!   are one `BEGIN IMMEDIATE` transaction, so parallel lanes cannot all pass a stale balance.
//! - **Executing** is recorded before the paid call is made. A caller may make the call only
//!   after this transition commits.
//! - **Settle** records what the call actually cost (never more than was held) and releases the
//!   rest. **Refund** releases the whole hold.
//!
//! The row's primary key is the hop's identity, `(run, node, attempt, hop_seq)`. Repeating a
//! reservation is therefore a replay that reports the row's current state, and two different
//! paid calls can never share a key.
//!
//! After a crash, [`CreditEscrow::recover_orphaned_reservations`] refunds every hop still
//! `Reserved` (its paid call cannot have started) and reports every hop still `Executing` (its
//! paid call may or may not have happened, so its hold stays until the caller reconciles it).
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::{fmt, path::Path, time::Duration};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS escrow_runs (
    run_id      TEXT    PRIMARY KEY NOT NULL,
    max_credits INTEGER NOT NULL CHECK (max_credits >= 0)
) STRICT;
CREATE TABLE IF NOT EXISTS escrow_hops (
    run_id   TEXT    NOT NULL REFERENCES escrow_runs (run_id),
    node_id  TEXT    NOT NULL,
    attempt  INTEGER NOT NULL CHECK (attempt >= 0),
    hop_seq  INTEGER NOT NULL CHECK (hop_seq >= 0),
    reserved INTEGER NOT NULL CHECK (reserved > 0),
    settled  INTEGER CHECK (settled IS NULL OR (settled >= 0 AND settled <= reserved)),
    state    TEXT    NOT NULL CHECK (state IN ('reserved', 'executing', 'settled', 'refunded')),
    CHECK ((state = 'settled') = (settled IS NOT NULL)),
    PRIMARY KEY (run_id, node_id, attempt, hop_seq)
) STRICT, WITHOUT ROWID;
";

/// Credits a run has committed: live holds at their full amount, settled hops at their actual cost.
const COMMITTED_SQL: &str = "
SELECT
    COALESCE(SUM(CASE WHEN state IN ('reserved', 'executing') THEN reserved ELSE 0 END), 0),
    COALESCE(SUM(CASE WHEN state = 'settled' THEN settled ELSE 0 END), 0)
FROM escrow_hops WHERE run_id = ?1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopState {
    Reserved,
    Executing,
    Settled,
    Refunded,
}

impl HopState {
    /// The whole state machine. Settled and Refunded are terminal.
    pub fn can_become(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Reserved, Self::Executing)
                | (Self::Executing, Self::Settled)
                | (Self::Reserved | Self::Executing, Self::Refunded)
        )
    }

    fn as_sql(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Executing => "executing",
            Self::Settled => "settled",
            Self::Refunded => "refunded",
        }
    }

    fn from_sql(text: &str) -> Result<Self, EscrowError> {
        match text {
            "reserved" => Ok(Self::Reserved),
            "executing" => Ok(Self::Executing),
            "settled" => Ok(Self::Settled),
            "refunded" => Ok(Self::Refunded),
            _ => Err(EscrowError::Storage("unknown hop state".to_owned())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscrowError {
    InvalidId,
    InvalidAmount,
    UnknownRun,
    RunLimitMismatch { existing: u64 },
    IdempotencyConflict,
    OverSpend { requested: u64, available: u64 },
    UnknownHop,
    InvalidTransition { from: HopState, to: HopState },
    SettleExceedsReservation { reserved: u64, requested: u64 },
    Storage(String),
}

impl fmt::Display for EscrowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId => {
                f.write_str("Run and step names must be 1 to 128 letters, digits, '.', '-' or '_'.")
            }
            Self::InvalidAmount => f.write_str("A credit amount must be a positive whole number."),
            Self::UnknownRun => f.write_str("This run has no credit limit yet."),
            Self::RunLimitMismatch { existing } => {
                write!(f, "This run already has a limit of {existing} credits.")
            }
            Self::IdempotencyConflict => {
                f.write_str("This step was already reserved with a different amount.")
            }
            Self::OverSpend {
                requested,
                available,
            } => write!(
                f,
                "This step needs {requested} credits but only {available} remain under the run's limit."
            ),
            Self::UnknownHop => f.write_str("No credits are reserved for this step."),
            Self::InvalidTransition { from, to } => write!(
                f,
                "A step that is {} cannot become {}.",
                from.as_sql(),
                to.as_sql()
            ),
            Self::SettleExceedsReservation {
                reserved,
                requested,
            } => write!(
                f,
                "Cannot settle {requested} credits against a reservation of {reserved}."
            ),
            Self::Storage(detail) => write!(f, "The credit ledger could not be updated: {detail}."),
        }
    }
}

impl std::error::Error for EscrowError {}

impl From<rusqlite::Error> for EscrowError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

/// Identity of one metered hop, and its idempotency key. Two paid calls made by the same node
/// attempt differ in `hop_seq`, so each needs its own hold.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HopKey {
    run_id: String,
    node_id: String,
    attempt: u32,
    hop_seq: u32,
}

impl HopKey {
    pub fn new(
        run_id: &str,
        node_id: &str,
        attempt: u32,
        hop_seq: u32,
    ) -> Result<Self, EscrowError> {
        Ok(Self {
            run_id: valid_id(run_id)?.to_owned(),
            node_id: valid_id(node_id)?.to_owned(),
            attempt,
            hop_seq,
        })
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// `run:node:attempt:hop_seq`, for the billing provider. Unambiguous because ids exclude `:`.
    pub fn transaction_id(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.run_id, self.node_id, self.attempt, self.hop_seq
        )
    }
}

fn valid_id(id: &str) -> Result<&str, EscrowError> {
    let valid = (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if valid {
        Ok(id)
    } else {
        Err(EscrowError::InvalidId)
    }
}

fn to_sql(credits: u64) -> Result<i64, EscrowError> {
    i64::try_from(credits).map_err(|_| EscrowError::InvalidAmount)
}

fn from_sql(credits: i64) -> Result<u64, EscrowError> {
    u64::try_from(credits).map_err(|_| EscrowError::Storage("negative credit amount".to_owned()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub key: HopKey,
    pub reserved: u64,
    pub settled: Option<u64>,
    pub state: HopState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveOutcome {
    /// A new hold was placed.
    Created,
    /// This key already had a hold of the same amount; nothing changed. Act on `state`.
    Replayed { state: HopState },
}

/// `held + spent + available == max_credits`, always.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunBalance {
    pub max_credits: u64,
    /// Held by hops that are `Reserved` or `Executing`.
    pub held: u64,
    /// Actual cost of `Settled` hops.
    pub spent: u64,
    pub available: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recovery {
    /// Hops that were still `Reserved`; their holds are released.
    pub refunded: Vec<HopKey>,
    /// Hops that were `Executing`. Their holds stay until each is settled or refunded.
    pub unresolved: Vec<Hop>,
}

pub struct CreditEscrow {
    conn: Connection,
}

impl CreditEscrow {
    /// Open or create the ledger file. A new file is created owner-only on Unix.
    pub fn open(path: &Path) -> Result<Self, EscrowError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .map_err(|error| EscrowError::Storage(error.kind().to_string()))?;
        }
        Self::prepare(Connection::open(path)?)
    }

    /// A ledger that lives only as long as this value. For tests and dry runs.
    pub fn open_in_memory() -> Result<Self, EscrowError> {
        Self::prepare(Connection::open_in_memory()?)
    }

    fn prepare(conn: Connection) -> Result<Self, EscrowError> {
        conn.busy_timeout(Duration::from_secs(10))?;
        // Durability over throughput: a committed hold must survive power loss.
        conn.pragma_update(None, "synchronous", "EXTRA")?;
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    fn write(&mut self) -> Result<Transaction<'_>, EscrowError> {
        Ok(self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    /// Set the run's credit limit. Repeating the same limit is a no-op; a different limit is an
    /// error, because raising a limit is a separate, human-approved action.
    pub fn open_run(&mut self, run_id: &str, max_credits: u64) -> Result<(), EscrowError> {
        let run_id = valid_id(run_id)?;
        let max = to_sql(max_credits)?;
        let tx = self.write()?;
        tx.execute(
            "INSERT INTO escrow_runs (run_id, max_credits) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
            params![run_id, max],
        )?;
        let existing = run_limit(&tx, run_id)?.ok_or(EscrowError::UnknownRun)?;
        if existing != max_credits {
            return Err(EscrowError::RunLimitMismatch { existing });
        }
        Ok(tx.commit()?)
    }

    /// Hold `amount` credits for this hop, or fail without holding anything.
    pub fn reserve(&mut self, key: &HopKey, amount: u64) -> Result<ReserveOutcome, EscrowError> {
        if amount == 0 {
            return Err(EscrowError::InvalidAmount);
        }
        let amount_sql = to_sql(amount)?;
        let tx = self.write()?;
        if let Some(existing) = load(&tx, key)? {
            return if existing.reserved == amount {
                Ok(ReserveOutcome::Replayed {
                    state: existing.state,
                })
            } else {
                Err(EscrowError::IdempotencyConflict)
            };
        }
        let available = balance(&tx, &key.run_id)?.available;
        if amount > available {
            return Err(EscrowError::OverSpend {
                requested: amount,
                available,
            });
        }
        tx.execute(
            "INSERT INTO escrow_hops (run_id, node_id, attempt, hop_seq, reserved, state)
             VALUES (?1, ?2, ?3, ?4, ?5, 'reserved')",
            params![
                key.run_id,
                key.node_id,
                key.attempt,
                key.hop_seq,
                amount_sql
            ],
        )?;
        tx.commit()?;
        Ok(ReserveOutcome::Created)
    }

    /// Record that the paid call is about to be made. Make the call only if this returns `Ok`.
    pub fn begin_execution(&mut self, key: &HopKey) -> Result<(), EscrowError> {
        self.transition(key, HopState::Executing, None)
    }

    /// Record the call's actual cost and release the remainder of the hold.
    pub fn settle(&mut self, key: &HopKey, actual: u64) -> Result<(), EscrowError> {
        self.transition(key, HopState::Settled, Some(actual))
    }

    /// Release the whole hold: the call was never made, or definitely did not succeed.
    pub fn refund(&mut self, key: &HopKey) -> Result<(), EscrowError> {
        self.transition(key, HopState::Refunded, None)
    }

    fn transition(
        &mut self,
        key: &HopKey,
        to: HopState,
        settled: Option<u64>,
    ) -> Result<(), EscrowError> {
        let tx = self.write()?;
        let hop = load(&tx, key)?.ok_or(EscrowError::UnknownHop)?;
        if !hop.state.can_become(to) {
            return Err(EscrowError::InvalidTransition {
                from: hop.state,
                to,
            });
        }
        if let Some(requested) = settled.filter(|actual| *actual > hop.reserved) {
            return Err(EscrowError::SettleExceedsReservation {
                reserved: hop.reserved,
                requested,
            });
        }
        let settled_sql = settled.map(to_sql).transpose()?;
        let changed = tx.execute(
            "UPDATE escrow_hops SET state = ?5, settled = ?6
             WHERE run_id = ?1 AND node_id = ?2 AND attempt = ?3 AND hop_seq = ?4 AND state = ?7",
            params![
                key.run_id,
                key.node_id,
                key.attempt,
                key.hop_seq,
                to.as_sql(),
                settled_sql,
                hop.state.as_sql()
            ],
        )?;
        if changed != 1 {
            return Err(EscrowError::Storage(
                "hop changed during transition".to_owned(),
            ));
        }
        Ok(tx.commit()?)
    }

    pub fn hop(&self, key: &HopKey) -> Result<Option<Hop>, EscrowError> {
        load(&self.conn, key)
    }

    pub fn balance(&self, run_id: &str) -> Result<RunBalance, EscrowError> {
        balance(&self.conn, valid_id(run_id)?)
    }

    /// Call once at startup, before any new work is reserved. Refunds every hop left `Reserved`
    /// and lists every hop left `Executing`. If another process is still working against this
    /// ledger, its un-started hops are refunded too; its `begin_execution` then fails and the
    /// paid call is not made.
    pub fn recover_orphaned_reservations(&mut self) -> Result<Recovery, EscrowError> {
        let tx = self.write()?;
        let refunded = hops_in_state(&tx, HopState::Reserved)?
            .into_iter()
            .map(|hop| hop.key)
            .collect();
        tx.execute(
            "UPDATE escrow_hops SET state = 'refunded' WHERE state = 'reserved'",
            [],
        )?;
        let unresolved = hops_in_state(&tx, HopState::Executing)?;
        tx.commit()?;
        Ok(Recovery {
            refunded,
            unresolved,
        })
    }
}

type HopRow = (String, String, u32, u32, i64, Option<i64>, String);

const HOP_COLUMNS: &str = "run_id, node_id, attempt, hop_seq, reserved, settled, state";

fn read_hop_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<HopRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
    ))
}

fn hop_from_row(row: HopRow) -> Result<Hop, EscrowError> {
    let (run_id, node_id, attempt, hop_seq, reserved, settled, state) = row;
    Ok(Hop {
        key: HopKey {
            run_id,
            node_id,
            attempt,
            hop_seq,
        },
        reserved: from_sql(reserved)?,
        settled: settled.map(from_sql).transpose()?,
        state: HopState::from_sql(&state)?,
    })
}

fn load(conn: &Connection, key: &HopKey) -> Result<Option<Hop>, EscrowError> {
    conn.query_row(
        &format!(
            "SELECT {HOP_COLUMNS} FROM escrow_hops
             WHERE run_id = ?1 AND node_id = ?2 AND attempt = ?3 AND hop_seq = ?4"
        ),
        params![key.run_id, key.node_id, key.attempt, key.hop_seq],
        read_hop_row,
    )
    .optional()?
    .map(hop_from_row)
    .transpose()
}

fn hops_in_state(conn: &Connection, state: HopState) -> Result<Vec<Hop>, EscrowError> {
    let mut statement = conn.prepare(&format!(
        "SELECT {HOP_COLUMNS} FROM escrow_hops WHERE state = ?1
         ORDER BY run_id, node_id, attempt, hop_seq"
    ))?;
    let rows = statement.query_map([state.as_sql()], read_hop_row)?;
    rows.map(|row| hop_from_row(row?)).collect()
}

fn run_limit(conn: &Connection, run_id: &str) -> Result<Option<u64>, EscrowError> {
    conn.query_row(
        "SELECT max_credits FROM escrow_runs WHERE run_id = ?1",
        [run_id],
        |row| row.get::<_, i64>(0),
    )
    .optional()?
    .map(from_sql)
    .transpose()
}

fn balance(conn: &Connection, run_id: &str) -> Result<RunBalance, EscrowError> {
    let max_credits = run_limit(conn, run_id)?.ok_or(EscrowError::UnknownRun)?;
    let (held, spent): (i64, i64) = conn.query_row(COMMITTED_SQL, [run_id], |row| {
        Ok((row.get(0)?, row.get(1)?))
    })?;
    let (held, spent) = (from_sql(held)?, from_sql(spent)?);
    let available = held
        .checked_add(spent)
        .and_then(|committed| max_credits.checked_sub(committed))
        .ok_or_else(|| EscrowError::Storage("run is over its limit".to_owned()))?;
    Ok(RunBalance {
        max_credits,
        held,
        spent,
        available,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_machine_allows_exactly_four_transitions() {
        use HopState::{Executing, Refunded, Reserved, Settled};
        let all = [Reserved, Executing, Settled, Refunded];
        let allowed = [
            (Reserved, Executing),
            (Executing, Settled),
            (Reserved, Refunded),
            (Executing, Refunded),
        ];
        for from in all {
            for to in all {
                assert_eq!(
                    from.can_become(to),
                    allowed.contains(&(from, to)),
                    "{from:?} -> {to:?}"
                );
            }
            assert_eq!(HopState::from_sql(from.as_sql()).unwrap(), from);
        }
        assert!(HopState::from_sql("paid").is_err());
    }

    #[test]
    fn the_schema_itself_refuses_states_the_code_never_writes() {
        let escrow = CreditEscrow::open_in_memory().unwrap();
        escrow
            .conn
            .execute("INSERT INTO escrow_runs VALUES ('run', 150)", [])
            .unwrap();
        for row in [
            "('run', 'n', 1, 0, 50, NULL, 'paid')",
            "('run', 'n', 1, 0, 0, NULL, 'reserved')",
            "('run', 'n', 1, 0, -5, NULL, 'reserved')",
            "('run', 'n', 1, 0, 50, 51, 'settled')",
            "('run', 'n', 1, 0, 50, NULL, 'settled')",
            "('run', 'n', 1, 0, 50, 10, 'refunded')",
            "('run', 'n', -1, 0, 50, NULL, 'reserved')",
            "('other-run', 'n', 1, 0, 50, NULL, 'reserved')",
        ] {
            let inserted = escrow
                .conn
                .execute(&format!("INSERT INTO escrow_hops VALUES {row}"), []);
            assert!(inserted.is_err(), "{row}");
        }
        assert!(
            escrow
                .conn
                .execute("INSERT INTO escrow_runs VALUES ('negative', -1)", [])
                .is_err()
        );
    }
}
