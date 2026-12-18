// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0
#![cfg(all(feature = "server", not(target_arch = "wasm32")))]
use chinwag_ui::credit_escrow::{
    CreditEscrow, EscrowError, HopKey, HopState, ReserveOutcome, RunBalance,
};
use std::{path::Path, sync::Barrier, thread};

const RUN: &str = "run-7f3a";

fn hop(node: &str, hop_seq: u32) -> HopKey {
    HopKey::new(RUN, node, 1, hop_seq).unwrap()
}

fn ledger(max_credits: u64) -> CreditEscrow {
    let mut escrow = CreditEscrow::open_in_memory().unwrap();
    escrow.open_run(RUN, max_credits).unwrap();
    escrow
}

fn balance(escrow: &CreditEscrow) -> (u64, u64, u64) {
    let RunBalance {
        max_credits,
        held,
        spent,
        available,
    } = escrow.balance(RUN).unwrap();
    assert_eq!(held + spent + available, max_credits);
    (held, spent, available)
}

fn invalid(from: HopState, to: HopState) -> Result<(), EscrowError> {
    Err(EscrowError::InvalidTransition { from, to })
}

#[test]
fn reserve_execute_settle_releases_the_unspent_remainder() {
    let mut escrow = ledger(150);
    let key = hop("fork", 0);

    assert_eq!(escrow.reserve(&key, 50), Ok(ReserveOutcome::Created));
    assert_eq!(balance(&escrow), (50, 0, 100));
    assert_eq!(escrow.hop(&key).unwrap().unwrap().state, HopState::Reserved);

    escrow.begin_execution(&key).unwrap();
    assert_eq!(balance(&escrow), (50, 0, 100));

    escrow.settle(&key, 30).unwrap();
    assert_eq!(balance(&escrow), (0, 30, 120));
    let settled = escrow.hop(&key).unwrap().unwrap();
    assert_eq!(
        (settled.state, settled.reserved, settled.settled),
        (HopState::Settled, 50, Some(30))
    );
}

#[test]
fn refund_releases_the_whole_hold_before_or_during_execution() {
    let mut escrow = ledger(150);
    let (never_started, failed) = (hop("a", 0), hop("b", 0));
    escrow.reserve(&never_started, 60).unwrap();
    escrow.reserve(&failed, 60).unwrap();
    escrow.begin_execution(&failed).unwrap();
    assert_eq!(balance(&escrow), (120, 0, 30));

    escrow.refund(&never_started).unwrap();
    escrow.refund(&failed).unwrap();
    assert_eq!(balance(&escrow), (0, 0, 150));
    assert_eq!(escrow.hop(&failed).unwrap().unwrap().settled, None);
}

#[test]
fn over_spend_is_rejected_before_anything_is_held() {
    let mut escrow = ledger(150);
    escrow.reserve(&hop("a", 0), 100).unwrap();

    assert_eq!(
        escrow.reserve(&hop("b", 0), 51),
        Err(EscrowError::OverSpend {
            requested: 51,
            available: 50
        })
    );
    assert_eq!(escrow.hop(&hop("b", 0)), Ok(None));
    assert_eq!(balance(&escrow), (100, 0, 50));

    // Exactly the remainder is fine; one credit more is not.
    assert_eq!(
        escrow.reserve(&hop("c", 0), 50),
        Ok(ReserveOutcome::Created)
    );
    assert_eq!(
        escrow.reserve(&hop("d", 0), 1),
        Err(EscrowError::OverSpend {
            requested: 1,
            available: 0
        })
    );

    // Settled spend still counts; only the unspent remainder comes back.
    escrow.begin_execution(&hop("a", 0)).unwrap();
    escrow.settle(&hop("a", 0), 90).unwrap();
    assert_eq!(balance(&escrow), (50, 90, 10));
    assert_eq!(
        escrow.reserve(&hop("d", 0), 11),
        Err(EscrowError::OverSpend {
            requested: 11,
            available: 10
        })
    );
    assert_eq!(
        escrow.reserve(&hop("d", 0), 10),
        Ok(ReserveOutcome::Created)
    );
}

#[test]
fn a_loop_of_paid_calls_in_one_attempt_needs_a_hold_per_call() {
    // Forty 15-credit calls from one node attempt against a 150-credit limit.
    let mut escrow = ledger(150);
    let outcomes: Vec<_> = (0..40)
        .map(|seq| escrow.reserve(&hop("fork-loop", seq), 15))
        .collect();

    assert!(
        outcomes[..10]
            .iter()
            .all(|o| *o == Ok(ReserveOutcome::Created))
    );
    assert!(outcomes[10..].iter().all(|o| matches!(
        o,
        Err(EscrowError::OverSpend {
            requested: 15,
            available: 0
        })
    )));
    assert_eq!(balance(&escrow), (150, 0, 0));
    assert_eq!(
        hop("fork-loop", 7).transaction_id(),
        "run-7f3a:fork-loop:1:7"
    );
    assert_ne!(
        hop("fork-loop", 7).transaction_id(),
        HopKey::new(RUN, "fork-loop", 2, 7)
            .unwrap()
            .transaction_id()
    );
}

#[test]
fn an_idempotency_key_holds_credits_at_most_once() {
    let mut escrow = ledger(150);
    let key = hop("relay", 0);
    assert_eq!(escrow.reserve(&key, 50), Ok(ReserveOutcome::Created));

    for expected in [HopState::Reserved, HopState::Executing, HopState::Settled] {
        assert_eq!(
            escrow.reserve(&key, 50),
            Ok(ReserveOutcome::Replayed { state: expected })
        );
        assert_eq!(
            escrow.reserve(&key, 49),
            Err(EscrowError::IdempotencyConflict)
        );
        match expected {
            HopState::Reserved => {
                assert_eq!(balance(&escrow), (50, 0, 100));
                escrow.begin_execution(&key).unwrap();
            }
            HopState::Executing => escrow.settle(&key, 50).unwrap(),
            _ => assert_eq!(balance(&escrow), (0, 50, 100)),
        }
    }

    // A refunded key stays spent as a key: replaying it never places a second hold.
    let refunded = hop("relay", 1);
    escrow.reserve(&refunded, 20).unwrap();
    escrow.refund(&refunded).unwrap();
    assert_eq!(
        escrow.reserve(&refunded, 20),
        Ok(ReserveOutcome::Replayed {
            state: HopState::Refunded
        })
    );
    assert_eq!(balance(&escrow), (0, 50, 100));

    // The same step identity under another run is a different key.
    escrow.open_run("run-other", 10).unwrap();
    let elsewhere = HopKey::new("run-other", "relay", 1, 0).unwrap();
    assert_eq!(escrow.reserve(&elsewhere, 10), Ok(ReserveOutcome::Created));
    assert_eq!(balance(&escrow), (0, 50, 100));
}

#[test]
fn double_settle_double_refund_and_out_of_order_transitions_are_rejected() {
    use HopState::{Executing, Refunded, Reserved, Settled};
    let mut escrow = ledger(150);

    let settled = hop("settled", 0);
    escrow.reserve(&settled, 50).unwrap();
    assert_eq!(escrow.settle(&settled, 10), invalid(Reserved, Settled));
    escrow.begin_execution(&settled).unwrap();
    assert_eq!(
        escrow.begin_execution(&settled),
        invalid(Executing, Executing)
    );
    escrow.settle(&settled, 40).unwrap();
    assert_eq!(escrow.settle(&settled, 40), invalid(Settled, Settled));
    assert_eq!(escrow.settle(&settled, 1), invalid(Settled, Settled));
    assert_eq!(escrow.refund(&settled), invalid(Settled, Refunded));
    assert_eq!(
        escrow.begin_execution(&settled),
        invalid(Settled, Executing)
    );
    assert_eq!(balance(&escrow), (0, 40, 110));
    assert_eq!(escrow.hop(&settled).unwrap().unwrap().settled, Some(40));

    let refunded = hop("refunded", 0);
    escrow.reserve(&refunded, 50).unwrap();
    escrow.begin_execution(&refunded).unwrap();
    escrow.refund(&refunded).unwrap();
    assert_eq!(escrow.refund(&refunded), invalid(Refunded, Refunded));
    assert_eq!(escrow.settle(&refunded, 50), invalid(Refunded, Settled));
    assert_eq!(
        escrow.begin_execution(&refunded),
        invalid(Refunded, Executing)
    );
    assert_eq!(balance(&escrow), (0, 40, 110));
}

#[test]
fn settlement_can_never_exceed_the_hold() {
    let mut escrow = ledger(150);
    let key = hop("relay", 0);
    escrow.reserve(&key, 15).unwrap();
    escrow.begin_execution(&key).unwrap();

    assert_eq!(
        escrow.settle(&key, 16),
        Err(EscrowError::SettleExceedsReservation {
            reserved: 15,
            requested: 16
        })
    );
    assert_eq!(
        escrow.settle(&key, u64::MAX),
        Err(EscrowError::SettleExceedsReservation {
            reserved: 15,
            requested: u64::MAX
        })
    );
    assert_eq!(
        escrow.hop(&key).unwrap().unwrap().state,
        HopState::Executing
    );
    escrow.settle(&key, 15).unwrap();

    let free = hop("relay", 1);
    escrow.reserve(&free, 5).unwrap();
    escrow.begin_execution(&free).unwrap();
    escrow.settle(&free, 0).unwrap();
    assert_eq!(balance(&escrow), (0, 15, 135));
}

#[test]
fn malformed_ids_amounts_and_unknown_rows_are_rejected() {
    let mut escrow = ledger(150);
    let too_long = "x".repeat(129);
    for id in ["", "a:b", "a b", "a/b", "é", "a\nb", too_long.as_str()] {
        assert_eq!(HopKey::new(id, "node", 1, 0), Err(EscrowError::InvalidId));
        assert_eq!(HopKey::new(RUN, id, 1, 0), Err(EscrowError::InvalidId));
        assert_eq!(escrow.open_run(id, 1), Err(EscrowError::InvalidId));
        assert_eq!(escrow.balance(id), Err(EscrowError::InvalidId));
    }
    assert!(HopKey::new(&"x".repeat(128), "Node_1.retry-2", u32::MAX, u32::MAX).is_ok());

    assert_eq!(
        escrow.reserve(&hop("a", 0), 0),
        Err(EscrowError::InvalidAmount)
    );
    assert_eq!(
        escrow.reserve(&hop("a", 0), u64::MAX),
        Err(EscrowError::InvalidAmount)
    );
    assert_eq!(
        escrow.open_run("huge", u64::MAX),
        Err(EscrowError::InvalidAmount)
    );

    let stranger = HopKey::new("run-never-opened", "a", 1, 0).unwrap();
    assert_eq!(escrow.reserve(&stranger, 1), Err(EscrowError::UnknownRun));
    assert_eq!(
        escrow.balance("run-never-opened"),
        Err(EscrowError::UnknownRun)
    );
    for result in [
        escrow.begin_execution(&hop("a", 0)),
        escrow.settle(&hop("a", 0), 1),
        escrow.refund(&hop("a", 0)),
    ] {
        assert_eq!(result, Err(EscrowError::UnknownHop));
    }
    assert_eq!(balance(&escrow), (0, 0, 150));
}

#[test]
fn a_run_limit_cannot_be_changed_by_reopening_the_run() {
    let mut escrow = ledger(150);
    assert_eq!(escrow.open_run(RUN, 150), Ok(()));
    for attempted in [151, 100_000, 0] {
        assert_eq!(
            escrow.open_run(RUN, attempted),
            Err(EscrowError::RunLimitMismatch { existing: 150 })
        );
    }
    assert_eq!(balance(&escrow), (0, 0, 150));

    escrow.open_run("run-zero", 0).unwrap();
    let key = HopKey::new("run-zero", "a", 1, 0).unwrap();
    assert_eq!(
        escrow.reserve(&key, 1),
        Err(EscrowError::OverSpend {
            requested: 1,
            available: 0
        })
    );
}

fn crash_mid_run(path: &Path) {
    let mut escrow = CreditEscrow::open(path).unwrap();
    escrow.open_run(RUN, 150).unwrap();
    escrow.reserve(&hop("never-started", 0), 40).unwrap();
    escrow.reserve(&hop("in-flight", 0), 30).unwrap();
    escrow.begin_execution(&hop("in-flight", 0)).unwrap();
    escrow.reserve(&hop("done", 0), 20).unwrap();
    escrow.begin_execution(&hop("done", 0)).unwrap();
    escrow.settle(&hop("done", 0), 12).unwrap();
    escrow.reserve(&hop("cancelled", 0), 10).unwrap();
    escrow.refund(&hop("cancelled", 0)).unwrap();
    // Dropped here with no shutdown step: every committed row must already be on disk.
}

#[test]
fn recovery_refunds_orphaned_reservations_and_keeps_in_flight_holds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credits.sqlite");
    crash_mid_run(&path);

    let mut escrow = CreditEscrow::open(&path).unwrap();
    assert_eq!(balance(&escrow), (70, 12, 68), "state survived the crash");

    let recovery = escrow.recover_orphaned_reservations().unwrap();
    assert_eq!(recovery.refunded, vec![hop("never-started", 0)]);
    assert_eq!(recovery.unresolved.len(), 1);
    assert_eq!(recovery.unresolved[0].key, hop("in-flight", 0));
    assert_eq!(recovery.unresolved[0].reserved, 30);
    assert_eq!(recovery.unresolved[0].state, HopState::Executing);
    assert_eq!(balance(&escrow), (30, 12, 108));

    // The refunded orphan can no longer start, and its key cannot be reused for a new hold.
    assert_eq!(
        escrow.begin_execution(&hop("never-started", 0)),
        invalid(HopState::Refunded, HopState::Executing)
    );
    assert_eq!(
        escrow.reserve(&hop("never-started", 0), 40),
        Ok(ReserveOutcome::Replayed {
            state: HopState::Refunded
        })
    );

    // Running recovery again changes nothing and still reports the in-flight hop.
    let again = escrow.recover_orphaned_reservations().unwrap();
    assert!(again.refunded.is_empty());
    assert_eq!(again.unresolved, recovery.unresolved);
    assert_eq!(balance(&escrow), (30, 12, 108));

    // Once the caller learns the outcome, the in-flight hop resolves exactly once.
    escrow.settle(&hop("in-flight", 0), 30).unwrap();
    assert_eq!(
        escrow.refund(&hop("in-flight", 0)),
        invalid(HopState::Settled, HopState::Refunded)
    );
    let clean = escrow.recover_orphaned_reservations().unwrap();
    assert!(clean.refunded.is_empty() && clean.unresolved.is_empty());
    assert_eq!(balance(&escrow), (0, 42, 108));

    drop(escrow);
    assert_eq!(
        balance(&CreditEscrow::open(&path).unwrap()),
        (0, 42, 108),
        "recovery is itself durable"
    );
}

#[test]
fn recovery_from_a_live_process_fails_closed_for_that_process() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credits.sqlite");
    let mut working = CreditEscrow::open(&path).unwrap();
    working.open_run(RUN, 150).unwrap();
    working.reserve(&hop("lane", 0), 50).unwrap();

    let mut restarted = CreditEscrow::open(&path).unwrap();
    let recovery = restarted.recover_orphaned_reservations().unwrap();
    assert_eq!(recovery.refunded, vec![hop("lane", 0)]);

    // The first process must not make its paid call: the hold it relied on is gone.
    assert_eq!(
        working.begin_execution(&hop("lane", 0)),
        invalid(HopState::Refunded, HopState::Executing)
    );
    assert_eq!(balance(&working), (0, 0, 150));
}

#[test]
fn parallel_lanes_cannot_overdraw_the_run() {
    // Twenty lanes each try to hold 50 credits of a 150-credit run at the same instant.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credits.sqlite");
    CreditEscrow::open(&path)
        .unwrap()
        .open_run(RUN, 150)
        .unwrap();

    let start = Barrier::new(20);
    let outcomes: Vec<_> = thread::scope(|scope| {
        let lanes: Vec<_> = (0..20)
            .map(|lane| {
                let (path, start) = (&path, &start);
                scope.spawn(move || {
                    let mut escrow = CreditEscrow::open(path).unwrap();
                    start.wait();
                    escrow.reserve(&hop(&format!("lane-{lane}"), 0), 50)
                })
            })
            .collect();
        lanes.into_iter().map(|lane| lane.join().unwrap()).collect()
    });

    let created = outcomes
        .iter()
        .filter(|o| **o == Ok(ReserveOutcome::Created))
        .count();
    let refused = outcomes
        .iter()
        .filter(|o| {
            matches!(
                o,
                Err(EscrowError::OverSpend {
                    requested: 50,
                    available: 0
                })
            )
        })
        .count();
    assert_eq!((created, refused), (3, 17), "{outcomes:?}");
    assert_eq!(balance(&CreditEscrow::open(&path).unwrap()), (150, 0, 0));
}

#[test]
fn racing_retries_of_one_key_place_one_hold_and_start_one_execution() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credits.sqlite");
    CreditEscrow::open(&path)
        .unwrap()
        .open_run(RUN, 150)
        .unwrap();

    let start = Barrier::new(12);
    let outcomes: Vec<_> = thread::scope(|scope| {
        let retries: Vec<_> = (0..12)
            .map(|_| {
                let (path, start) = (&path, &start);
                scope.spawn(move || {
                    let mut escrow = CreditEscrow::open(path).unwrap();
                    start.wait();
                    let reserved = escrow.reserve(&hop("relay", 0), 50);
                    (reserved, escrow.begin_execution(&hop("relay", 0)))
                })
            })
            .collect();
        retries.into_iter().map(|r| r.join().unwrap()).collect()
    });

    let created = outcomes
        .iter()
        .filter(|(reserved, _)| *reserved == Ok(ReserveOutcome::Created))
        .count();
    let replayed = outcomes
        .iter()
        .filter(|(reserved, _)| matches!(reserved, Ok(ReserveOutcome::Replayed { .. })))
        .count();
    let started = outcomes.iter().filter(|(_, begun)| begun.is_ok()).count();
    assert_eq!((created, replayed, started), (1, 11, 1), "{outcomes:?}");
    assert_eq!(balance(&CreditEscrow::open(&path).unwrap()), (50, 0, 100));
}

#[cfg(unix)]
#[test]
fn a_new_ledger_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credits.sqlite");
    CreditEscrow::open(&path)
        .unwrap()
        .open_run(RUN, 150)
        .unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}
