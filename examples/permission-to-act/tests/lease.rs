use lease::{Controller, Error, Grant, Phase};
use room_light::lease;

const TARGET: &str = "unit-a";
const DIGEST: [u8; 32] = [1; 32];

fn reserved() -> (Controller, Grant) {
    let mut c = Controller::new(TARGET).unwrap();
    let g = c.acquire(7, DIGEST, 10, 5).unwrap();
    assert_eq!(g.worker(), 7);
    assert_eq!(c.phase(), Some(Phase::Reserved));
    (c, g)
}

fn assert_fenced(c: &mut Controller, g: &Grant) {
    assert_eq!(c.phase(), Some(Phase::Stopping));
    assert_eq!(c.check(g, 11), Err(Error::Stopping));
    assert_eq!(c.dispatch(g, TARGET, DIGEST, 11), Err(Error::Stopping));
    assert_eq!(c.acquire(8, DIGEST, 99, 10).unwrap_err(), Error::Busy);
}

#[test]
fn stop_before_dispatch_is_final_and_needs_observed_quiescence() {
    let (mut c, g) = reserved();
    assert_eq!(c.check(&g, 10), Err(Error::NotRunning));
    assert_eq!(c.observe_quiescence(&g), Err(Error::StopRequired));
    c.stop(&g).unwrap();
    c.stop(&g).unwrap();
    assert_fenced(&mut c, &g);
    c.observe_quiescence(&g).unwrap();
    assert_eq!(c.phase(), None);
    assert_eq!(c.observe_quiescence(&g), Err(Error::Stale));
}

#[test]
fn dispatch_once_and_fence_on_loss() {
    let (mut c, g) = reserved();
    c.dispatch(&g, TARGET, DIGEST, 10).unwrap();
    assert_eq!(
        c.dispatch(&g, TARGET, DIGEST, 10),
        Err(Error::AlreadyDispatched)
    );
    assert_eq!(c.observe_quiescence(&g), Err(Error::StopRequired));
    c.check(&g, 11).unwrap();
    c.stop(&g).unwrap();
    assert_fenced(&mut c, &g);
    c.observe_quiescence(&g).unwrap();
    assert!(c.acquire(8, DIGEST, 11, 5).is_ok());
}

#[test]
fn expiration_never_releases_even_at_the_exact_boundary() {
    for now in [15, 16, u64::MAX] {
        let (mut c, g) = reserved();
        assert_eq!(c.dispatch(&g, TARGET, DIGEST, now), Err(Error::Expired));
        assert_fenced(&mut c, &g);
        let (mut c, g) = reserved();
        c.dispatch(&g, TARGET, DIGEST, 10).unwrap();
        c.check(&g, 14).unwrap();
        assert_eq!(c.check(&g, now), Err(Error::Expired));
        assert_fenced(&mut c, &g);
    }
}

#[test]
fn exact_scope_required_and_mismatch_latches_stop() {
    for (target, digest) in [("unit-A", DIGEST), (TARGET, [2; 32])] {
        let (mut c, g) = reserved();
        assert_eq!(c.dispatch(&g, target, digest, 11), Err(Error::WrongScope));
        assert_fenced(&mut c, &g);
    }
}

#[test]
fn stale_grants_cannot_act_stop_or_free_a_reused_worker() {
    let (mut c, old) = reserved();
    c.stop(&old).unwrap();
    c.observe_quiescence(&old).unwrap();
    let g = c.acquire(old.worker(), DIGEST, 10, 5).unwrap();
    assert!(g.generation() > old.generation());
    assert_eq!(c.dispatch(&old, TARGET, DIGEST, 10), Err(Error::Stale));
    c.dispatch(&g, TARGET, DIGEST, 10).unwrap();
    assert_eq!(c.check(&old, u64::MAX), Err(Error::Stale));
    assert_eq!(c.stop(&old), Err(Error::Stale));
    c.check(&g, 11).unwrap();
    c.stop(&g).unwrap();
    assert_eq!(c.observe_quiescence(&old), Err(Error::Stale));
    assert_fenced(&mut c, &g);
    c.observe_quiescence(&g).unwrap();
}

#[test]
fn competitors_and_identical_foreign_grants_cannot_disturb_owner() {
    let (mut c, g) = reserved();
    let (_, foreign) = reserved();
    assert_eq!(c.dispatch(&foreign, TARGET, DIGEST, 10), Err(Error::Stale));
    for worker in [7, 8] {
        assert_eq!(c.acquire(worker, [2; 32], 100, 5).unwrap_err(), Error::Busy);
    }
    c.dispatch(&g, TARGET, DIGEST, 10).unwrap();
    assert_eq!(c.stop(&foreign), Err(Error::Stale));
    c.check(&g, 11).unwrap();
    c.stop(&g).unwrap();
    assert_eq!(c.observe_quiescence(&foreign), Err(Error::Stale));
    assert_fenced(&mut c, &g);
}

#[test]
fn clock_rollback_fences_and_cannot_reset_between_grants() {
    let (mut c, g) = reserved();
    c.dispatch(&g, TARGET, DIGEST, 13).unwrap();
    assert_eq!(c.check(&g, 12), Err(Error::ClockRegression));
    assert_fenced(&mut c, &g);
    c.observe_quiescence(&g).unwrap();
    assert_eq!(
        c.acquire(8, DIGEST, 12, 5).unwrap_err(),
        Error::ClockRegression
    );
    assert!(c.acquire(8, DIGEST, 13, 5).is_ok());
}

#[test]
fn reject_invalid_target_zero_or_overflowing_lifetime() {
    for target in ["", "unit a", &"a".repeat(33)] {
        assert!(matches!(Controller::new(target), Err(Error::InvalidTarget)));
    }
    let mut c = Controller::new(TARGET).unwrap();
    for (now, ttl) in [(1, 0), (u64::MAX, 1)] {
        assert_eq!(
            c.acquire(7, DIGEST, now, ttl).unwrap_err(),
            Error::InvalidLifetime
        );
        assert_eq!(c.phase(), None);
    }
}
