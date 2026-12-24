//! Validate the signed two-epoch teaching profile after signature checks.
use super::{Challenge, Policy, Result};

pub const CHALLENGE_DOMAIN: &str = "chinwag.challenge.v1";
pub const POLICY_DOMAIN: &str = "chinwag.policy.v1";
pub const MAX_POLICY_LIFETIME_SECS: u64 = 300;
pub const MAX_FLOOR: u64 = 2;
fn is_lower_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_target(target: &str) -> Result<()> {
    if target.is_empty() || target.trim() != target || target.bytes().any(|b| b.is_ascii_control())
    {
        return Err("invalid target".into());
    }
    Ok(())
}

pub fn active(epoch: u64, original: &str, successor: &str) -> Result<String> {
    if !is_lower_hex(original, 64) {
        return Err("original pin must be 64 lowercase hex characters".into());
    }
    if !is_lower_hex(successor, 64) {
        return Err("successor pin must be 64 lowercase hex characters".into());
    }
    if original == successor {
        return Err("ambiguous pin identities: original and successor must differ".into());
    }
    match epoch {
        1 => Ok(original.to_string()),
        2 => Ok(successor.to_string()),
        _ => Err("unsupported authority epoch".into()),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn validate_next(
    c: &Challenge,
    p: &Policy,
    now: u64,
    floor: u64,
    target: &str,
    device_hash: &str,
    challenge_hash: &str,
    original: &str,
    successor: &str,
) -> Result<()> {
    validate_target(target)?;

    if floor > MAX_FLOOR {
        return Err("invalid authority floor".into());
    }
    if !is_lower_hex(device_hash, 64) {
        return Err("device pin must be 64 lowercase hex characters".into());
    }
    if !is_lower_hex(challenge_hash, 64) {
        return Err("challenge hash must be 64 lowercase hex characters".into());
    }
    if !is_lower_hex(original, 64) {
        return Err("original pin must be 64 lowercase hex characters".into());
    }
    if !is_lower_hex(successor, 64) {
        return Err("successor pin must be 64 lowercase hex characters".into());
    }
    if original == successor || device_hash == original || device_hash == successor {
        return Err("ambiguous pin identities".into());
    }

    if c.domain != CHALLENGE_DOMAIN {
        return Err("invalid challenge domain".into());
    }
    if p.domain != POLICY_DOMAIN {
        return Err("invalid policy domain".into());
    }

    if c.target != target {
        return Err("challenge target mismatch".into());
    }
    if p.target != target {
        return Err("policy target mismatch".into());
    }

    if c.device_sha256 != device_hash {
        return Err("challenge device hash mismatch".into());
    }
    if p.device_sha256 != device_hash {
        return Err("policy device hash mismatch".into());
    }
    if !is_lower_hex(&c.nonce, 32) {
        return Err("challenge nonce must be 32 lowercase hex characters".into());
    }
    if p.challenge_sha256 != challenge_hash {
        return Err("policy challenge hash mismatch".into());
    }

    if c.floor > MAX_FLOOR || c.floor != floor {
        return Err("challenge floor mismatch".into());
    }
    if p.epoch < floor {
        return Err("policy epoch below floor".into());
    }
    let expected_issuer = active(p.epoch, original, successor)?;
    if p.issuer_sha256 != expected_issuer {
        return Err("policy issuer mismatch for epoch".into());
    }

    let max_expires = match c.issued.checked_add(MAX_POLICY_LIFETIME_SECS) {
        Some(limit) => limit,
        None => return Err("policy lifetime overflow".into()),
    };
    if c.issued > now {
        return Err("challenge issued in the future".into());
    }
    if p.issued < c.issued {
        return Err("policy issued before challenge".into());
    }
    if p.issued > now {
        return Err("policy issued in the future".into());
    }
    if p.expires <= p.issued {
        return Err("policy expires must be after policy issued".into());
    }
    if p.expires > max_expires {
        return Err("policy expires exceeds maximum lifetime".into());
    }
    if now >= p.expires {
        return Err("policy expired".into());
    }

    Ok(())
}

/// Validate durable anchor invariants for the two-epoch teaching profile.
/// Permits `minimum > floor` after an interrupted floor snapshot while preserving
/// an older installed policy (`floor = 1, minimum = 2, installed = Some(1)`),
/// keeping interrupt recovery distinct from explicit disconnect `(None, None)`.
pub fn check_anchor(
    floor: u64,
    minimum: u64,
    installed: Option<u64>,
    challenge_floor: Option<u64>,
) -> std::result::Result<(), &'static str> {
    if floor > MAX_FLOOR {
        return Err("floor out of range");
    }
    if minimum > MAX_FLOOR {
        return Err("minimum out of range");
    }
    if minimum < floor {
        return Err("minimum below floor");
    }

    match (installed, challenge_floor) {
        // Disconnected: no challenge and no installed policy; floor must match
        // minimum because sync cannot advance floor without a pending challenge
        // and disconnect always aligns state floor to minimum before storing.
        (None, None) => {
            if floor == minimum {
                Ok(())
            } else {
                Err("disconnected floor must equal minimum")
            }
        }
        // Pending: challenge floor equal to state floor and no installed policy.
        (None, Some(cf)) => {
            if cf == floor {
                Ok(())
            } else {
                Err("pending challenge floor must equal state floor")
            }
        }
        // Installed policy requires a challenge.
        (Some(_), None) => Err("installed policy requires challenge"),
        // Installed: nonzero epoch equal to state floor, challenge floor <= state floor.
        (Some(epoch), Some(cf)) => {
            if epoch == 0 {
                return Err("installed epoch must be nonzero");
            }
            if epoch != floor {
                return Err("installed epoch must equal state floor");
            }
            if cf > floor {
                return Err("installed challenge floor exceeds state floor");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::check_anchor;

    #[test]
    fn disconnected_valid_at_every_allowed_floor() {
        for floor in 0..=2 {
            assert_eq!(check_anchor(floor, floor, None, None), Ok(()));
        }
        // Unreachable partial rollback to an older disconnected slot is rejected.
        for &(floor, minimum) in &[(0, 1), (0, 2), (1, 2)] {
            assert!(check_anchor(floor, minimum, None, None).is_err());
        }
    }

    #[test]
    fn pending_requires_challenge_floor_equal_to_state_floor() {
        for &(floor, minimum) in &[(0, 0), (0, 1), (0, 2), (1, 1), (1, 2), (2, 2)] {
            assert_eq!(check_anchor(floor, minimum, None, Some(floor)), Ok(()));
        }
        assert!(check_anchor(1, 1, None, Some(0)).is_err());
        assert!(check_anchor(0, 1, None, Some(1)).is_err());
        assert!(check_anchor(2, 2, None, Some(1)).is_err());
        assert!(check_anchor(2, 2, None, Some(3)).is_err());
    }

    #[test]
    fn installed_epoch_two_and_interrupt_recovery() {
        // Epoch 1 installed, including interrupt recovery where minimum > floor.
        assert_eq!(check_anchor(1, 1, Some(1), Some(0)), Ok(()));
        assert_eq!(check_anchor(1, 1, Some(1), Some(1)), Ok(()));
        assert_eq!(check_anchor(1, 2, Some(1), Some(0)), Ok(()));
        assert_eq!(check_anchor(1, 2, Some(1), Some(1)), Ok(()));

        // Epoch 2 is not equated with disconnected: Installed and Pending are valid at epoch 2.
        assert_eq!(check_anchor(2, 2, Some(2), Some(0)), Ok(()));
        assert_eq!(check_anchor(2, 2, Some(2), Some(1)), Ok(()));
        assert_eq!(check_anchor(2, 2, Some(2), Some(2)), Ok(()));
        assert_eq!(check_anchor(2, 2, None, Some(2)), Ok(()));

        // Invalid installed states.
        assert!(check_anchor(0, 0, Some(0), Some(0)).is_err());
        assert!(check_anchor(0, 1, Some(1), Some(0)).is_err());
        assert!(check_anchor(1, 2, Some(2), Some(1)).is_err());
        assert!(check_anchor(1, 2, Some(1), Some(2)).is_err());
        assert!(check_anchor(1, 1, Some(1), None).is_err());
        assert!(check_anchor(2, 2, Some(2), None).is_err());
    }

    #[test]
    fn bounds_and_ordering_checked() {
        assert!(check_anchor(3, 3, None, None).is_err());
        assert!(check_anchor(2, 3, None, None).is_err());
        assert!(check_anchor(1, 0, None, None).is_err());
        assert!(check_anchor(2, 1, Some(2), Some(2)).is_err());
        assert!(check_anchor(u64::MAX, u64::MAX, None, None).is_err());
    }

    #[test]
    fn exhaustive_state_matrix() {
        let opts = [None, Some(0), Some(1), Some(2), Some(3)];
        let mut ok_count = 0usize;
        for floor in 0..=3 {
            for minimum in 0..=3 {
                for &installed in &opts {
                    for &challenge_floor in &opts {
                        let expected_ok = floor <= 2
                            && minimum <= 2
                            && minimum >= floor
                            && match (installed, challenge_floor) {
                                (None, None) => floor == minimum,
                                (None, Some(cf)) => cf == floor,
                                (Some(_), None) => false,
                                (Some(ep), Some(cf)) => ep != 0 && ep == floor && cf <= floor,
                            };
                        let res = check_anchor(floor, minimum, installed, challenge_floor);
                        assert_eq!(
                            res.is_ok(),
                            expected_ok,
                            "mismatch for ({}, {}, {:?}, {:?})",
                            floor,
                            minimum,
                            installed,
                            challenge_floor
                        );
                        if res.is_ok() {
                            ok_count += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(ok_count, 16);
    }
}
