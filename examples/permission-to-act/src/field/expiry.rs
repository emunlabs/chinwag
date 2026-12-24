//! Exercise each clock sample in the real decision with a private signed fixture.
use super::*;

const ID: &str = "00000000000000000000000000000001";
const EXPIRY: u64 = 700;
const LAST_VALID: u64 = EXPIRY - 1;

fn exercise(
    samples: &[u64],
    expected: (u8, &str),
    consumed: bool,
    expected_effects: usize,
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let kit = temp.path().join("kit");
    provision(&kit, "unit-a")?;
    let dir = kit.join("device");
    let receiver = identity(&dir, &key(&dir)?)?;
    let package = sign(
        &key(&kit.join("builder"))?,
        Package {
            action: "LIGHT 1".into(),
        },
    )?;
    let authorization = sign(
        &key(&kit.join("approver"))?,
        Authorization {
            output: "approve".into(),
            target: receiver.target.clone(),
            id: ID.into(),
            issued: 100,
            expires: EXPIRY,
            package_sha256: hash(&wire(&package)?),
        },
    )?;
    let request = wire(&Request {
        package,
        authorization,
    })?;
    let head = dir.join("head");
    let before = fs::read(&head)?;
    let mut times = samples.iter().copied();
    let mut effects = 0;
    let (code, decision) = decide(
        &dir,
        &receiver,
        &request,
        Output::Sim,
        || Ok(times.next().expect("unexpected clock sample")),
        |_| {
            effects += 1;
            Ok(())
        },
    )?;
    assert_eq!((code, decision.as_str()), expected);
    assert_eq!(times.next(), None);
    assert_eq!(effects, expected_effects);
    assert_eq!(dir.join("received").join(ID).try_exists()?, consumed);
    assert_eq!(fs::read(&head)? != before, consumed);
    if consumed {
        // Reopen the ledger to validate the checkpoint without rewinding time.
        assert!(matches!(
            ledger::claim_checked(&dir, ID, &receiver.binding, || panic!("already consumed"))?,
            ledger::Claim::Duplicate
        ));
    } else {
        assert_eq!(fs::read_dir(dir.join("received"))?.count(), 0);
    }
    Ok(())
}

#[test]
fn expiry_at_initial_check_or_under_lock_leaves_id_unused() -> Result<()> {
    let refused = (2, "REFUSED TIME WINDOW");
    exercise(&[EXPIRY], refused, false, 0)?;
    exercise(&[LAST_VALID, EXPIRY], refused, false, 0)
}

#[test]
fn expiry_after_recording_consumes_id_without_effect() -> Result<()> {
    exercise(
        &[LAST_VALID, LAST_VALID, EXPIRY],
        (2, "REFUSED EXPIRED AFTER RECORDING"),
        true,
        0,
    )
}

#[test]
fn last_valid_second_still_permits_one_simulation() -> Result<()> {
    exercise(&[LAST_VALID; 3], (0, "SIMULATED LIGHT 1"), true, 1)
}
