//! Restart the real receiver at the two filesystem commit boundaries. No
//! production flag can enable these exits. No test touches an actuator.
use super::*;
use std::path::PathBuf;

struct Kit {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    dev: PathBuf,
    authority: PathBuf,
    old: PathBuf,
}
impl Kit {
    fn new() -> Result<Self> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("kit");
        provision_v2(&root, "unit-a")?;
        let dev = root.join("device");
        let authority = root.join("authority");
        let old = root.join("queued");
        let package = root.join("package");
        let signed = sign(
            &key(&root.join("builder"))?,
            Package {
                action: "LIGHT 1".into(),
            },
        )?;
        ledger::new_file(&package, &wire(&signed)?)?;
        queue_original(&root.join("approver"), "unit-a", &package, &old)?;
        Ok(Self {
            _tmp: tmp,
            root,
            dev,
            authority,
            old,
        })
    }
    fn start(&self, tag: &str) -> Result<PathBuf> {
        let c = self.root.join(format!("challenge-{tag}"));
        let p = self.root.join(format!("policy-{tag}"));
        Receiver::open(&self.dev)?.begin(&c)?;
        issue(&self.authority, Some((&c, &p)))?;
        Ok(p)
    }
    fn revoked(&self) -> Result<PathBuf> {
        let initial = self.start("one")?;
        Receiver::open(&self.dev)?.sync(&initial)?;
        issue(&self.authority, None)?;
        self.start("two")
    }
    fn drain(&self, path: &str) -> Result<u8> {
        Receiver::open(&self.dev)?.drain(&self.old, &self.root.join(path))
    }
    fn empty(&self) -> Result<()> {
        for name in ["received", "effects"] {
            assert_eq!(fs::read_dir(self.dev.join(name))?.count(), 0, "{name}");
        }
        Ok(())
    }
}

#[test]
fn interrupted_sync() -> Result<()> {
    if let Some(root) = env::var_os("CHINWAG_TEST_ROTATION_DIR") {
        let root = PathBuf::from(root);
        Receiver::open(&root.join("device"))?.sync(&root.join("policy-two"))?;
        return Err("child should exit at commit boundary".into());
    }
    for stage in ["barrier", "staged", "committed"] {
        let k = Kit::new()?;
        let p = k.revoked()?;
        let exit = Command::new(env::current_exe()?)
            .args(["--exact", "field::rotation::tests::interrupted_sync"])
            .env("CHINWAG_TEST_ROTATION_DIR", &k.root)
            .env("CHINWAG_TEST_SYNC_EXIT", stage)
            .status()?;
        assert_eq!(exit.code(), Some(79));
        let (state, _) = State::load(&k.dev)?;
        if stage != "committed" {
            assert_eq!(state.floor, 1);
            assert!(state.installed.is_none());
            assert!(k.drain("premature").is_err());
            Receiver::open(&k.dev)?.sync(&p)?;
        } else {
            assert_eq!(state.floor, 2);
            assert!(state.installed.is_some());
        }
        assert!(Receiver::open(&k.dev)?.sync(&p).is_err());
        assert_eq!(k.drain("denied")?, 2);
        k.empty()?;
    }
    Ok(())
}

#[test]
fn delivery_and_sync_take_the_same_lock_in_both_orders() -> Result<()> {
    for sync_first in [false, true] {
        let k = Kit::new()?;
        let p = k.revoked()?;
        let first = Receiver::open(&k.dev)?;
        let other = File::open(k.dev.join("lock"))?;
        assert!(matches!(
            other.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::scope(|s| -> Result<()> {
            let dev = &k.dev;
            let policy = &p;
            let kit = &k;
            let second = s.spawn(move || {
                send.send(()).unwrap();
                if sync_first {
                    assert_eq!(kit.drain("raced").unwrap(), 2);
                } else {
                    Receiver::open(dev).unwrap().sync(policy).unwrap();
                }
            });
            recv.recv_timeout(std::time::Duration::from_secs(5))?;
            if sync_first {
                first.sync(&p)?
            } else {
                assert!(first.drain(&k.old, &k.root.join("raced")).is_err());
            }
            second.join().unwrap();
            Ok(())
        })?;
        assert_eq!(k.drain("after")?, 2);
        k.empty()?;
    }
    Ok(())
}

#[test]
fn pending_challenge_rejects_substitution_and_signed_rollback() -> Result<()> {
    let k = Kit::new()?;
    let stale = k.start("stale")?;
    let p = k.revoked()?;
    assert!(Receiver::open(&k.dev)?.sync(&stale).is_err());
    let mut forged: Signed<Policy> = parse(&read(&p)?)?;
    forged.data.epoch = 1;
    let wrong = k.root.join("wrong");
    ledger::new_file(&wrong, &wire(&forged)?)?;
    assert!(Receiver::open(&k.dev)?.sync(&wrong).is_err());
    let impostor = sign(
        &key(&k.root.join("approver"))?,
        parse::<Signed<Policy>>(&read(&p)?)?.data,
    )?;
    let fake = k.root.join("impostor");
    ledger::new_file(&fake, &wire(&impostor)?)?;
    assert!(Receiver::open(&k.dev)?.sync(&fake).is_err());
    assert!(k.drain("pending").is_err());
    Receiver::open(&k.dev)?.sync(&p)?;
    let next = k.start("renew")?;
    let mut low: Signed<Policy> = parse(&read(&next)?)?;
    low.data.epoch = 1;
    low.data.issuer_sha256 = hash(&read(&k.root.join("trust/approver.pub"))?);
    let low = sign(&key(&k.authority)?, low.data)?;
    let path = k.root.join("low");
    ledger::new_file(&path, &wire(&low)?)?;
    assert!(Receiver::open(&k.dev)?.sync(&path).is_err());
    assert!(k.drain("rollback").is_err());
    Receiver::open(&k.dev)?.sync(&next)?;
    assert_eq!(k.drain("refused")?, 2);
    k.empty()
}

#[test]
fn damaged_policy_slot_or_trust_cannot_enable_old_receiver() -> Result<()> {
    let k = Kit::new()?;
    let p = k.revoked()?;
    Receiver::open(&k.dev)?.sync(&p)?;
    let (_, slot) = State::load(&k.dev)?;
    fs::copy(k.dev.join(SLOTS[1 - slot]), k.dev.join(SLOTS[slot]))?;
    assert!(k.drain("corrupt").is_err());
    assert!(apply(&k.dev, &k.old, &k.root.join("legacy"), Output::Sim).is_err());
    k.empty()?;
    let k = Kit::new()?;
    let p = k.revoked()?;
    Receiver::open(&k.dev)?.sync(&p)?;
    let foreign = Kit::new()?;
    fs::copy(
        foreign.dev.join("trust/authority.pub"),
        k.dev.join("trust/authority.pub"),
    )?;
    assert!(k.drain("swapped").is_err());
    k.empty()
}

#[test]
fn newer_response_supersedes_old_policy_for_same_challenge() -> Result<()> {
    let k = Kit::new()?;
    let p1 = k.start("common")?;
    issue(&k.authority, None)?;
    let p2 = k.root.join("newer");
    issue(&k.authority, Some((&k.root.join("challenge-common"), &p2)))?;
    Receiver::open(&k.dev)?.sync(&p1)?;
    Receiver::open(&k.dev)?.sync(&p2)?;
    assert!(Receiver::open(&k.dev)?.sync(&p1).is_err());
    assert_eq!(k.drain("blocked")?, 2);
    k.empty()
}

#[test]
fn disconnected_receiver_forgets_old_nonce_and_successor_needs_current_grant() -> Result<()> {
    let k = Kit::new()?;
    let successor = k.root.join("successor");
    let package = k.root.join("package");
    let premature = k.root.join("premature");
    let p = k.start("offline")?;
    approve("approve", &successor, "unit-a", &package, &premature)?;
    Receiver::open(&k.dev)?.disconnect()?;
    assert!(Receiver::open(&k.dev)?.sync(&p).is_err());
    assert!(k.drain("disconnected").is_err());
    issue(&k.authority, None)?;
    let policy = k.start("connected")?;
    assert!(Receiver::open(&k.dev)?.sync(&p).is_err());
    Receiver::open(&k.dev)?.sync(&policy)?;
    assert!(
        Receiver::open(&k.dev)?
            .drain(&premature, &k.root.join("premature-out"))
            .is_err()
    );
    let signed = k.root.join("once");
    approve_successor(&successor, "unit-a", &package, &policy, &signed)?;
    let later = k.start("later")?;
    Receiver::open(&k.dev)?.sync(&later)?;
    assert!(
        Receiver::open(&k.dev)?
            .drain(&signed, &k.root.join("old-binding"))
            .is_err()
    );
    k.empty()?;
    let fresh = k.root.join("current");
    approve_successor(&successor, "unit-a", &package, &later, &fresh)?;
    assert_eq!(
        Receiver::open(&k.dev)?.drain(&fresh, &k.root.join("fresh"))?,
        0
    );
    assert_eq!(
        Receiver::open(&k.dev)?.drain(&fresh, &k.root.join("retry"))?,
        3
    );
    assert_eq!(fs::read_dir(k.dev.join("effects"))?.count(), 1);
    Ok(())
}

#[test]
fn expiry_boundary_and_backwards_clock_hold() -> Result<()> {
    let k = Kit::new()?;
    let p = k.revoked()?;
    let mut rx = Receiver::open(&k.dev)?;
    let c = rx.state.challenge.as_ref().unwrap();
    let signed: Signed<Policy> = parse(&read(&p)?)?;
    rx.verify(c, &signed, signed.data.expires - 1, 1)?;
    assert!(rx.verify(c, &signed, signed.data.expires, 1).is_err());
    assert!(rx.verify(c, &signed, signed.data.issued - 1, 1).is_err());
    rx.state.watermark = u64::MAX;
    rx.state.store(&k.dev, rx.slot)?;
    drop(rx);
    assert!(Receiver::open(&k.dev)?.sync(&p).is_err());
    assert!(k.drain("clock").is_err());
    k.empty()
}

#[test]
fn interrupted_replacement_cannot_reactivate_original() -> Result<()> {
    for stage in ["barrier", "staged", "committed"] {
        let k = Kit::new()?;
        let p1 = k.start("common")?;
        Receiver::open(&k.dev)?.sync(&p1)?;
        issue(&k.authority, None)?;
        let p2 = k.root.join("policy-two");
        issue(&k.authority, Some((&k.root.join("challenge-common"), &p2)))?;
        let exit = Command::new(env::current_exe()?)
            .args(["--exact", "field::rotation::tests::interrupted_sync"])
            .env("CHINWAG_TEST_ROTATION_DIR", &k.root)
            .env("CHINWAG_TEST_SYNC_EXIT", stage)
            .status()?;
        assert_eq!(exit.code(), Some(79));
        assert!(Receiver::open(&k.dev)?.sync(&p1).is_err());
        if stage != "committed" {
            assert!(
                k.drain("barrier").is_err(),
                "lost retirement on interruption"
            );
            k.empty()?;
            Receiver::open(&k.dev)?.sync(&p2)?;
        }
        assert_eq!(k.drain("denied")?, 2);
        k.empty()?;
    }
    Ok(())
}

#[test]
fn same_target_and_signers_do_not_bridge_other_devices_or_profiles() -> Result<()> {
    let k = Kit::new()?;
    let pins = k.root.join("pins");
    let copy = k.root.join("other");
    enroll_v2(&copy, &pins, &k.root.join("other.pub"))?;
    let policy = k.start("one")?;
    Receiver::open(&k.dev)?.sync(&policy)?;
    let plain = k.root.join("legacy");
    approve(
        "approve",
        &k.root.join("approver"),
        "unit-a",
        &k.root.join("package"),
        &plain,
    )?;
    assert!(
        Receiver::open(&k.dev)?
            .drain(&plain, &k.root.join("plain-result"))
            .is_err()
    );
    let replacement = k.root.join("authority2");
    mkdir(&replacement)?;
    // Same public role pins, different enrolled device. Rebind the operator's
    // fixture for that second device. The first approval must remain unusable.
    let other = device_challenge(&k, &copy, &replacement)?;
    Receiver::open(&copy)?.sync(&other)?;
    assert!(
        Receiver::open(&copy)?
            .drain(&k.old, &k.root.join("wrong-device"))
            .is_err()
    );
    assert_eq!(fs::read_dir(copy.join("effects"))?.count(), 0);
    let legacy = k.root.join("v1");
    let pin = k.root.join("v1.pub");
    assert!(enroll(&legacy, &pins, &pin).is_err());
    let minimal = k.root.join("minimal");
    mkdir(&minimal)?;
    for file in ["approver.pub", "builder.pub", "target"] {
        fs::copy(pins.join(file), minimal.join(file))?;
    }
    enroll(&legacy, &minimal, &pin)?;
    assert_eq!(
        apply(&legacy, &k.old, &k.root.join("wrong-profile"), Output::Sim)?,
        2
    );
    assert_eq!(fs::read_dir(legacy.join("received"))?.count(), 0);
    assert_eq!(k.drain("positive")?, 0);
    Ok(())
}

#[test]
fn recover_new_floor() -> Result<()> {
    let k = Kit::new()?;
    let path = k.start("one")?;
    Receiver::open(&k.dev)?.sync(&path)?;
    issue(&k.authority, None)?;
    let b = k.start("two")?;
    ledger::snapshot(&k.dev, b"2", "floor")?;
    assert!(k.drain("partial").is_err());
    k.empty()?;
    let fresh = k.start("recover")?;
    assert!(Receiver::open(&k.dev)?.sync(&b).is_err());
    Receiver::open(&k.dev)?.sync(&fresh)?;
    assert_eq!(k.drain("denied")?, 2);
    Ok(())
}

#[test]
fn interrupted_delivery() -> Result<()> {
    if let Some(root) = env::var_os("CHINWAG_TEST_DELIVERY_DIR") {
        let root = PathBuf::from(root);
        Receiver::open(&root.join("device"))?.drain(&root.join("b"), &root.join("lost"))?;
        return Err("child should exit at delivery boundary".into());
    }
    let count_entries = |dir: PathBuf| -> Result<usize> {
        let mut count = 0usize;
        for entry in fs::read_dir(dir)? {
            entry?;
            count += 1;
        }
        Ok(count)
    };
    for (stage, expected) in [("claimed", 0usize), ("marked", 1usize)] {
        let k = Kit::new()?;
        let p = k.revoked()?;
        Receiver::open(&k.dev)?.sync(&p)?;
        approve_successor(
            &k.root.join("successor"),
            "unit-a",
            &k.root.join("package"),
            &p,
            &k.root.join("b"),
        )?;
        let status = Command::new(env::current_exe()?)
            .args(["--exact", "field::rotation::tests::interrupted_delivery"])
            .env("CHINWAG_TEST_DELIVERY_DIR", &k.root)
            .env("CHINWAG_TEST_SYNC_EXIT", stage)
            .status()?;
        assert_eq!(status.code(), Some(79));
        assert_eq!(fs::metadata(k.root.join("lost"))?.len(), 0);
        assert_eq!(count_entries(k.dev.join("received"))?, 1);
        assert_eq!(count_entries(k.dev.join("effects"))?, expected);
        let replay = k.root.join("replay");
        assert_eq!(
            Receiver::open(&k.dev)?.drain(&k.root.join("b"), &replay)?,
            3
        );
        assert!(fs::metadata(&replay)?.len() > 0);
        let audited = chinwag_audit::authority::audit(&k.root.join("trust"), &[&replay]);
        assert_eq!(audited.json()["device_finding"], "CONSUMED");
        assert_eq!(audited.json()["physical_outcome"], "UNKNOWN");
        assert_eq!(audited.json()["retry_allowed"], false);
        assert_eq!(count_entries(k.dev.join("received"))?, 1);
        assert_eq!(count_entries(k.dev.join("effects"))?, expected);
    }
    Ok(())
}

#[test]
fn silent_partition_boundary() -> Result<()> {
    let k = Kit::new()?;
    let p1 = k.start("one")?;
    Receiver::open(&k.dev)?.sync(&p1)?;
    let queued2 = k.root.join("queued2");
    queue_original(
        &k.root.join("approver"),
        "unit-a",
        &k.root.join("package"),
        &queued2,
    )?;
    // Retire A at the controller without running v2-disconnect on the receiver.
    issue(&k.authority, None)?;
    // Inside p1's 300s TTL window, the silently partitioned receiver still holds
    // durable floor=1 and can admit an A-signed request under epoch 1.
    assert_eq!(k.drain("partition-sim")?, 0);
    let part_audit =
        chinwag_audit::authority::audit(&k.root.join("trust"), &[&k.root.join("partition-sim")]);
    assert_eq!(part_audit.json()["device_finding"], "SIMULATED");
    assert_eq!(
        part_audit.json()["observed_policy_epochs"],
        serde_json::json!([1])
    );
    assert_eq!(part_audit.json()["freshness_asserted"], false);
    assert_eq!(part_audit.json()["current_permission_asserted"], false);
    // At the finite TTL boundary (now == p1.expires), exposure closes even
    // without reconnecting or learning of revocation.
    let rx = Receiver::open(&k.dev)?;
    let c = rx.state.challenge.as_ref().unwrap();
    let sp1: Signed<Policy> = parse(&read(&p1)?)?;
    assert!(rx.verify(c, &sp1, sp1.data.expires, c.data.floor).is_err());
    drop(rx);
    // Reconnect and synchronize epoch 2: receiver floor advances to 2 and
    // refuses the second queued A grant with zero new claims or effects.
    let p2 = k.start("reconnect")?;
    Receiver::open(&k.dev)?.sync(&p2)?;
    assert_eq!(
        Receiver::open(&k.dev)?.drain(&queued2, &k.root.join("queued2-refusal"))?,
        2
    );
    assert_eq!(fs::read_dir(k.dev.join("received"))?.count(), 1);
    assert_eq!(fs::read_dir(k.dev.join("effects"))?.count(), 1);
    // A later epoch-2 refusal of the already-executed request cannot erase
    // evidence of the earlier epoch-1 simulation.
    assert_eq!(
        Receiver::open(&k.dev)?.drain(&k.old, &k.root.join("post-sync-refusal"))?,
        2
    );
    let both = chinwag_audit::authority::audit(
        &k.root.join("trust"),
        &[
            &k.root.join("partition-sim"),
            &k.root.join("post-sync-refusal"),
        ],
    );
    assert_eq!(both.json()["device_finding"], "SIMULATED");
    assert_eq!(
        both.json()["observed_policy_epochs"],
        serde_json::json!([1, 2])
    );
    Ok(())
}

#[test]
fn recover_interrupted_installed_policy_distinct_from_disconnect() -> Result<()> {
    let k = Kit::new()?;
    let p1 = k.start("one")?;
    Receiver::open(&k.dev)?.sync(&p1)?;
    issue(&k.authority, None)?;
    // Interrupted floor snapshot: durable minimum advances to 2 while the old
    // epoch-1 policy remains installed (recoverable, ineligible to drain, NOT disconnected).
    ledger::snapshot(&k.dev, b"2", "floor")?;
    let rx = Receiver::open(&k.dev)?;
    assert_eq!(rx.state.floor, 1);
    assert_eq!(rx.minimum, 2);
    assert!(rx.state.installed.is_some());
    assert!(rx.state.challenge.is_some());
    drop(rx);
    assert!(k.drain("ineligible").is_err());
    k.empty()?;
    assert!(Receiver::open(&k.dev)?.sync(&p1).is_err());
    let fresh = k.start("recover")?;
    Receiver::open(&k.dev)?.sync(&fresh)?;
    assert_eq!(k.drain("denied")?, 2);
    k.empty()?;
    // Contrast with explicit v2-disconnect: clears challenge and installed policy.
    Receiver::open(&k.dev)?.disconnect()?;
    let rx = Receiver::open(&k.dev)?;
    assert_eq!(rx.state.floor, 2);
    assert_eq!(rx.minimum, 2);
    assert!(rx.state.installed.is_none());
    assert!(rx.state.challenge.is_none());
    drop(rx);
    assert!(k.drain("disconnected").is_err());
    Ok(())
}

fn device_challenge(k: &Kit, copy: &Path, out: &Path) -> Result<PathBuf> {
    let c = out.join("challenge");
    Receiver::open(copy)?.begin(&c)?;
    let raw = read(&c)?;
    let t = now()?;
    let signed: Signed<Challenge> = parse(&raw)?;
    let p = Policy {
        domain: POLICY_DOMAIN.into(),
        challenge_sha256: hash(&raw),
        target: "unit-a".into(),
        device_sha256: hash(&read(&k.root.join("other.pub"))?),
        epoch: 1,
        issuer_sha256: hash(&read(&k.root.join("pins/approver.pub"))?),
        issued: t,
        expires: signed.data.issued + 300,
    };
    let output = out.join("policy");
    ledger::new_file(&output, &wire(&sign(&key(&k.authority)?, p)?)?)?;
    Ok(output)
}
