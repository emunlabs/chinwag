#![forbid(unsafe_code)]

use super::Exclusive;
use rustix::fs::{FlockOperation, flock};
use rustix::io::Errno;
use std::fs::File;
use std::os::fd::AsFd;
use std::process::{self, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

#[test]
fn owner_releases_the_lock_while_a_duplicate_is_still_open() {
    let file = NamedTempFile::new().unwrap();
    let lock = Exclusive::acquire(file.reopen().unwrap()).unwrap();
    assert_eq!(lock.owner, process::id());
    let duplicate = lock.file.try_clone().unwrap();

    // Reopen creates an independent file description. A clone shares the lock.
    assert_eq!(
        Exclusive::acquire(file.reopen().unwrap()).err(),
        Some(Errno::WOULDBLOCK)
    );
    drop(lock);
    let next = Exclusive::acquire(file.reopen().unwrap()).unwrap();
    drop(duplicate);
    drop(next);
}

#[test]
fn foreign_drop_does_not_unlock_the_owners_file_description() {
    let file = NamedTempFile::new().unwrap();
    let mut lock = Exclusive::acquire(file.reopen().unwrap()).unwrap();
    let owner_file = lock.file.try_clone().unwrap();
    // Simulate an inherited guard without forking the multithreaded harness.
    lock.owner = process::id().wrapping_add(1);
    drop(lock);
    assert_eq!(
        Exclusive::acquire(file.reopen().unwrap()).err(),
        Some(Errno::WOULDBLOCK)
    );
    flock(&owner_file, FlockOperation::Unlock).unwrap();
    drop(Exclusive::acquire(file.reopen().unwrap()).unwrap());
}

#[test]
fn separate_process_observes_contention_and_release() {
    const PARENT: &str = "CHINWAG_TASK_LOCK_PROBE_PARENT";
    const TEST: &str = "task_lock::tests::separate_process_observes_contention_and_release";
    // Distinct exit codes prevent a filter matching zero tests from passing.
    const BUSY: i32 = 73;
    const ACQUIRED: i32 = 74;
    let child_invocation = std::env::args_os().skip(1).eq(["--exact", TEST]);
    if child_invocation
        && rustix::process::getppid().is_some_and(|parent| {
            std::env::var(PARENT).is_ok_and(|id| id == parent.as_raw_pid().to_string())
        })
    {
        // The parent supplies a fresh open description, separate from the owner.
        let input = File::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
        assert!(input.metadata().unwrap().is_file());
        match Exclusive::acquire(input) {
            Err(e) if e == Errno::WOULDBLOCK => process::exit(BUSY),
            Err(e) => panic!("unexpected lock error: {e}"),
            Ok(lock) => {
                drop(lock);
                process::exit(ACQUIRED);
            }
        }
    }

    let file = NamedTempFile::new().unwrap();
    let probe = || {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .env(PARENT, process::id().to_string())
            .stdin(file.reopen().unwrap())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.code(),
                Ok(None) if Instant::now() < deadline => std::thread::yield_now(),
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("child failed to complete lock probe: {result:?}");
                }
            }
        }
    };
    let owner = Exclusive::acquire(file.reopen().unwrap()).unwrap();
    assert_eq!(probe(), Some(BUSY));
    drop(owner);
    assert_eq!(probe(), Some(ACQUIRED));
}
