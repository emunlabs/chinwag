//! Single-owner, nonblocking locks for the task journal and review state.
//!
//! A concurrently spawned process may transiently retain an open description
//! even for a close-on-exec descriptor. Release explicitly on owner teardown.
//! Store operations are process-local. Forked children must reopen the store
//! instead of using inherited handles. The owner check only guards teardown.
//! Callers must independently open each descriptor, never clone a caller's fd.

use rustix::fs::{FlockOperation, flock};
use rustix::io::retry_on_intr;
use std::fs::File;
use std::ops::Deref;
use std::os::fd::{AsFd, BorrowedFd};

#[derive(Debug)]
pub(super) struct Exclusive {
    file: File,
    owner: u32,
}

impl Exclusive {
    pub(super) fn acquire(file: File) -> rustix::io::Result<Self> {
        retry_on_intr(|| flock(&file, FlockOperation::NonBlockingLockExclusive))?;
        Ok(Self {
            file,
            owner: std::process::id(),
        })
    }
}

impl AsFd for Exclusive {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl Deref for Exclusive {
    type Target = File;

    fn deref(&self) -> &File {
        &self.file
    }
}

impl Drop for Exclusive {
    fn drop(&mut self) {
        // A forked child must never release its parent's shared lock.
        if self.owner == std::process::id() {
            // The owned file closes even if explicit unlock fails.
            let _ = retry_on_intr(|| flock(&self.file, FlockOperation::Unlock));
        }
    }
}

#[cfg(test)]
mod tests;
