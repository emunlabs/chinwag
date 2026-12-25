// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! PQC ingress replay windows, kept across daemon restarts.
//!
//! A frame stays fresh for `DEFAULT_MAX_CLOCK_SKEW_MICROS` around its signed timestamp, so an
//! origin's window must outlive a restart until its newest accepted frame has gone stale. After
//! that the freshness check refuses every recorded frame and the entry can be dropped.

use crate::bus_identity::BusDirectory;
use chinwag_swarm::relay_failover::ReplayWindow;
use chinwag_swarm::signed_hpke::DEFAULT_MAX_CLOCK_SKEW_MICROS;
use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags, flock, openat, renameat, unlinkat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const STATE_NAME: &str = "pqc-replay.json";
const TEMP_NAME: &str = "pqc-replay.json.tmp";
const LOCK_NAME: &str = "pqc-replay.lock";
const SCHEMA: &str = "chinwag.bus.pqc-replay.v1";
const MAX_STATE_BYTES: usize = 512 * 1024;

const UNAVAILABLE: &str = "pqc_replay_state_unavailable";
const REFUSED: &str = "pqc_replay_state_refused";

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateFile {
    schema: String,
    /// Keyed by lowercase hex origin key id.
    origins: BTreeMap<String, OriginWindow>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginWindow {
    highest_seq: u64,
    seen_bitmap_hex: String,
    newest_frame_unix_micros: u64,
}

impl OriginWindow {
    fn window(&self) -> Result<ReplayWindow> {
        if self.seen_bitmap_hex.len() != 32 {
            return Err(REFUSED);
        }
        let bitmap = u128::from_str_radix(&self.seen_bitmap_hex, 16).map_err(|_| REFUSED)?;
        ReplayWindow::from_state(self.highest_seq, bitmap).map_err(|_| REFUSED)
    }

    fn may_still_be_replayed(&self, now_unix_micros: u64) -> bool {
        self.newest_frame_unix_micros
            .saturating_add(DEFAULT_MAX_CLOCK_SKEW_MICROS)
            >= now_unix_micros
    }
}

pub(crate) struct ReplayStore {
    directory: BusDirectory,
    /// Two daemons on one repository would overwrite each other's windows.
    lock: File,
    origins: BTreeMap<String, OriginWindow>,
}

impl ReplayStore {
    /// A missing file is a first start. An unreadable or malformed one is refused, because
    /// treating it as empty would reopen the replay window.
    pub(crate) fn open(repo_root: &Path, now_unix_micros: u64) -> Result<Self> {
        let root = repo_root.canonicalize().map_err(|_| UNAVAILABLE)?;
        let directory = BusDirectory::open(&root).map_err(|_| UNAVAILABLE)?;
        let lock = open_private(
            &directory,
            LOCK_NAME,
            OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK,
        )?
        .ok_or(UNAVAILABLE)?;
        flock(&lock, FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| "pqc_replay_state_in_use")?;
        let mut origins =
            match open_private(&directory, STATE_NAME, OFlags::RDONLY | OFlags::NONBLOCK)? {
                Some(file) => parse(file)?,
                None => BTreeMap::new(),
            };
        origins.retain(|_, origin| origin.may_still_be_replayed(now_unix_micros));
        Ok(Self {
            directory,
            lock,
            origins,
        })
    }

    pub(crate) fn window(&self, key_id: &[u8; 32]) -> Result<ReplayWindow> {
        self.origins
            .get(&hex::encode(key_id))
            .map_or(Ok(ReplayWindow::new()), OriginWindow::window)
    }

    /// Durably records an origin's window. The caller must not act on the frame if this fails.
    pub(crate) fn record(
        &mut self,
        key_id: &[u8; 32],
        window: &ReplayWindow,
        frame_unix_micros: u64,
        now_unix_micros: u64,
    ) -> Result<()> {
        let key = hex::encode(key_id);
        let newest = self
            .origins
            .get(&key)
            .map_or(0, |origin| origin.newest_frame_unix_micros)
            .max(frame_unix_micros);
        self.origins.insert(
            key,
            OriginWindow {
                highest_seq: window.highest_seq(),
                seen_bitmap_hex: format!("{:032x}", window.seen_bitmap()),
                newest_frame_unix_micros: newest,
            },
        );
        self.origins
            .retain(|_, origin| origin.may_still_be_replayed(now_unix_micros));
        self.write()
    }

    fn write(&self) -> Result<()> {
        #[derive(Serialize)]
        struct StateRef<'a> {
            schema: &'a str,
            origins: &'a BTreeMap<String, OriginWindow>,
        }
        let bytes = serde_json::to_vec(&StateRef {
            schema: SCHEMA,
            origins: &self.origins,
        })
        .map_err(|_| UNAVAILABLE)?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(UNAVAILABLE);
        }
        // A crash can leave the temporary file behind. The lock makes it ours to remove.
        match unlinkat(&self.directory, TEMP_NAME, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(_) => return Err(UNAVAILABLE),
        }
        let mut temp = open_private(
            &self.directory,
            TEMP_NAME,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        )?
        .ok_or(UNAVAILABLE)?;
        temp.write_all(&bytes).map_err(|_| UNAVAILABLE)?;
        temp.sync_all().map_err(|_| UNAVAILABLE)?;
        renameat(&self.directory, TEMP_NAME, &self.directory, STATE_NAME)
            .map_err(|_| UNAVAILABLE)?;
        self.directory.sync().map_err(|_| UNAVAILABLE)
    }
}

impl Drop for ReplayStore {
    /// Closing the descriptor is not enough: a child forked by another thread shares the lock
    /// until it execs, which would make an immediate reopen fail.
    fn drop(&mut self) {
        let _ = flock(&self.lock, FlockOperation::Unlock);
    }
}

/// Opens an owned, single-link, `0600` regular file without following a symlink.
pub(crate) fn open_private(
    directory: &impl std::os::fd::AsFd,
    name: &str,
    flags: OFlags,
) -> Result<Option<File>> {
    let fd = match openat(
        directory,
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(_) => return Err(REFUSED),
    };
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| UNAVAILABLE)?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(REFUSED);
    }
    Ok(Some(file))
}

fn parse(file: File) -> Result<BTreeMap<String, OriginWindow>> {
    let mut bytes = Vec::new();
    file.take(MAX_STATE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| UNAVAILABLE)?;
    if bytes.len() > MAX_STATE_BYTES {
        return Err(REFUSED);
    }
    let state: StateFile = serde_json::from_slice(&bytes).map_err(|_| REFUSED)?;
    if state.schema != SCHEMA {
        return Err(REFUSED);
    }
    for (key_id, origin) in &state.origins {
        chinwag_pqc::decode_hex_32(key_id).map_err(|_| REFUSED)?;
        origin.window()?;
    }
    Ok(state.origins)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    const NOW: u64 = 1_798_000_000_000_000;
    const ORIGIN: [u8; 32] = [7; 32];

    fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let state = root.join(".chinwag/bus/pqc-replay.json");
        (temp, root, state)
    }

    fn record(root: &Path, origin: [u8; 32], sequence: u64, frame: u64, now: u64) {
        let mut store = ReplayStore::open(root, now).unwrap();
        let mut window = store.window(&origin).unwrap();
        window.record_verified(sequence).unwrap();
        store.record(&origin, &window, frame, now).unwrap();
    }

    #[test]
    fn windows_survive_reopen_and_are_dropped_once_their_frames_are_stale() {
        let (_temp, root, state) = fixture();
        // The frame's own timestamp is ahead of the clock, which extends its replay lifetime.
        let frame = NOW + 60_000_000;
        record(&root, ORIGIN, 5, frame, NOW);
        assert_eq!(fs::metadata(&state).unwrap().mode() & 0o7777, 0o600);

        let last_fresh = frame + 300_000_000;
        let store = ReplayStore::open(&root, last_fresh).unwrap();
        let window = store.window(&ORIGIN).unwrap();
        assert!(window.check_unseen(5).is_err());
        assert!(window.check_unseen(4).is_ok());
        drop(store);

        let store = ReplayStore::open(&root, last_fresh + 1).unwrap();
        assert!(store.window(&ORIGIN).unwrap().check_unseen(5).is_ok());
        drop(store);

        // Recording a second origin prunes the first from disk.
        record(&root, [8; 32], 1, last_fresh + 1, last_fresh + 1);
        let text = fs::read_to_string(&state).unwrap();
        assert!(!text.contains(&"07".repeat(32)));
        assert!(text.contains(&"08".repeat(32)));
    }

    #[test]
    fn an_older_frame_does_not_shorten_the_retention_of_a_newer_one() {
        let (_temp, root, _) = fixture();
        record(&root, ORIGIN, 2, NOW, NOW);
        record(&root, ORIGIN, 1, NOW - 200_000_000, NOW);
        let store = ReplayStore::open(&root, NOW + 300_000_000).unwrap();
        assert!(store.window(&ORIGIN).unwrap().check_unseen(2).is_err());
    }

    #[test]
    fn unsafe_malformed_or_shared_state_is_refused_rather_than_reset() {
        let (_temp, root, state) = fixture();
        record(&root, ORIGIN, 5, NOW, NOW);
        let open = || ReplayStore::open(&root, NOW).map(|_| ()).unwrap_err();
        let good = fs::read(&state).unwrap();

        let held = ReplayStore::open(&root, NOW).unwrap();
        assert_eq!(open(), "pqc_replay_state_in_use");
        drop(held);

        fs::set_permissions(&state, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(open(), REFUSED);
        fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();

        for bad in [
            &b""[..],
            b"{}",
            &good[..good.len() - 1],
            // A window that claims to have seen nothing at its own highest sequence.
            String::from_utf8(good.clone())
                .unwrap()
                .replace(&format!("{:032x}", 1), &format!("{:032x}", 0))
                .as_bytes(),
        ] {
            fs::write(&state, bad).unwrap();
            assert_eq!(open(), REFUSED);
        }

        let moved = root.join("moved.json");
        fs::write(&state, &good).unwrap();
        fs::rename(&state, &moved).unwrap();
        symlink(&moved, &state).unwrap();
        assert_eq!(open(), REFUSED);
    }
}
