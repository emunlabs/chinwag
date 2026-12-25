// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Bounded reader for operator-installed trust configuration (root pins, rosters, gate policy).
//!
//! These files are public, but whoever can write them chooses who is trusted. The checks run on
//! the opened descriptor, so the path cannot be swapped between the check and the read.

use rustix::fs::{Mode, OFlags, open};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Reads a regular, non-symlink file owned by this user that no other user can write.
pub fn read_operator_trust_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, &'static str> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = open(path, flags, Mode::empty()).map_err(|_| "trust_file_unreadable")?;
    let file = std::fs::File::from(fd);
    let meta = file.metadata().map_err(|_| "trust_file_unreadable")?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || (meta.mode() & 0o022) != 0
    {
        return Err("trust_file_custody_refused");
    }
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "trust_file_unreadable")?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err("trust_file_size_refused");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn refuses_symlinks_shared_writable_empty_and_oversized_files() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("pin.json");
        std::fs::write(&path, b"{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_operator_trust_file(&path, 2).unwrap(), b"{}");
        assert_eq!(
            read_operator_trust_file(&path, 1),
            Err("trust_file_size_refused")
        );

        let link = temp.path().join("link.json");
        symlink(&path, &link).unwrap();
        assert_eq!(
            read_operator_trust_file(&link, 2),
            Err("trust_file_unreadable")
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(
            read_operator_trust_file(&path, 2),
            Err("trust_file_custody_refused")
        );

        let empty = temp.path().join("empty.json");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(
            read_operator_trust_file(&empty, 2),
            Err("trust_file_size_refused")
        );
    }
}
