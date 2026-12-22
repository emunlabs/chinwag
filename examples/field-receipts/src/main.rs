// Copyright 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
//! Operator-side fingerprint outbox. The device verifier owns signature checks.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use tempfile::NamedTempFile;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const USAGE: &str = "field-receipts queue RECEIPT OUTBOX
field-receipts publish OUTBOX SHA256 NAMESPACE REPO
field-receipts readback OUTBOX SHA256 NAMESPACE REPO COMMIT";

fn hex_id(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn valid_name(s: &str) -> bool {
    let mut chars = s.bytes();
    (2..=63).contains(&s.len())
        && chars.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

fn regular_file(path: &Path) -> Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err("expected a regular file".into());
    }
    Ok(File::open(path)?)
}

fn check_entry(outbox: &Path, digest: &str) -> Result<()> {
    if !hex_id(digest, 64) || !fs::symlink_metadata(outbox)?.is_dir() {
        return Err("invalid digest or outbox".into());
    }
    let mut data = Vec::new();
    regular_file(&outbox.join(format!("{digest}.sha256")))?
        .take(66)
        .read_to_end(&mut data)?;
    if data != format!("{digest}\n").as_bytes() {
        return Err("queued fingerprint does not match".into());
    }
    Ok(())
}

fn queue(receipt: &Path, outbox: &Path) -> Result<String> {
    let mut source = regular_file(receipt)?;
    let mut sha = Sha256::new();
    if io::copy(&mut source, &mut sha)? == 0 {
        return Err("empty receipt".into());
    }
    let digest = format!("{:x}", sha.finalize());
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(outbox)?;
    if !fs::symlink_metadata(outbox)?.is_dir() {
        return Err("invalid outbox".into());
    }
    let mut tmp = NamedTempFile::new_in(outbox)?;
    writeln!(tmp, "{digest}")?;
    tmp.as_file().sync_all()?;
    match tmp.persist_noclobber(outbox.join(format!("{digest}.sha256"))) {
        Ok(_) => (),
        Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.error.into()),
    }
    File::open(outbox)?.sync_all()?;
    check_entry(outbox, &digest)?;
    Ok(digest)
}

// Only accept the adapter's single canonical commit ID, including on recovery.
fn commit_id(stdout: &[u8], expected: Option<&str>) -> Result<String> {
    let id = std::str::from_utf8(stdout)?
        .strip_suffix('\n')
        .ok_or("missing commit ID")?;
    if !hex_id(id, 40) || expected.is_some_and(|old| old != id) {
        return Err("unexpected Artifacts commit".into());
    }
    Ok(id.to_owned())
}

fn sync(args: &[String], expected: Option<&str>) -> Result<String> {
    let [outbox, digest, namespace, repo] = args else {
        return Err(USAGE.into());
    };
    if !valid_name(namespace) || !valid_name(repo) || expected.is_some_and(|id| !hex_id(id, 40)) {
        return Err("invalid destination or commit".into());
    }
    check_entry(Path::new(outbox), digest)?;

    // Run from a trusted checkout. Only the digest and destination go to the SDK.
    let mut sdk = Command::new("node");
    sdk.current_dir("sdk")
        .env_clear()
        .env("HOME", std::env::var_os("HOME").ok_or("missing HOME")?)
        .env("PATH", std::env::var_os("PATH").ok_or("missing PATH")?)
        .args(["receipt.mjs", namespace, repo, digest])
        .args(expected)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    let output = sdk.output()?;
    if !output.status.success() {
        return Err(
            "Artifacts operation unconfirmed. Keep the outbox and check the private repository."
                .into(),
        );
    }
    commit_id(&output.stdout, expected)
}

fn run(args: &[String]) -> Result<String> {
    match args {
        [cmd, receipt, outbox] if cmd == "queue" => queue(Path::new(receipt), Path::new(outbox)),
        [cmd, rest @ ..] if cmd == "publish" => sync(rest, None),
        [cmd, rest @ .., commit] if cmd == "readback" => sync(rest, Some(commit)),
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(value) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn queue_is_offline_and_stores_only_a_fingerprint() -> Result<()> {
        let root = tempdir()?;
        let file = root.path().join("private");
        let dir = root.path().join("queue");
        fs::write(&file, "abc")?;
        assert_eq!(queue(&file, &dir)?, SHA);
        assert_eq!(queue(&file, &dir)?, SHA);
        fs::remove_file(file)?;
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
        assert_eq!(
            fs::read_to_string(dir.join(format!("{SHA}.sha256")))?,
            format!("{SHA}\n")
        );
        check_entry(&dir, SHA)
    }

    #[test]
    fn changed_receipt_creates_a_separate_entry() -> Result<()> {
        let root = tempdir()?;
        let file = root.path().join("private");
        let dir = root.path().join("queue");
        fs::write(&file, "abc")?;
        queue(&file, &dir)?;
        fs::write(&file, "abc\n")?;
        let next = queue(&file, &dir)?;
        assert_ne!(next, SHA);
        check_entry(&dir, SHA)?;
        check_entry(&dir, &next)
    }

    #[test]
    fn corrupt_entry_is_never_overwritten_or_sent() -> Result<()> {
        let dir = tempdir()?;
        let file = dir.path().join("private");
        fs::write(&file, "abc")?;
        let entry = dir.path().join(format!("{SHA}.sha256"));
        fs::write(&entry, format!("{SHA}\nextra"))?;
        assert!(queue(&file, dir.path()).is_err());
        assert!(check_entry(dir.path(), SHA).is_err());
        assert!(fs::read_to_string(entry)?.ends_with("extra"));
        Ok(())
    }

    #[test]
    fn empty_input_and_invalid_paths_fail() -> Result<()> {
        let root = tempdir()?;
        let file = root.path().join("empty");
        fs::write(&file, "")?;
        assert!(queue(&file, root.path()).is_err());
        assert!(queue(root.path(), root.path()).is_err());
        assert!(check_entry(root.path(), "../escape").is_err());
        for invalid in ["", ".", "../unsafe", "-h", "name/repo", "repo\n", "UPPER"] {
            assert!(!valid_name(invalid));
        }
        assert!(valid_name("field-receipts"));
        Ok(())
    }

    #[test]
    fn readback_pins_the_exact_commit() -> Result<()> {
        let id = "a".repeat(40);
        let line = format!("{id}\n");
        assert_eq!(commit_id(line.as_bytes(), Some(&id))?, id);
        assert!(commit_id(line.as_bytes(), Some(&"b".repeat(40))).is_err());
        for bad in [
            "",
            "a\n",
            &id,
            &line.to_uppercase(),
            &format!("{line}junk\n"),
        ] {
            assert!(commit_id(bad.as_bytes(), None).is_err());
        }
        Ok(())
    }
}
