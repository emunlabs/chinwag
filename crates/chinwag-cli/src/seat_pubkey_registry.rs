#![forbid(unsafe_code)]

//! Seat-to-key trust supplied by the operator at runtime. No key is compiled in.
//!
//! Anchors come from `$CHINWAG_ALLOWED_SIGNERS`, or `$HOME/.chinwag/allowed_signers` when that
//! is unset. A missing, unsafe, malformed or ambiguous file yields no trust at all.

use chinwag_pqc::trust::VerifiedOfflineRoster;
use ed25519_dalek::VerifyingKey;
use rustix::fs::{Mode, OFlags, open};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

pub const ALLOWED_SIGNERS_ENV: &str = "CHINWAG_ALLOWED_SIGNERS";
const MAX_ALLOWED_SIGNERS_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustAnchorError {
    Missing,
    UnsafePath,
    InsideGitCheckout,
    UnsafePermissions,
    Unreadable,
    Malformed,
    InvalidKey,
    NotBijective,
}

impl TrustAnchorError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Missing => "TRUST_ANCHOR_MISSING",
            Self::UnsafePath => "TRUST_ANCHOR_UNSAFE_PATH",
            Self::InsideGitCheckout => "TRUST_ANCHOR_INSIDE_GIT_CHECKOUT",
            Self::UnsafePermissions => "TRUST_ANCHOR_UNSAFE_PERMISSIONS",
            Self::Unreadable => "TRUST_ANCHOR_UNREADABLE",
            Self::Malformed => "TRUST_ANCHOR_MALFORMED",
            Self::InvalidKey => "TRUST_ANCHOR_INVALID_KEY",
            Self::NotBijective => "TRUST_ANCHOR_NOT_BIJECTIVE",
        }
    }
}

impl std::fmt::Display for TrustAnchorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for TrustAnchorError {}

/// Reads an operator-owned private file: absolute path without symlinks, outside any Git
/// checkout, regular, single link, owned by this user, with no group or world access to the
/// file or its directory.
pub(crate) fn read_operator_file(path: &Path, limit: u64) -> Result<Vec<u8>, TrustAnchorError> {
    let stat = |path: &Path| {
        std::fs::symlink_metadata(path).map_err(|err| match err.kind() {
            std::io::ErrorKind::NotFound => TrustAnchorError::Missing,
            _ => TrustAnchorError::Unreadable,
        })
    };
    if !path.is_absolute() {
        return Err(TrustAnchorError::UnsafePath);
    }
    if !stat(path)?.file_type().is_file() {
        return Err(TrustAnchorError::UnsafePath);
    }
    let parent = path.parent().ok_or(TrustAnchorError::UnsafePath)?;
    if path
        .canonicalize()
        .map_err(|_| TrustAnchorError::Unreadable)?
        != path
    {
        return Err(TrustAnchorError::UnsafePath);
    }
    if parent
        .ancestors()
        .any(|dir| std::fs::symlink_metadata(dir.join(".git")).is_ok())
    {
        return Err(TrustAnchorError::InsideGitCheckout);
    }
    let owner = rustix::process::geteuid().as_raw();
    let directory = stat(parent)?;
    if directory.uid() != owner || directory.mode() & 0o077 != 0 {
        return Err(TrustAnchorError::UnsafePermissions);
    }

    // NONBLOCK keeps a FIFO swapped in after the check above from hanging the open.
    let file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| TrustAnchorError::UnsafePath)?,
    );
    let meta = file.metadata().map_err(|_| TrustAnchorError::Unreadable)?;
    if !meta.file_type().is_file() || meta.nlink() != 1 {
        return Err(TrustAnchorError::UnsafePath);
    }
    if meta.uid() != owner || meta.mode() & 0o7077 != 0 {
        return Err(TrustAnchorError::UnsafePermissions);
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| TrustAnchorError::Unreadable)?;
    if bytes.len() as u64 > limit {
        return Err(TrustAnchorError::Malformed);
    }
    Ok(bytes)
}

/// A strict one-to-one map between seats and Ed25519 public keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBijectionValidator {
    by_seat: BTreeMap<String, [u8; 32]>,
}

impl KeyBijectionValidator {
    /// Refuses a repeated seat, a key shared by two seats, and weak or invalid keys.
    pub fn from_entries<S: AsRef<str>>(
        entries: impl IntoIterator<Item = (S, [u8; 32])>,
    ) -> Result<Self, TrustAnchorError> {
        let mut by_seat = BTreeMap::new();
        let mut keys = BTreeSet::new();
        for (seat, key) in entries {
            let seat = seat.as_ref().trim().to_ascii_uppercase();
            if seat.is_empty() {
                return Err(TrustAnchorError::Malformed);
            }
            if VerifyingKey::from_bytes(&key).map_or(true, |key| key.is_weak()) {
                return Err(TrustAnchorError::InvalidKey);
            }
            if !keys.insert(key) || by_seat.insert(seat, key).is_some() {
                return Err(TrustAnchorError::NotBijective);
            }
        }
        Ok(Self { by_seat })
    }

    /// Parses OpenSSH `allowed_signers` text. Keys without a seat label grant nothing here, but
    /// an Ed25519 line that does not parse rejects the whole file.
    pub fn from_allowed_signers(text: &str) -> Result<Self, TrustAnchorError> {
        let mut entries = Vec::new();
        for line in text.lines().map(str::trim) {
            if line.starts_with('#') || !line.split_whitespace().any(|token| token == "ssh-ed25519")
            {
                continue;
            }
            let parsed = chinwag_swarm::identity::parse_allowed_signers(line);
            let [(seat, key)] = parsed.as_slice() else {
                return Err(TrustAnchorError::Malformed);
            };
            if let Some(seat) = seat {
                entries.push((seat.clone(), *key));
            }
        }
        if entries.is_empty() {
            return Err(TrustAnchorError::Malformed);
        }
        Self::from_entries(entries)
    }

    pub fn load(path: &Path) -> Result<Self, TrustAnchorError> {
        let bytes = read_operator_file(path, MAX_ALLOWED_SIGNERS_BYTES)?;
        Self::from_allowed_signers(
            std::str::from_utf8(&bytes).map_err(|_| TrustAnchorError::Malformed)?,
        )
    }

    pub fn load_configured() -> Result<Self, TrustAnchorError> {
        let path = configured_allowed_signers_path()?;
        Self::load(&path)
    }

    #[must_use]
    pub fn pubkey(&self, seat: &str) -> Option<[u8; 32]> {
        self.by_seat.get(&seat.trim().to_ascii_uppercase()).copied()
    }

    /// Returns every registered Ed25519 public key in deterministic seat order.
    #[must_use]
    pub fn pubkeys(&self) -> Vec<[u8; 32]> {
        self.by_seat.values().copied().collect()
    }

    /// Constant-time check that `key` is the one key pinned to `seat`.
    #[must_use]
    pub fn verify(&self, seat: &str, key: &[u8; 32]) -> bool {
        self.pubkey(seat)
            .is_some_and(|pinned| bool::from(pinned.ct_eq(key)))
    }
}

#[cfg(test)]
static TEST_ALLOWED_SIGNERS_OVERRIDE: std::sync::Mutex<Option<PathBuf>> =
    std::sync::Mutex::new(None);

/// Test-only helper: sets an explicit external operator `allowed_signers` path
/// (still validated by `read_operator_file`: `0700` dir, `0600` file, `O_NOFOLLOW`,
/// outside any Git checkout).
#[cfg(test)]
pub fn set_test_allowed_signers_file(path: Option<PathBuf>) {
    let mut slot = TEST_ALLOWED_SIGNERS_OVERRIDE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *slot = path;
}

/// Test-only RAII guard holding a temporary external `0700`/`0600` operator `allowed_signers`
/// directory outside any Git checkout.
#[cfg(test)]
pub struct TestExternalAllowedSigners {
    _dir: tempfile::TempDir,
    prev: Option<PathBuf>,
    pub path: PathBuf,
}

#[cfg(test)]
impl Drop for TestExternalAllowedSigners {
    fn drop(&mut self) {
        let mut slot = TEST_ALLOWED_SIGNERS_OVERRIDE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = self.prev.take();
    }
}

#[cfg(test)]
pub fn install_test_missing_allowed_signers() -> TestExternalAllowedSigners {
    let dir = tempfile::tempdir().expect("create missing-signers tempdir");
    let canonical = std::fs::canonicalize(dir.path()).expect("canonicalize tempdir");
    let path = canonical.join("nonexistent-operator-signers");
    let prev = {
        let mut slot = TEST_ALLOWED_SIGNERS_OVERRIDE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.replace(path.clone())
    };
    TestExternalAllowedSigners {
        _dir: dir,
        prev,
        path,
    }
}

#[cfg(test)]
pub fn install_test_external_allowed_signers(content: &str) -> TestExternalAllowedSigners {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("create external operator trust tempdir");
    let canonical = std::fs::canonicalize(dir.path()).expect("canonicalize tempdir");
    let trust_dir = canonical.join("operator-trust");
    std::fs::create_dir_all(&trust_dir).expect("create operator-trust dir");
    std::fs::set_permissions(&trust_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 operator-trust");
    let path = trust_dir.join("allowed_signers");
    std::fs::write(&path, content).expect("write allowed_signers");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 allowed_signers");
    let prev = {
        let mut slot = TEST_ALLOWED_SIGNERS_OVERRIDE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.replace(path.clone())
    };
    TestExternalAllowedSigners {
        _dir: dir,
        prev,
        path,
    }
}

/// Resolves the external operator `allowed_signers` path from `$CHINWAG_ALLOWED_SIGNERS`,
/// falling back to `$HOME/.chinwag/allowed_signers` (never inside a repository checkout).
pub fn configured_allowed_signers_path() -> Result<PathBuf, TrustAnchorError> {
    #[cfg(test)]
    if let Some(path) = TEST_ALLOWED_SIGNERS_OVERRIDE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
    {
        return Ok(path);
    }
    match std::env::var_os(ALLOWED_SIGNERS_ENV) {
        Some(path) if !path.is_empty() => Ok(PathBuf::from(path)),
        _ => {
            let home = std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .ok_or(TrustAnchorError::Missing)?;
            Ok(PathBuf::from(home).join(".chinwag/allowed_signers"))
        }
    }
}

/// Resolves the external operator `allowed_signers` path for an explicit `home` directory.
#[must_use]
pub fn configured_allowed_signers_path_for_home(home: &Path) -> PathBuf {
    match std::env::var_os(ALLOWED_SIGNERS_ENV) {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => home.join(".chinwag/allowed_signers"),
    }
}

/// Validates that the configured external operator `allowed_signers` path for `home`
/// is absolute, outside any Git checkout, and not a symlink. If the file exists, it
/// must also satisfy all `read_operator_file` checks (regular, single-link, owner-only
/// `0600`/`0400` in a `0700` directory).
pub fn validated_external_allowed_signers_path_for_home(
    home: &Path,
) -> Result<PathBuf, TrustAnchorError> {
    let path = configured_allowed_signers_path_for_home(home);
    if !path.is_absolute() {
        return Err(TrustAnchorError::UnsafePath);
    }
    let parent = path.parent().ok_or(TrustAnchorError::UnsafePath)?;
    let canonical_parent = match parent.canonicalize() {
        Ok(p) => p,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => parent.to_path_buf(),
        Err(_) => return Err(TrustAnchorError::UnsafePath),
    };
    if canonical_parent
        .ancestors()
        .any(|dir| std::fs::symlink_metadata(dir.join(".git")).is_ok())
    {
        return Err(TrustAnchorError::InsideGitCheckout);
    }
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            let _ = read_operator_file(&path, MAX_ALLOWED_SIGNERS_BYTES)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(TrustAnchorError::Unreadable),
    }
    Ok(path)
}

/// Reads and validates an external operator `allowed_signers` file (regular, `O_NOFOLLOW`,
/// `0600`/`0400` in a `0700` directory outside any Git checkout).
pub fn read_operator_allowed_signers_text(path: &Path) -> Result<String, TrustAnchorError> {
    let bytes = read_operator_file(path, MAX_ALLOWED_SIGNERS_BYTES)?;
    String::from_utf8(bytes).map_err(|_| TrustAnchorError::Malformed)
}

impl KeyBijectionValidator {

    /// `OfflineRosterBundleV2` already binds each key to one `(seat, role)`. Seats are compared
    /// without case on the bus, so two spellings of one seat must not hold the same slot.
    pub fn check_roster(roster: &VerifiedOfflineRoster) -> Result<(), TrustAnchorError> {
        let mut slots = BTreeSet::new();
        for key in roster.active_keys.values() {
            if !slots.insert((
                key.seat.trim().to_ascii_uppercase(),
                key.role.as_str(),
                key.generation,
            )) {
                return Err(TrustAnchorError::NotBijective);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ed25519_dalek::SigningKey;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};

    pub(crate) fn signer_line(seat: &str, key: &[u8; 32]) -> String {
        let mut blob = Vec::new();
        for field in [b"ssh-ed25519".as_slice(), key.as_slice()] {
            blob.extend((field.len() as u32).to_be_bytes());
            blob.extend(field);
        }
        format!(
            "{}@acme.example ssh-ed25519 {} chinwag {seat}\n",
            seat.to_lowercase(),
            STANDARD.encode(blob)
        )
    }

    fn key(byte: u8) -> [u8; 32] {
        SigningKey::from_bytes(&[byte; 32])
            .verifying_key()
            .to_bytes()
    }

    fn write(path: &Path, text: &str, mode: u32) {
        fs::write(path, text).unwrap();
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn registry_is_a_strict_bijection() {
        let registry =
            KeyBijectionValidator::from_entries([("alice", key(1)), ("BOB", key(2))]).unwrap();
        assert!(registry.verify("ALICE", &key(1)));
        assert!(!registry.verify("ALICE", &key(2)));
        assert_eq!(registry.pubkey("CAROL"), None);

        let refuse = |entries: Vec<(&str, [u8; 32])>| {
            KeyBijectionValidator::from_entries(entries).unwrap_err()
        };
        let not_bijective = TrustAnchorError::NotBijective;
        assert_eq!(
            refuse(vec![("ALICE", key(1)), ("BOB", key(1))]),
            not_bijective
        );
        assert_eq!(
            refuse(vec![("ALICE", key(1)), ("alice", key(2))]),
            not_bijective
        );
        // The identity point is a valid encoding that accepts forged signatures.
        let mut weak = [0; 32];
        weak[0] = 1;
        assert_eq!(refuse(vec![("ALICE", weak)]), TrustAnchorError::InvalidKey);
    }

    #[test]
    fn malformed_signer_lines_reject_the_whole_file() {
        let good = signer_line("ALICE", &key(1));
        assert!(KeyBijectionValidator::from_allowed_signers(&good).is_ok());
        for bad in [
            "",
            "# only a comment\n",
            &format!("{good}bob ssh-ed25519 AAAA\n"),
        ] {
            assert_eq!(
                KeyBijectionValidator::from_allowed_signers(bad),
                Err(TrustAnchorError::Malformed)
            );
        }
    }

    #[test]
    fn unsafe_signer_files_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().canonicalize().unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("allowed_signers");
        assert_eq!(
            KeyBijectionValidator::load(&path),
            Err(TrustAnchorError::Missing)
        );
        let text = signer_line("ALICE", &key(1));
        write(&path, &text, 0o600);
        assert!(KeyBijectionValidator::load(&path).is_ok());

        for mode in [0o644, 0o640, 0o602] {
            write(&path, &text, mode);
            assert_eq!(
                KeyBijectionValidator::load(&path),
                Err(TrustAnchorError::UnsafePermissions),
                "{mode:o}"
            );
        }
        write(&path, &text, 0o600);

        let link = dir.join("link");
        symlink(&path, &link).unwrap();
        assert_eq!(
            KeyBijectionValidator::load(&link),
            Err(TrustAnchorError::UnsafePath)
        );
        let hard = dir.join("hard");
        fs::hard_link(&path, &hard).unwrap();
        assert_eq!(
            KeyBijectionValidator::load(&path),
            Err(TrustAnchorError::UnsafePath)
        );
        fs::remove_file(&hard).unwrap();

        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            KeyBijectionValidator::load(&path),
            Err(TrustAnchorError::UnsafePermissions)
        );
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();

        fs::create_dir(dir.join(".git")).unwrap();
        assert_eq!(
            KeyBijectionValidator::load(&path),
            Err(TrustAnchorError::InsideGitCheckout)
        );
    }
}
