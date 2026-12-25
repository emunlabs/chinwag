// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//! Per-seat git signing environment for engine processes spawned by
//! `chinwag agent-dispatch`.
//!
//! Each seat (ARCHITECT, RUST, ENG, ...) owns an Ed25519 key under
//! `~/.chinwag/signing/<seat>_ed25519(.pub)`. When a key pair exists, the
//! engine process is given `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/
//! `GIT_CONFIG_VALUE_n` entries that make git sign commits as that seat. These
//! entries use git's command-level config scope, so they win over repo-local
//! overrides. They are appended after any entries already in the environment.
//!
//! No git hooks are involved. The commit trailer is requested through the seat
//! brief plus the `CHINWAG_AGENT` environment variable.

use crate::agent_instance::read_config_file;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Why no commit email could be chosen. There is no built-in default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigningEmailError {
    Unconfigured,
    Invalid(&'static str),
    ConfigRefused(&'static str),
}

impl fmt::Display for SigningEmailError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unconfigured => f.write_str(
                "signing_email_unconfigured: set signing_email in ~/.chinwag/identity.toml or \
                 under [seats.<SEAT>] in .chinwag/fleet.toml, or list git user.email with this \
                 seat's key in external operator allowed_signers (~/.chinwag/allowed_signers)",
            ),
            Self::Invalid(source) => write!(f, "signing_email_invalid: {source}"),
            Self::ConfigRefused(source) => write!(f, "signing_email_config_refused: {source}"),
        }
    }
}

const IDENTITY_SOURCE: &str = "~/.chinwag/identity.toml";
const FLEET_SOURCE: &str = ".chinwag/fleet.toml";

fn valid_email(email: &str) -> bool {
    email.len() <= 254
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty())
        && email.matches('@').count() == 1
        && !email.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '<' | '>' | ',')
        })
}

fn read_table(
    path: &Path,
    operator_owned: bool,
    source: &'static str,
) -> Result<Option<toml::Table>, SigningEmailError> {
    read_config_file(path, operator_owned)
        .map_err(|_| SigningEmailError::ConfigRefused(source))?
        .map(|raw| toml::from_str(&raw).map_err(|_| SigningEmailError::ConfigRefused(source)))
        .transpose()
}

/// A present `signing_email` must be usable; a bad one never falls through to
/// the next source.
fn configured_email(
    table: Option<&toml::Table>,
    source: &'static str,
) -> Result<Option<String>, SigningEmailError> {
    let Some(value) = table.and_then(|table| table.get("signing_email")) else {
        return Ok(None);
    };
    value
        .as_str()
        .map(str::trim)
        .filter(|email| valid_email(email))
        .map(|email| Some(email.to_owned()))
        .ok_or(SigningEmailError::Invalid(source))
}

/// Commit email for `seat`: the seat's entry in `.chinwag/fleet.toml`, then the
/// operator's `~/.chinwag/identity.toml`, then a git `user.email` that the
/// external operator `allowed_signers` file lists with this seat's public key.
pub fn resolve_signing_email(
    seat: &str,
    home: &Path,
    repo_root: &Path,
) -> Result<String, SigningEmailError> {
    let slug = seat_slug(seat).ok_or(SigningEmailError::Unconfigured)?;
    let fleet = read_table(&repo_root.join(".chinwag/fleet.toml"), false, FLEET_SOURCE)?;
    let seat_entry = fleet
        .as_ref()
        .and_then(|doc| doc.get("seats")?.as_table())
        .and_then(|seats| {
            seats
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(&slug))
        })
        .and_then(|(_, entry)| entry.as_table());
    if let Some(email) = configured_email(seat_entry, FLEET_SOURCE)? {
        return Ok(email);
    }

    let identity = read_table(&home.join(".chinwag/identity.toml"), true, IDENTITY_SOURCE)?;
    let nested = identity
        .as_ref()
        .and_then(|doc| doc.get("identity")?.as_table());
    for table in [identity.as_ref(), nested] {
        if let Some(email) = configured_email(table, IDENTITY_SOURCE)? {
            return Ok(email);
        }
    }

    git_user_email(home, repo_root)
        .filter(|email| valid_email(email))
        .filter(|email| allowed_signers_lists(home, email, &key_paths(home, &slug).0))
        .ok_or(SigningEmailError::Unconfigured)
}

/// Reads git's configured email from files only: the cleared environment keeps
/// inherited `GIT_CONFIG_*` entries from supplying it.
fn git_user_email(home: &Path, repo_root: &Path) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["config", "--get", "user.email"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH")?)
        .env("HOME", home)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8(output.stdout).ok())?
        .map(|email| email.trim().to_owned())
}

/// True when one external operator `allowed_signers` line names `email` exactly
/// and carries the key in `public_key` (never trusts checkout-local `.chinwag/allowed_signers`).
fn allowed_signers_lists(home: &Path, email: &str, public_key: &Path) -> bool {
    let signers_path = crate::seat_pubkey_registry::configured_allowed_signers_path_for_home(home);
    let (Ok(signers), Ok(Some(public))) = (
        crate::seat_pubkey_registry::read_operator_allowed_signers_text(&signers_path),
        read_config_file(public_key, false),
    ) else {
        return false;
    };
    let key: Vec<&str> = public.split_whitespace().take(2).collect();
    key.len() == 2
        && signers.lines().any(|line| {
            let mut fields = line.split_whitespace();
            let principals = fields.next().unwrap_or_default();
            let rest: Vec<&str> = fields.collect();
            !principals.starts_with('#')
                && principals.split(',').any(|principal| principal == email)
                && rest.windows(2).any(|pair| pair == key)
        })
}

/// Number of `GIT_CONFIG_*` entries this module appends.
const ENTRY_COUNT: u64 = 6;

/// Environment to add to a seat's engine process, or a reason it was skipped.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeatSigning {
    /// Variables to set on the child process. Empty when signing is skipped.
    pub env: Vec<(String, String)>,
    /// Human-readable reason signing was skipped, if it was.
    pub warning: Option<String>,
}

impl SeatSigning {
    /// True when the engine process will sign commits as the seat.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.env.is_empty()
    }

    fn skipped(reason: String) -> Self {
        Self {
            env: Vec::new(),
            warning: Some(reason),
        }
    }
}

/// Lower-case file stem for a seat name, or `None` if the name is not a plain
/// seat identifier (letters, digits and `-` only).
#[must_use]
pub fn seat_slug(seat: &str) -> Option<String> {
    let seat = seat.trim();
    if seat.is_empty()
        || seat.starts_with('-')
        || !seat.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return None;
    }
    Some(seat.to_ascii_lowercase())
}

fn key_paths(home: &Path, slug: &str) -> (PathBuf, PathBuf) {
    let dir = home.join(".chinwag").join("signing");
    (
        dir.join(format!("{slug}_ed25519.pub")),
        dir.join(format!("{slug}_ed25519")),
    )
}

/// Build the signing environment for `seat`.
///
/// `existing_count` is the current value of `GIT_CONFIG_COUNT` in the
/// environment the engine will inherit (`None` when unset). Existing
/// `GIT_CONFIG_KEY_i`/`VALUE_i` entries stay untouched; new entries start at
/// index `existing_count` and `GIT_CONFIG_COUNT` is raised accordingly.
///
/// Never panics and never reads the private key: it only checks that the file
/// exists. Missing keys, a bad seat name, an unparsable existing count or an
/// unresolved signing email produce no environment and a warning.
#[must_use]
pub fn build(
    seat: &str,
    home: &Path,
    repo_root: &Path,
    existing_count: Option<&str>,
) -> SeatSigning {
    let seat = seat.trim();
    let Some(slug) = seat_slug(seat) else {
        return SeatSigning::skipped(format!(
            "seat {seat:?} is not a plain seat name; commit signing not injected"
        ));
    };
    let (public_key, private_key) = key_paths(home, &slug);
    if !public_key.is_file() || !private_key.is_file() {
        return SeatSigning::skipped(format!(
            "no signing key pair for seat {seat} at {}; commit signing not injected",
            public_key.display()
        ));
    }
    let base = match existing_count {
        None => 0,
        Some(raw) => match raw.trim().parse::<u64>() {
            Ok(n) if n < 1_000_000 => n,
            _ => {
                return SeatSigning::skipped(
                    "GIT_CONFIG_COUNT in the environment is not a usable count; \
                     commit signing not injected"
                        .to_owned(),
                );
            }
        },
    };

    let email = match resolve_signing_email(seat, home, repo_root) {
        Ok(email) => email,
        Err(error) => {
            return SeatSigning::skipped(format!("{error}; commit signing not injected"));
        }
    };

    let seat_upper = seat.to_ascii_uppercase();
    let allowed_signers =
        match crate::seat_pubkey_registry::validated_external_allowed_signers_path_for_home(home) {
            Ok(path) => path,
            Err(err) => {
                return SeatSigning::skipped(format!(
                    "external operator allowed_signers path refused ({}); commit signing not injected",
                    err.code()
                ));
            }
        };
    let entries: [(&str, String); ENTRY_COUNT as usize] = [
        ("user.name", format!("{seat_upper} (agent)")),
        ("user.email", email),
        ("user.signingkey", public_key.to_string_lossy().into_owned()),
        ("gpg.format", "ssh".to_owned()),
        ("commit.gpgsign", "true".to_owned()),
        (
            "gpg.ssh.allowedSignersFile",
            allowed_signers.to_string_lossy().into_owned(),
        ),
    ];

    let mut env = Vec::with_capacity(entries.len() * 2 + 2);
    for (offset, (key, value)) in (0..).zip(entries) {
        let index = base + offset;
        env.push((format!("GIT_CONFIG_KEY_{index}"), key.to_owned()));
        env.push((format!("GIT_CONFIG_VALUE_{index}"), value));
    }
    env.push((
        "GIT_CONFIG_COUNT".to_owned(),
        (base + ENTRY_COUNT).to_string(),
    ));
    env.push(("CHINWAG_AGENT".to_owned(), seat_upper));
    SeatSigning { env, warning: None }
}

/// [`build`] using the real process environment for `GIT_CONFIG_COUNT`.
#[must_use]
pub fn resolve(seat: &str, home: &Path, repo_root: &Path) -> SeatSigning {
    let existing = std::env::var("GIT_CONFIG_COUNT").ok();
    build(seat, home, repo_root, existing.as_deref())
}

/// Note appended to the seat brief when signing is injected.
#[must_use]
pub fn brief_note(seat: &str) -> String {
    let seat = seat.trim().to_ascii_uppercase();
    format!(
        "\n--- Commit Signing ({seat}) ---\nGit in this session signs commits as \"{seat} (agent)\" with your own seat key. \
         Every commit you make must carry the trailer `Agent: {seat}`, for example \
         `git commit --trailer \"Agent: {seat}\" -m ...` (CHINWAG_AGENT={seat} is set in your environment). \
         Do not use git hooks to add it and do not change user.name, user.email or user.signingkey."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Home(PathBuf);

    impl Home {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let raw_root = std::env::temp_dir().join(format!(
                "chinwag-seat-signing-unit-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(raw_root.join(".chinwag/signing")).expect("create fixture home");
            let root = fs::canonicalize(&raw_root).expect("canonicalize fixture home");
            fs::set_permissions(root.join(".chinwag"), fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 .chinwag");
            let home = Self(root);
            home.write("identity.toml", "signing_email = \"alice@acme.example\"\n");
            home
        }

        fn write(&self, name: &str, content: &str) {
            use std::os::unix::fs::PermissionsExt;
            let path = self.0.join(".chinwag").join(name);
            fs::write(&path, content).expect("write config");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .expect("chmod 0600 config");
        }

        fn add_seat_keys(&self, slug: &str) {
            let (public_key, private_key) = key_paths(&self.0, slug);
            fs::write(public_key, "ssh-ed25519 AAAA test\n").expect("write public key");
            fs::write(private_key, "not a real key\n").expect("write placeholder key file");
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn get<'a>(signing: &'a SeatSigning, key: &str) -> Option<&'a str> {
        signing
            .env
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn slug_accepts_seat_names_and_rejects_everything_else() {
        assert_eq!(seat_slug("ENG").as_deref(), Some("eng"));
        assert_eq!(seat_slug(" GEMINI-PM ").as_deref(), Some("gemini-pm"));
        assert_eq!(seat_slug("DEV-3").as_deref(), Some("dev-3"));
        for bad in ["", "  ", "INFRA BOT (GROK)", "../eng", "a/b", "-x", "EN\nG"] {
            assert_eq!(seat_slug(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn builds_six_entries_from_zero_when_count_is_unset() {
        let home = Home::new();
        home.add_seat_keys("eng");
        let repo = home.0.join("repo");
        let signing = build("ENG", &home.0, &repo, None);

        assert!(signing.is_active());
        assert_eq!(signing.warning, None);
        let expected = [
            ("user.name", "ENG (agent)".to_owned()),
            ("user.email", "alice@acme.example".to_owned()),
            (
                "user.signingkey",
                home.0
                    .join(".chinwag/signing/eng_ed25519.pub")
                    .to_string_lossy()
                    .into_owned(),
            ),
            ("gpg.format", "ssh".to_owned()),
            ("commit.gpgsign", "true".to_owned()),
            (
                "gpg.ssh.allowedSignersFile",
                home.0
                    .join(".chinwag/allowed_signers")
                    .to_string_lossy()
                    .into_owned(),
            ),
        ];
        for (i, (key, value)) in expected.iter().enumerate() {
            assert_eq!(get(&signing, &format!("GIT_CONFIG_KEY_{i}")), Some(*key));
            assert_eq!(
                get(&signing, &format!("GIT_CONFIG_VALUE_{i}")),
                Some(value.as_str())
            );
        }
        assert_eq!(get(&signing, "GIT_CONFIG_COUNT"), Some("6"));
        assert_eq!(get(&signing, "CHINWAG_AGENT"), Some("ENG"));
        assert_eq!(get(&signing, "GIT_CONFIG_KEY_6"), None);
    }

    #[test]
    fn appends_after_existing_entries_without_touching_them() {
        let home = Home::new();
        home.add_seat_keys("architect");
        let signing = build("architect", &home.0, &home.0, Some("3"));

        assert_eq!(get(&signing, "GIT_CONFIG_COUNT"), Some("9"));
        for i in 0..3 {
            assert_eq!(get(&signing, &format!("GIT_CONFIG_KEY_{i}")), None);
            assert_eq!(get(&signing, &format!("GIT_CONFIG_VALUE_{i}")), None);
        }
        assert_eq!(get(&signing, "GIT_CONFIG_KEY_3"), Some("user.name"));
        assert_eq!(
            get(&signing, "GIT_CONFIG_VALUE_3"),
            Some("ARCHITECT (agent)")
        );
        assert_eq!(
            get(&signing, "GIT_CONFIG_KEY_8"),
            Some("gpg.ssh.allowedSignersFile")
        );
        assert_eq!(get(&signing, "CHINWAG_AGENT"), Some("ARCHITECT"));
    }

    #[test]
    fn existing_count_with_whitespace_is_accepted() {
        let home = Home::new();
        home.add_seat_keys("rust");
        let signing = build("RUST", &home.0, &home.0, Some(" 1\n"));
        assert_eq!(get(&signing, "GIT_CONFIG_COUNT"), Some("7"));
        assert_eq!(get(&signing, "GIT_CONFIG_KEY_1"), Some("user.name"));
    }

    #[test]
    fn unusable_existing_count_injects_nothing_and_warns() {
        let home = Home::new();
        home.add_seat_keys("eng");
        for bad in ["", "abc", "-1", "1.5", "99999999999999999999", "2000000"] {
            let signing = build("ENG", &home.0, &home.0, Some(bad));
            assert!(!signing.is_active(), "{bad:?}");
            assert!(
                signing
                    .warning
                    .as_deref()
                    .is_some_and(|w| w.contains("GIT_CONFIG_COUNT")),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn missing_key_files_inject_nothing_and_warn() {
        let home = Home::new();
        let none = build("FLINT", &home.0, &home.0, None);
        assert_eq!(none.env, Vec::new());
        assert!(none.warning.as_deref().is_some_and(|w| w.contains("FLINT")));

        // Public key only: signing would fail at commit time, so still skip.
        let (public_key, _) = key_paths(&home.0, "flint");
        fs::write(public_key, "ssh-ed25519 AAAA test\n").expect("write public key");
        assert!(!build("FLINT", &home.0, &home.0, None).is_active());

        // Private key only is equally unusable for the configured .pub path.
        let other = Home::new();
        let (_, private_key) = key_paths(&other.0, "infra");
        fs::write(private_key, "x").expect("write private placeholder");
        assert!(!build("INFRA", &other.0, &other.0, None).is_active());
    }

    #[test]
    fn invalid_seat_names_never_reach_the_filesystem() {
        let home = Home::new();
        let signing = build("INFRA BOT (GROK)", &home.0, &home.0, None);
        assert!(!signing.is_active());
        assert!(signing.warning.is_some());
        assert!(!build("../../etc/passwd", &home.0, &home.0, None).is_active());
    }

    #[test]
    fn unconfigured_email_fails_closed() {
        let home = Home::new();
        home.add_seat_keys("eng");
        let email = || resolve_signing_email("ENG", &home.0, &home.0);
        assert_eq!(email().as_deref(), Ok("alice@acme.example"));

        home.write(
            "identity.toml",
            "seat = \"Alice\"\nemail = \"private@acme.example\"\n",
        );
        assert_eq!(email(), Err(SigningEmailError::Unconfigured));
        let signing = build("ENG", &home.0, &home.0, None);
        assert!(!signing.is_active());
        assert!(
            signing
                .warning
                .is_some_and(|w| w.starts_with("signing_email_unconfigured"))
        );
    }

    #[test]
    fn seat_entry_wins_and_bad_values_do_not_fall_through() {
        let home = Home::new();
        let email = || resolve_signing_email("ENG", &home.0, &home.0);
        home.write(
            "fleet.toml",
            "[seats.eng]\nsigning_email = \"eng@acme.example\"\n",
        );
        assert_eq!(email().as_deref(), Ok("eng@acme.example"));
        for bad in [
            "",
            "no-at-sign",
            "a@b@c",
            "a b@acme.example",
            "@acme.example",
        ] {
            home.write(
                "fleet.toml",
                &format!("[seats.ENG]\nsigning_email = \"{bad}\"\n"),
            );
            assert_eq!(
                email(),
                Err(SigningEmailError::Invalid(FLEET_SOURCE)),
                "{bad:?}"
            );
        }
        home.write("fleet.toml", "not toml");
        assert_eq!(email(), Err(SigningEmailError::ConfigRefused(FLEET_SOURCE)));
    }

    #[test]
    fn git_email_needs_a_matching_allowed_signer() {
        let home = Home::new();
        home.add_seat_keys("eng");
        fs::remove_file(home.0.join(".chinwag/identity.toml")).expect("remove identity");
        let repo = home.0.join("repo");
        fs::create_dir_all(&repo).expect("create repo dir");
        for args in [
            &["init", "-q"][..],
            &["config", "user.email", "alice@acme.example"][..],
        ] {
            let status = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .expect("run git");
            assert!(status.success());
        }
        let email = || resolve_signing_email("ENG", &home.0, &repo);
        for unlisted in [
            "",
            "alice@acme.example ssh-ed25519 OTHERKEY\n",
            "bob@acme.example ssh-ed25519 AAAA\n",
            "# alice@acme.example ssh-ed25519 AAAA\n",
        ] {
            home.write("allowed_signers", unlisted);
            assert_eq!(
                email(),
                Err(SigningEmailError::Unconfigured),
                "{unlisted:?}"
            );
        }
        home.write(
            "allowed_signers",
            "alice@acme.example namespaces=\"git\" ssh-ed25519 AAAA ENG\n",
        );
        assert_eq!(email().as_deref(), Ok("alice@acme.example"));
    }

    #[test]
    fn brief_note_asks_for_the_trailer() {
        let note = brief_note("eng");
        assert!(note.contains("Agent: ENG"));
        assert!(note.contains("--trailer"));
        assert!(note.contains("CHINWAG_AGENT=ENG"));
    }
}
